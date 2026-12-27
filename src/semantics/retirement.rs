//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics.rs

use super::*;

impl State {
    pub(super) fn clear_operations(
        &mut self,
        process: ProcessKey,
        session: SessionRef,
        mask: u16,
    ) -> bool {
        let before = self.active_ops.len();
        self.active_ops.retain(|(owner, handle, operation), _| {
            !(*owner == process && *handle == session && mask & *operation != 0)
        });
        let freed = before - self.active_ops.len();
        self.release_keys(freed);
        freed != 0
    }

    pub(super) fn clear_session_state(&mut self, process: ProcessKey, session: SessionRef) -> bool {
        let mut changed = self.clear_operations(process, session, u16::MAX);
        if self.find_active.remove(&(process, session)) {
            self.release_keys(1);
            changed = true;
        }
        if self.inherited_ambiguous.remove(&(process, session)) {
            self.release_keys(1);
            changed = true;
        }
        let pending_before = self.pending.len();
        self.pending
            .retain(|(owner, handle, _), _| !(*owner == process && *handle == session));
        changed |= self.pending.len() != pending_before;
        for detached in self.detached.values_mut() {
            if detached.owner == Some((process, session)) {
                detached.owner = None;
                changed = true;
            }
        }
        changed
    }

    pub(super) fn retire_session(&mut self, process: ProcessKey, session: SessionRef) -> bool {
        let existed = self.open.remove(&(process, session)).is_some();
        if existed {
            self.release_keys(1);
        }
        self.clear_session_state(process, session);
        if existed {
            self.sessions.closed = self.sessions.closed.saturating_add(1);
        }
        existed
    }

    pub fn retire_process(&mut self, process: ProcessKey) -> u64 {
        self.retire_scope(process, None)
    }

    /// Retires whole processes in one pass per map: the exit path's
    /// batch form of [`Self::retire_process`]. The session loop removes
    /// open sessions (each counts closed and leaves a retired tombstone
    /// keeping its pseudonym for late calls and closes); one retain
    /// pass per remaining map then sweeps every listed process's rows —
    /// the per-session clears would only revisit rows these passes
    /// already remove, so the loop skips them. Each process's
    /// `reduced_histories` entry is removed with the key refunded only
    /// on actual removal — so an exit retire plus a history retire of
    /// the same key refunds once. Returns how many input processes lost
    /// any swept entry.
    pub fn retire_processes(&mut self, processes: &BTreeSet<ProcessKey>) -> u64 {
        self.retire_processes_inner(processes, true)
    }

    /// Batch retire for exec bumps: identical to [`Self::retire_processes`]
    /// except no tombstones are kept — the retired key carries the old
    /// exec id, so they could never match a late close and would only
    /// spend the cap. The swept pending/detached rows still feed the end
    /// gap, exactly as for exits.
    pub fn retire_processes_for_exec(&mut self, processes: &BTreeSet<ProcessKey>) -> u64 {
        self.retire_processes_inner(processes, false)
    }

    pub(super) fn retire_processes_inner(
        &mut self,
        processes: &BTreeSet<ProcessKey>,
        tombstones: bool,
    ) -> u64 {
        if processes.is_empty() {
            return 0;
        }
        // Gap baselines ahead of every sweep, so the retired gap count
        // below cannot miss rows any pass removes.
        let pending_before = self.pending.len();
        let detached_before = self.detached.len();
        let mut touched = BTreeSet::new();
        // Open sessions first: each removed session returns its key and
        // counts closed. Collected first because the loop mutates the map.
        let sessions: Vec<(ProcessKey, SessionRef)> = self
            .open
            .keys()
            .filter(|(owner, _)| processes.contains(owner))
            .map(|(owner, session)| (*owner, *session))
            .collect();
        for (process, session) in &sessions {
            let info = self.open.remove(&(*process, *session));
            if let Some(info) = info {
                self.release_keys(1);
                touched.insert(*process);
                // A counted close leaves a tombstone keeping its
                // pseudonym for late calls and closes (live threads can
                // outlive the leader exit); past the cap the lowest
                // entry evicts with its counted eviction. Exec bumps
                // skip this: their keys carry the old exec id and could
                // never match.
                if tombstones {
                    self.retired_sessions
                        .insert((*process, *session), info.pseudonym);
                    if self.retired_sessions.len() > MAX_RETIRED_SESSIONS {
                        self.retired_sessions.pop_first();
                        self.retired_session_evictions =
                            self.retired_session_evictions.saturating_add(1);
                    }
                }
            }
            // No per-session clear: the retain passes below sweep the
            // same rows by owner in one pass each (a detached record's
            // owner names its own process, so owner-clears are subsumed
            // by the process-keyed removal too).
            if info.is_some() {
                self.sessions.closed = self.sessions.closed.saturating_add(1);
            }
        }
        // One retain pass per remaining map, in `clear_scope` order:
        // the session loop above already cleared per-session state,
        // so each delta refunds only what its own pass removed.
        let ops_before = self.active_ops.len();
        self.active_ops.retain(|(owner, _, _), _| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.release_keys(ops_before - self.active_ops.len());
        let find_before = self.find_active.len();
        self.find_active.retain(|(owner, _)| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.release_keys(find_before - self.find_active.len());
        let ambiguous_before = self.inherited_ambiguous.len();
        self.inherited_ambiguous.retain(|(owner, _)| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.release_keys(ambiguous_before - self.inherited_ambiguous.len());
        // `pending` and `detached` never drew from the budget, so their
        // sweep below returns nothing — same as `clear_scope`. The swept
        // rows were still unresolved, so they move into the retired gap
        // count instead of vanishing from `pending_at_end`.
        self.pending.retain(|(owner, _, _), _| {
            let drop = processes.contains(owner);
            if drop {
                touched.insert(*owner);
            }
            !drop
        });
        self.detached.retain(|_, detached| {
            let drop = processes.contains(&detached.process);
            if drop {
                touched.insert(detached.process);
            }
            !drop
        });
        self.exit_retired_pending = self.exit_retired_pending.saturating_add(
            (pending_before - self.pending.len() + detached_before - self.detached.len()) as u64,
        );
        self.forget_runs(|owner, _| processes.contains(owner));
        for process in processes {
            if self.next_pseudonym.remove(process).is_some() {
                self.release_keys(1);
                touched.insert(*process);
            }
            // R10: the exit path frees the process entry; the refund
            // lands only on actual removal, so an exit retire plus a
            // history retire of the same key refunds exactly once.
            if self.reduced_histories.remove(process) {
                self.release_keys(1);
                touched.insert(*process);
            }
        }
        touched.len() as u64
    }

    /// Drops session-scoped state for `process`. `None` retires the whole
    /// process — every module's state, plus the process-scoped bookkeeping —
    /// which is what a process exit or a pid reuse means. `Some(id)` retires
    /// one module's Cryptoki (`C_Finalize`, or a call answering
    /// `CKR_CRYPTOKI_NOT_INITIALIZED`) and leaves every other module in that
    /// same process untouched.
    ///
    /// Returns whether *this scope* held any state before the sweep, so a
    /// module-scoped call cannot report a reconciliation on the strength of
    /// another module's live state.
    pub(super) fn clear_scope(
        &mut self,
        process: ProcessKey,
        module: Option<ModuleId>,
        count_closed: bool,
    ) -> u64 {
        let had_state = self.has_scope_state(process, module);
        let owned = scoped(process, module);
        let sessions: Vec<SessionRef> = self
            .open
            .keys()
            .filter(|(owner, session)| owned(owner, session))
            .map(|(_, session)| *session)
            .collect();
        for session in &sessions {
            let existed = self.open.remove(&(process, *session)).is_some();
            if existed {
                self.release_keys(1);
            }
            self.clear_session_state(process, *session);
            if existed && count_closed {
                self.sessions.closed = self.sessions.closed.saturating_add(1);
            }
        }
        // Sessions the capture never saw opening leave state behind that no
        // `retire_session` above could have reached.
        let ops_before = self.active_ops.len();
        self.active_ops
            .retain(|(owner, session, _), _| !owned(owner, session));
        self.release_keys(ops_before - self.active_ops.len());
        let find_before = self.find_active.len();
        self.find_active
            .retain(|(owner, session)| !owned(owner, session));
        self.release_keys(find_before - self.find_active.len());
        let ambiguous_before = self.inherited_ambiguous.len();
        self.inherited_ambiguous
            .retain(|(owner, session)| !owned(owner, session));
        self.release_keys(ambiguous_before - self.inherited_ambiguous.len());
        // `pending` and `detached` never drew from the budget
        // (`MAX_PENDING` bounds them instead), so their sweep below
        // returns nothing.
        self.pending
            .retain(|(owner, session, _), _| !owned(owner, session));
        // Async ids die with the Cryptoki that issued them, adopted or
        // floating: a later C_Initialize in this process could mint an
        // identical (module, slot, function, value) key, and C_AsyncJoin would
        // adopt a dead operation. Scoped by the record's own process, so
        // another process's ids for the same module are untouched.
        let owned_id = scoped_detached(process, module);
        self.detached
            .retain(|(id, ..), detached| !owned_id(id, detached));
        if module.is_none() {
            // Pseudonym numbering is per process and must not restart while
            // another module's sessions are still live under it.
            if self.next_pseudonym.remove(&process).is_some() {
                self.release_keys(1);
            }
            self.forget_runs(|owner, _| *owner == process);
        }
        u64::from(had_state)
    }

    pub(super) fn retire_scope(&mut self, process: ProcessKey, module: Option<ModuleId>) -> u64 {
        self.clear_scope(process, module, true)
    }

    /// Inherits the parent's sessions into the fork child. Returns
    /// whether the child's pseudonym counter moved (any session
    /// inherited): the caller stashes it on the never-freed history
    /// task, as for [`Self::observe_process`].
    pub fn fork_process(&mut self, parent: ProcessKey, child: ProcessKey) -> bool {
        if parent.domain != child.domain || !self.accepts_domain(parent.domain) {
            return false;
        }
        // A birth FORK is one-shot and precedes every child's own CALL.
        if self.reduced_histories.contains(&child) || !self.admit(1) {
            return false;
        }
        #[cfg(test)]
        self.fork_op_visits.set(0);
        self.reduced_histories.insert(child);
        // Inherits every module's sessions; each carries its own module along.
        let sessions: Vec<(SessionRef, SessionInfo)> = self
            .open
            .iter()
            .filter(|((owner, _), _)| *owner == parent)
            .map(|((_, session), info)| (*session, *info))
            .collect();
        // The parent's in-flight ops, grouped once by session (ordered
        // keys, so per-session op order matches the map order): each fork
        // visits every parent op once during grouping plus once during its
        // own session's inheritance — O(sessions + ops), not the
        // O(sessions x ops) scan-per-session below used to pay.
        let mut grouped: BTreeMap<SessionRef, Vec<(u16, Binding)>> = BTreeMap::new();
        for ((owner, handle, operation), binding) in self.active_ops.iter() {
            if *owner == parent {
                grouped
                    .entry(*handle)
                    .or_default()
                    .push((*operation, *binding));
            }
        }
        let mut inherited_any = false;
        for (session, info) in sessions {
            if !info.fork_safe {
                let key = (child, session);
                if self.inherited_ambiguous.contains(&key) || self.admit(1) {
                    self.inherited_ambiguous.insert(key);
                }
                continue;
            }
            let open_key = (child, session);
            let needed = usize::from(!self.next_pseudonym.contains_key(&child))
                + usize::from(!self.open.contains_key(&open_key));
            if !self.admit(needed) {
                continue;
            }
            let counter = self.next_pseudonym.entry(child).or_default();
            *counter += 1;
            inherited_any = true;
            self.open.insert(
                open_key,
                SessionInfo {
                    pseudonym: *counter,
                    ..info
                },
            );
            self.sessions.inherited = self.sessions.inherited.saturating_add(1);
            if let Some(ops) = grouped.get(&session) {
                for (operation, binding) in ops {
                    #[cfg(test)]
                    self.fork_op_visits.set(self.fork_op_visits.get() + 1);
                    if binding.fork_safe {
                        let key = (child, session, *operation);
                        if self.active_ops.contains_key(&key) || self.admit(1) {
                            self.active_ops.insert(key, *binding);
                        }
                    } else {
                        let key = (child, session);
                        if self.inherited_ambiguous.contains(&key) || self.admit(1) {
                            self.inherited_ambiguous.insert(key);
                        }
                    }
                }
            }
            if self.find_active.contains(&(parent, session)) {
                let key = (child, session);
                if self.find_active.contains(&key) || self.admit(1) {
                    self.find_active.insert(key);
                }
            }
        }
        self.update_peak();
        inherited_any
    }

    /// The process's live pseudonym counter, if it opened or inherited
    /// any session since its last retire. Read by the caller right after
    /// [`Self::observe_process`] or [`Self::fork_process`] reports an
    /// increment, for the history-task stash.
    pub(crate) fn next_pseudonym_value(&self, process: ProcessKey) -> Option<u64> {
        self.next_pseudonym.get(&process).copied()
    }

    /// Reseeds a reopened generation's counter from the history
    /// task's sticky copy. Seeds only when absent, so a live counter is
    /// never overwritten; budget-gated like every insert, so a spent
    /// budget degrades to relabeling (counted by `admit`). Never called
    /// for exec bumps: the new image restarts numbering at #1.
    pub(crate) fn seed_next_pseudonym(&mut self, process: ProcessKey, counter: u64) {
        if !self.next_pseudonym.contains_key(&process) && self.admit(1) {
            self.next_pseudonym.insert(process, counter);
        }
    }

    /// Retired tombstones evicted past the cap, for the A0 sampler.
    pub(crate) fn retired_session_evictions(&self) -> u64 {
        self.retired_session_evictions
    }

    pub(super) fn update_peak(&mut self) {
        self.sessions.peak_concurrent = self.sessions.peak_concurrent.max(self.open.len() as u64);
    }
}
