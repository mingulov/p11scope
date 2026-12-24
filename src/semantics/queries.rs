//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics.rs

use super::*;

impl State {
    /// Pseudonym for the raw handle `raw` as issued by the module attached at
    /// `slot`. Two modules in one process may both issue handle 5; each keeps
    /// its own pseudonym, drawn from one per-process sequence so the rendered
    /// numbers stay distinct.
    pub fn session_pseudonym(&self, pid: u32, slot: u32, raw: u64) -> Option<u64> {
        let process = ProcessKey::from_pid(pid);
        self.session_pseudonym_process(process, slot, raw)
    }

    pub fn session_pseudonym_process(
        &self,
        process: ProcessKey,
        slot: u32,
        raw: u64,
    ) -> Option<u64> {
        self.session_pseudonym_inner(process, slot, raw, true)
    }

    /// Live-only pseudonym: like [`Self::session_pseudonym_process`]
    /// but without the exit-retired tombstone fallback. An open event
    /// never operates on an existing session — a reopened handle is a
    /// new session — so its trace line must never print a retired
    /// label.
    pub fn live_session_pseudonym_process(
        &self,
        process: ProcessKey,
        slot: u32,
        raw: u64,
    ) -> Option<u64> {
        self.session_pseudonym_inner(process, slot, raw, false)
    }

    pub(super) fn session_pseudonym_inner(
        &self,
        process: ProcessKey,
        slot: u32,
        raw: u64,
        include_retired: bool,
    ) -> Option<u64> {
        let module = self
            .slots
            .get(slot as usize)
            .and_then(Option::as_ref)
            .map_or(MODULE_UNRESOLVED, |meta| meta.module);
        let key = (
            process,
            SessionRef {
                module,
                handle: raw,
            },
        );
        let live = self.open.get(&key).map(|info| info.pseudonym);
        if !include_retired {
            return live;
        }
        live
            // Exit-retired sessions keep their label in the tombstone,
            // so surviving threads' late calls still print `sess#N`.
            .or_else(|| self.retired_sessions.get(&key).copied())
    }

    pub fn mechanisms(&self) -> &BTreeMap<u64, MechStat> {
        &self.mechanisms
    }

    pub fn templates(&self) -> &BTreeMap<(u32, u8), TemplateStat> {
        &self.templates
    }

    pub fn sessions(&self) -> SessionStats {
        self.sessions
    }

    pub fn logins(&self) -> &BTreeMap<u32, u64> {
        &self.logins
    }

    pub fn cgroups(&self) -> &BTreeMap<u64, CgroupStat> {
        &self.cgroups
    }

    pub fn orphan_ops(&self) -> u64 {
        self.orphan_ops
    }

    pub fn unmatched_closes(&self) -> u64 {
        self.unmatched_closes
    }

    pub fn semantic_evidence(&self) -> SemanticEvidence {
        self.evidence
    }

    /// A0 lens (R7/R8/R10/R12). Read-only: lens plus the two tail
    /// totals (O(rows), emit path only, never on the hot path).
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::StateLens {
        use crate::memory_counters::{
            HEAP_MAP_ENTRY, HEAP_MECH_ROW, HEAP_TEMPLATE_ROW, StateLens, counter_row,
        };
        use std::mem::size_of;
        let param_combos: usize = self.mechanisms.values().map(|m| m.param_combos.len()).sum();
        let attr_types: usize = self.templates.values().map(|t| t.attr_types.len()).sum();
        let by_module: usize = self.mechanisms.values().map(|m| m.by_module.len()).sum();
        let cgroup_mechanisms: usize = self.cgroups.values().map(|c| c.mechanisms.len()).sum();
        StateLens {
            param_combos: counter_row(
                param_combos,
                size_of::<((u32, u64, u64, u64), u64)>(),
                HEAP_MAP_ENTRY,
            ),
            attr_types: counter_row(attr_types, size_of::<u64>(), HEAP_MAP_ENTRY),
            by_module: counter_row(
                by_module,
                size_of::<(ModuleId, MechCallStat)>(),
                HEAP_MAP_ENTRY,
            ),
            cgroup_mechanisms: counter_row(
                cgroup_mechanisms,
                size_of::<(u64, MechCallStat)>(),
                HEAP_MAP_ENTRY,
            ),
            cgroup_retained_paths: counter_row(
                self.cgroup_retained_paths.len(),
                size_of::<(u64, String)>(),
                HEAP_MAP_ENTRY,
            ),
            mechanisms: counter_row(
                self.mechanisms.len(),
                size_of::<(u64, MechStat)>(),
                HEAP_MECH_ROW,
            ),
            templates: counter_row(
                self.templates.len(),
                size_of::<((u32, u8), TemplateStat)>(),
                HEAP_TEMPLATE_ROW,
            ),
            logins: counter_row(self.logins.len(), size_of::<(u32, u64)>(), HEAP_MAP_ENTRY),
            cgroups: counter_row(
                self.cgroups.len(),
                size_of::<(u64, CgroupStat)>(),
                HEAP_MAP_ENTRY,
            ),
            mech_shapes: counter_row(
                self.mech_shapes.len(),
                size_of::<(u64, u32)>(),
                HEAP_MAP_ENTRY,
            ),
            reduced: counter_row(
                self.reduced_histories.len(),
                size_of::<ProcessKey>(),
                HEAP_MAP_ENTRY,
            ),
            open: counter_row(
                self.open.len(),
                size_of::<((ProcessKey, SessionRef), SessionInfo)>(),
                HEAP_MAP_ENTRY,
            ),
            active_ops: counter_row(
                self.active_ops.len(),
                size_of::<((ProcessKey, SessionRef, u16), Binding)>(),
                HEAP_MAP_ENTRY,
            ),
            next_pseudonym: counter_row(
                self.next_pseudonym.len(),
                size_of::<(ProcessKey, u64)>(),
                HEAP_MAP_ENTRY,
            ),
            find_active: counter_row(
                self.find_active.len(),
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            pending: counter_row(
                self.pending.len(),
                size_of::<((ProcessKey, SessionRef, u32), Pending)>(),
                HEAP_MAP_ENTRY,
            ),
            detached: counter_row(
                self.detached.len(),
                size_of::<((ModuleId, u64, u32, u64, u64), Detached)>(),
                HEAP_MAP_ENTRY,
            ),
            inherited_ambiguous: counter_row(
                self.inherited_ambiguous.len(),
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            retired_sessions: counter_row(
                self.retired_sessions.len(),
                size_of::<((ProcessKey, SessionRef), u64)>(),
                HEAP_MAP_ENTRY,
            ),
        }
    }

    /// A0 sample: distinct processes owning R12 rows, for the 60 s
    /// live/dead split. O(entries): called only on the emit path,
    /// never on the hot path. Covers `detached` too: its map key is
    /// module-scoped, so only the record's own `process` names the
    /// owning process (a process whose only rows are detached would
    /// otherwise be counted in neither live nor dead). Test-only since
    /// round 4: production uses `memory_process_pids` (u32 directly)
    /// via `memory_sample`.
    #[cfg(test)]
    pub(crate) fn memory_process_keys(&self) -> Vec<ProcessKey> {
        let mut keys = BTreeSet::new();
        keys.extend(self.reduced_histories.iter().copied());
        keys.extend(self.open.keys().map(|(process, _)| *process));
        keys.extend(self.active_ops.keys().map(|(process, _, _)| *process));
        keys.extend(self.next_pseudonym.keys().copied());
        keys.extend(self.find_active.iter().map(|(process, _)| *process));
        keys.extend(self.pending.keys().map(|(process, _, _)| *process));
        keys.extend(self.detached.values().map(|detached| detached.process));
        keys.extend(self.inherited_ambiguous.iter().map(|(process, _)| *process));
        keys.into_iter().collect()
    }

    /// A0 sample pids: distinct owner pids across R10 + R12, collected
    /// straight into a `BTreeSet<u32>` with no intermediate
    /// `Vec<ProcessKey>` (Important 3). O(entries), emit path only.
    pub(crate) fn memory_process_pids(&self) -> BTreeSet<u32> {
        let mut pids = BTreeSet::new();
        pids.extend(self.reduced_histories.iter().map(|key| key.pid));
        pids.extend(self.open.keys().map(|(process, _)| process.pid));
        pids.extend(self.active_ops.keys().map(|(process, _, _)| process.pid));
        pids.extend(self.next_pseudonym.keys().map(|key| key.pid));
        pids.extend(self.find_active.iter().map(|(process, _)| process.pid));
        pids.extend(self.pending.keys().map(|(process, _, _)| process.pid));
        pids.extend(self.detached.values().map(|detached| detached.process.pid));
        pids.extend(
            self.inherited_ambiguous
                .iter()
                .map(|(process, _)| process.pid),
        );
        pids
    }

    /// A0 one-pass sample (Blocker 2 + Important 3): one live-pid set
    /// per 60 s pass, then dead-owned ROW counts + bytes per R10/R12
    /// map from that same set, plus the live/dead process counts over
    /// R10+R12 owners. Returns `(live, dead, dead_rows, sample_us)`.
    /// O(entries) + O(distinct pids) probes, emit path only. PID reuse
    /// undercounts dead (a recycled pid reads live); B1 replaces this
    /// with an incremental split and keeps it as the cross-check.
    pub(crate) fn memory_sample(
        &self,
        probe: &dyn Fn(u32) -> bool,
    ) -> (u64, u64, crate::memory_counters::StateDeadLens, u64) {
        use crate::memory_counters::{HEAP_MAP_ENTRY, StateDeadLens, counter_row};
        use std::mem::size_of;
        let start = crate::clock::now();
        let pids = self.memory_process_pids();
        let live_pids: BTreeSet<u32> = pids.iter().copied().filter(|pid| probe(*pid)).collect();
        let live = live_pids.len() as u64;
        let dead_processes = (pids.len() as u64).saturating_sub(live);
        let is_dead = |pid: u32| !live_pids.contains(&pid);
        let reduced_dead = self
            .reduced_histories
            .iter()
            .filter(|key| is_dead(key.pid))
            .count();
        let open_dead = self
            .open
            .keys()
            .filter(|(process, _)| is_dead(process.pid))
            .count();
        let active_ops_dead = self
            .active_ops
            .keys()
            .filter(|(process, _, _)| is_dead(process.pid))
            .count();
        let next_pseudonym_dead = self
            .next_pseudonym
            .keys()
            .filter(|key| is_dead(key.pid))
            .count();
        let find_active_dead = self
            .find_active
            .iter()
            .filter(|(process, _)| is_dead(process.pid))
            .count();
        let pending_dead = self
            .pending
            .keys()
            .filter(|(process, _, _)| is_dead(process.pid))
            .count();
        let detached_dead = self
            .detached
            .values()
            .filter(|detached| is_dead(detached.process.pid))
            .count();
        let inherited_ambiguous_dead = self
            .inherited_ambiguous
            .iter()
            .filter(|(process, _)| is_dead(process.pid))
            .count();
        // Tombstones are not owners (`memory_process_pids` excludes
        // them), so a live process's entries split by its own liveness
        // through the other maps' pids, exactly as its rows do.
        let retired_sessions_dead = self
            .retired_sessions
            .iter()
            .filter(|((process, _), _)| is_dead(process.pid))
            .count();
        let sample_us = crate::clock::elapsed(&start)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        let dead = StateDeadLens {
            reduced_dead: counter_row(reduced_dead, size_of::<ProcessKey>(), HEAP_MAP_ENTRY),
            open_dead: counter_row(
                open_dead,
                size_of::<((ProcessKey, SessionRef), SessionInfo)>(),
                HEAP_MAP_ENTRY,
            ),
            active_ops_dead: counter_row(
                active_ops_dead,
                size_of::<((ProcessKey, SessionRef, u16), Binding)>(),
                HEAP_MAP_ENTRY,
            ),
            next_pseudonym_dead: counter_row(
                next_pseudonym_dead,
                size_of::<(ProcessKey, u64)>(),
                HEAP_MAP_ENTRY,
            ),
            find_active_dead: counter_row(
                find_active_dead,
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            pending_dead: counter_row(
                pending_dead,
                size_of::<((ProcessKey, SessionRef, u32), Pending)>(),
                HEAP_MAP_ENTRY,
            ),
            detached_dead: counter_row(
                detached_dead,
                size_of::<((ModuleId, u64, u32, u64, u64), Detached)>(),
                HEAP_MAP_ENTRY,
            ),
            inherited_ambiguous_dead: counter_row(
                inherited_ambiguous_dead,
                size_of::<(ProcessKey, SessionRef)>(),
                HEAP_MAP_ENTRY,
            ),
            retired_sessions_dead: counter_row(
                retired_sessions_dead,
                size_of::<((ProcessKey, SessionRef), u64)>(),
                HEAP_MAP_ENTRY,
            ),
        };
        (live, dead_processes, dead, sample_us)
    }

    pub fn pending_at_end(&self) -> u64 {
        ((self.pending.len() + self.detached.len()) as u64)
            .saturating_add(self.exit_retired_pending)
    }

    /// E20 test-only visit count from the last `fork_process`.
    #[cfg(test)]
    pub(crate) fn fork_op_visits(&self) -> u64 {
        self.fork_op_visits.get()
    }

    pub fn has_process_state(&self, process: ProcessKey) -> bool {
        self.has_scope_state(process, None)
    }

    /// Whether `process` still holds session-scoped state. `Some(id)` asks
    /// about one module's state only. Shares both `scoped` (session-keyed
    /// maps) and `scoped_detached` (the module-keyed async ids) with
    /// `retire_scope`, so the question and the sweep that answers it cannot
    /// disagree.
    pub(super) fn has_scope_state(&self, process: ProcessKey, module: Option<ModuleId>) -> bool {
        let owned = scoped(process, module);
        let owned_id = scoped_detached(process, module);
        self.open
            .keys()
            .any(|(owner, session)| owned(owner, session))
            || self
                .active_ops
                .keys()
                .any(|(owner, session, _)| owned(owner, session))
            || self
                .find_active
                .iter()
                .any(|(owner, session)| owned(owner, session))
            || self
                .pending
                .keys()
                .any(|(owner, session, _)| owned(owner, session))
            // A floating async id is live state — it is still joinable — and
            // now attributable, so it counts.
            || self
                .detached
                .iter()
                .any(|((id, ..), record)| owned_id(id, record))
            || self
                .inherited_ambiguous
                .iter()
                .any(|(owner, session)| owned(owner, session))
    }

    pub fn pid_has_process_state(&self, pid: u32) -> bool {
        self.reduced_histories
            .iter()
            .any(|process| process.pid == pid && self.has_process_state(*process))
    }

    pub fn templates_truncated(&self) -> bool {
        self.templates.values().any(|t| t.truncated)
    }

    pub fn mech_shapes(&self) -> &BTreeMap<u64, u32> {
        &self.mech_shapes
    }

    pub fn shape_decode_failures(&self) -> u64 {
        if !self.policy.uses_unsafe_decoders() {
            return 0;
        }
        self.mechanisms
            .iter()
            .filter(|(id, stat)| !stat.param_combos.is_empty() || self.mech_shapes.contains_key(id))
            .map(|(_, stat)| stat.init_no_shape)
            .sum()
    }

    pub fn total_shape_decode_failures(&self) -> u64 {
        if !self.policy.uses_unsafe_decoders() {
            return 0;
        }
        self.mechanisms
            .iter()
            .filter(|(id, stat)| stat.param_combos.is_empty() && self.mech_shapes.contains_key(id))
            .count() as u64
    }
}
