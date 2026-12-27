//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics.rs

use super::*;

impl State {
    pub fn new(plan: &AttachPlan) -> Self {
        Self::with_policy(plan, CapturePolicy::Allowlisted)
    }

    pub(crate) fn for_capture(
        plan: &AttachPlan,
        policy: CapturePolicy,
        domain: crate::events::EventsDomain,
    ) -> Self {
        let mut state = Self::with_policy(plan, policy);
        state.events_domain = Some(domain);
        state
    }

    pub(crate) fn accepts_domain(&self, domain: u64) -> bool {
        self.events_domain
            .as_ref()
            .is_none_or(|anchor| anchor.id() == domain)
    }

    pub fn with_policy(plan: &AttachPlan, policy: CapturePolicy) -> Self {
        Self::with_key_limit(plan, policy, MAX_STATE_KEYS)
    }

    #[cfg(test)]
    pub(crate) fn with_limit(plan: &AttachPlan, limit: usize) -> Self {
        Self::with_key_limit(plan, CapturePolicy::Allowlisted, limit)
    }

    pub(super) fn with_key_limit(
        plan: &AttachPlan,
        policy: CapturePolicy,
        state_key_limit: usize,
    ) -> Self {
        Self {
            policy,
            events_domain: None,
            slots: slot_metadata(plan),
            followed: crate::plan::PlanFence::snapshot(plan).ok(),
            reduced_histories: BTreeSet::new(),
            next_pseudonym: BTreeMap::new(),
            open: BTreeMap::new(),
            active_ops: BTreeMap::new(),
            find_active: BTreeSet::new(),
            inherited_ambiguous: BTreeSet::new(),
            runs: BTreeMap::new(),
            pending: BTreeMap::new(),
            detached: BTreeMap::new(),
            sequence: 0,
            mechanisms: BTreeMap::new(),
            templates: BTreeMap::new(),
            logins: BTreeMap::new(),
            sessions: SessionStats::default(),
            cgroups: BTreeMap::new(),
            cgroup_label_root: None,
            cgroup_retained_paths: BTreeMap::new(),
            orphan_ops: 0,
            unmatched_closes: 0,
            exit_retired_pending: 0,
            retired_sessions: BTreeMap::new(),
            retired_session_evictions: 0,
            evidence: SemanticEvidence::default(),
            mech_shapes: BTreeMap::new(),
            state_key_limit,
            state_keys: 0,
            #[cfg(test)]
            fork_op_visits: std::cell::Cell::new(0),
        }
    }

    /// Whether the last plan sync described this slot.
    #[cfg(test)]
    pub(crate) fn knows_slot(&self, index: usize) -> bool {
        self.slots.get(index).is_some_and(Option::is_some)
    }

    /// Whether events are read by `plan` as it is now. The answer comes from
    /// the plan itself, so no step that changes it can forget to say so.
    pub(crate) fn follows(&self, plan: &AttachPlan) -> bool {
        self.followed
            .as_ref()
            .is_some_and(|fence| fence.check(plan).is_ok())
    }

    /// Replaces the plan snapshot used for future events. A descriptor or
    /// ownership change invalidates any semantic state that the old slot may
    /// have produced, so it is purged before this method returns.
    pub fn sync_plan(&mut self, plan: &AttachPlan) {
        let slots = slot_metadata(plan);
        let mut affected = BTreeSet::new();
        let mut hidden_ambiguity = false;
        for (index, previous) in self.slots.iter().enumerate() {
            let Some(previous) = previous else {
                continue;
            };
            let next = slots.get(index).and_then(Option::as_ref);
            hidden_ambiguity |= previous.semantics
                != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                && next.is_some_and(|next| {
                    next.semantics == p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                })
                && plan.slots.get(index).is_some_and(|slot| {
                    slot.descriptor_index != 0
                        && slot.semantics != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
                        && slot.module_ids.len() < 2
                        && plan.slot_is_module_ambiguous(slot.index)
                });
            if slot_semantics_changed(previous, next) {
                affected.extend(previous.module_ids.iter().copied());
                if let Some(next) = next {
                    affected.extend(next.module_ids.iter().copied());
                }
            }
        }
        if hidden_ambiguity {
            affected.extend(
                self.slots
                    .iter()
                    .chain(&slots)
                    .flatten()
                    .flat_map(|slot| slot.module_ids.iter().copied()),
            );
        }
        self.slots = slots;
        self.followed = crate::plan::PlanFence::snapshot(plan).ok();
        self.purge_modules(&affected);
    }

    /// Removes state attached to the listed modules across every observed
    /// process without manufacturing close/reconciliation events. The
    /// derived semantic aggregates are intentionally cleared too: they
    /// are capture-wide aggregates, so retaining them could preserve
    /// facts from a downgraded descriptor. Kernel aggregate counters
    /// remain in their BPF maps.
    pub fn purge_modules(&mut self, modules: &BTreeSet<ModuleId>) {
        if modules.is_empty() {
            return;
        }
        let mut processes = BTreeSet::new();
        processes.extend(self.reduced_histories.iter().copied());
        processes.extend(self.next_pseudonym.keys().copied());
        processes.extend(self.open.keys().map(|(process, _)| *process));
        processes.extend(self.active_ops.keys().map(|(process, _, _)| *process));
        processes.extend(self.find_active.iter().map(|(process, _)| *process));
        processes.extend(self.inherited_ambiguous.iter().map(|(process, _)| *process));
        processes.extend(self.pending.keys().map(|(process, _, _)| *process));
        processes.extend(self.detached.values().map(|detached| detached.process));
        let mut changed = false;
        for process in processes {
            for module in modules {
                changed |= self.clear_scope(process, Some(*module), false) != 0;
            }
        }
        self.forget_runs(|_, module| modules.contains(module));
        // Tombstones are per-session facts like the open rows: drop the
        // purged modules' share (a post-purge close must not match a
        // pre-purge tombstone once the aggregates below reset).
        let tombstones_before = self.retired_sessions.len();
        self.retired_sessions
            .retain(|(_, session), _| !modules.contains(&session.module));
        changed |= self.retired_sessions.len() != tombstones_before;
        changed |= !self.mechanisms.is_empty()
            || !self.templates.is_empty()
            || !self.logins.is_empty()
            || !self.cgroups.is_empty()
            || self.sessions != SessionStats::default()
            || self.orphan_ops != 0
            || self.unmatched_closes != 0;
        self.mechanisms.clear();
        self.templates.clear();
        self.logins.clear();
        self.cgroups.clear();
        // Retained sightings name rows: a purge retires them with the
        // rows, so a fresh row re-resolves instead of inheriting a
        // purged path.
        self.cgroup_retained_paths.clear();
        self.sessions = SessionStats::default();
        self.orphan_ops = 0;
        self.unmatched_closes = 0;
        // The retired gap count names pre-purge rows, like the aggregates
        // above; the purge's reconciliation names the reset.
        self.exit_retired_pending = 0;
        self.evidence.state_reconciliations = self
            .evidence
            .state_reconciliations
            .saturating_add(u64::from(changed));
    }

    // ponytail: admissions are a per-capture budget, widened to
    // 262,144 keys after kind churn exhausted 16K (only 98 of 451 pods
    // kept cgroup rows). Live entries (open sessions, active ops, find
    // state, per-process pseudonym counters) return their key to the
    // budget where they are removed, so short-lived churn cannot spend
    // it; report rows (histories, mechanisms, templates, logins,
    // cgroups) stay kept and stay counted. Revisit if long captures
    // routinely exhaust this bound with new report rows.
    //
    // The enforced limit, published so a report names its own budget.
    pub(crate) fn key_limit(&self) -> usize {
        self.state_key_limit
    }

    pub(super) fn admit(&mut self, new_keys: usize) -> bool {
        if new_keys == 0 {
            return true;
        }
        match self.state_keys.checked_add(new_keys) {
            Some(total) if total <= self.state_key_limit => {
                self.state_keys = total;
                true
            }
            _ => {
                self.evidence.semantic_state_drops =
                    self.evidence.semantic_state_drops.saturating_add(1);
                false
            }
        }
    }

    /// Returns `freed` live-state keys to the admission budget. Callers
    /// pass the entries actually removed, so each live entry holds its
    /// key only while retained; saturating, so map surgery the budget
    /// never admitted cannot underflow it. Report rows are never
    /// released: they stay counted and — outside `purge_modules`
    /// reconciliation, which drops them without refund — kept.
    pub(super) fn release_keys(&mut self, freed: usize) {
        self.state_keys = self.state_keys.saturating_sub(freed);
    }

    #[cfg(test)]
    pub(super) fn retained_dynamic_keys(&self) -> usize {
        self.reduced_histories.len()
            + self.next_pseudonym.len()
            + self.open.len()
            + self.active_ops.len()
            + self.find_active.len()
            + self.inherited_ambiguous.len()
            + self.runs.len()
            + self.mechanisms.len()
            + self
                .mechanisms
                .values()
                .map(|stat| stat.param_combos.len())
                .sum::<usize>()
            + self
                .mechanisms
                .values()
                .map(|stat| stat.by_module.len())
                .sum::<usize>()
            + self.templates.len()
            + self
                .templates
                .values()
                .map(|stat| stat.attr_types.len())
                .sum::<usize>()
            + self.logins.len()
            + self.cgroups.len()
            + self
                .cgroups
                .values()
                .map(|stat| stat.mechanisms.len())
                .sum::<usize>()
    }

    pub fn set_mech_shapes(&mut self, mech_shapes: BTreeMap<u64, u32>) {
        self.mech_shapes = mech_shapes;
    }
}
