//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/telemetry.rs

use super::*;

impl Engine {
    /// Counter spec for this start: `None` for every non-counter policy,
    /// a sized production spec for `Counter` modes. Sizing charges nothing;
    /// preparation inside the start chain funds the charges.
    pub(in crate::discovery::engine) fn counter_spec_for_startup(
        policy: CapturePolicy,
        cpus: usize,
        reserve: SemanticResourceReserver,
    ) -> Result<Option<CounterSpec>> {
        let Some(mode) = policy.counter_mode() else {
            return Ok(None);
        };
        CounterSpec::for_production(mode, cpus, reserve)
            .map(Some)
            .map_err(|refusal| anyhow!("counter capture refused: {refusal:?}"))
    }

    /// Counter start budget: the affordable endpoint ceiling for the mode
    /// at these CPUs, from the existing preparation sizing (never a
    /// hand-written constant).
    pub(in crate::discovery::engine) fn counter_start_budget(
        mode: CounterMode,
        cpus: usize,
    ) -> Result<CounterBudget> {
        let ceiling = crate::attach::counter_banks::counter_affordable_endpoints(mode, cpus)
            .map_err(|refusal| anyhow!("counter capture refused: {refusal:?}"))?;
        let ceiling =
            u64::try_from(ceiling).map_err(|_| anyhow!("counter ceiling does not fit u64"))?;
        CounterBudget::new(ceiling).map_err(|refusal| anyhow!("{refusal}"))
    }

    /// Re-admit the retained plan under the counter start budget after the
    /// attach-preparation retain loop. Stale-view removal rebuilds the plan
    /// from the surviving views' scan inputs, which always lowers a Detailed
    /// plan; without this the session holds prepared counter banks while the
    /// Engine plan — and therefore the capture's counter owner inputs —
    /// silently leaves the Counters policy.
    pub(in crate::discovery::engine) fn restore_counters_policy_after_retain(
        &mut self,
        budget: CounterBudget,
    ) -> Result<()> {
        if matches!(
            self.publish.plan.admission_policy(),
            plan::AdmissionPolicy::Counters(kept) if kept == budget
        ) {
            return Ok(());
        }
        // Rebuilds lower Detailed plans, so a manifest-authorized
        // slot would refuse the Counters policy below. The shared
        // helper sheds that authority counters never use, keeping
        // every slot's identity and names; the budget refuses
        // before any mutation, so a refusal leaves the plan
        // untouched.
        self.publish
            .plan
            .admit_counters_under_budget(budget)
            .map_err(|refusal| anyhow!("{refusal}"))?;
        self.publish.note_plan_moved();
        Ok(())
    }

    /// CPU count behind the counter preflight: the test seam when set,
    /// otherwise the host topology.
    pub(in crate::discovery::engine) fn counter_preflight_cpus(&self) -> usize {
        #[cfg(test)]
        if let Some(cpus) = self.inputs.counter_cpus_override {
            return cpus;
        }
        aya::util::nr_cpus().unwrap_or(0)
    }

    /// Memory preflight for a counter start: the requested endpoint count
    /// must fit the kernel-map ceiling before any Session exists.
    pub(in crate::discovery::engine) fn preflight_counter_start(
        &self,
        mode: CounterMode,
        requested_endpoints: usize,
    ) -> Result<()> {
        let cpus = self.counter_preflight_cpus();
        check_counter_endpoints_fit(mode, cpus, requested_endpoints)
            .map_err(|refusal| anyhow!("{refusal}"))
    }

    /// Initial bank staging for counter captures, beside Detailed initial
    /// attach. Refusals fail the start; the attempt restore drops the
    /// session and its links.
    pub(in crate::discovery::engine) fn stage_counter_initial(
        &mut self,
        session: &mut Session,
    ) -> Result<()> {
        if self.publish.plan.counter_consumed_end() as usize == self.publish.plan.slots.len() {
            // Nothing fresh: an empty capture proceeds unstaged.
            return Ok(());
        }
        let reserve = self.counter_reserver();
        match session.stage_counter_growth(&mut self.publish.plan, &self.publish.pinned, &reserve) {
            BankPublication::Published { .. } => Ok(()),
            publication => Err(anyhow!(
                "{}",
                counter_staging_refusal_text(&publication, session.last_counter_stage_check())
            )),
        }
    }

    /// Test-only state injection for Engine-driven counter cells: a
    /// discovery-shaped Engine (scope, views, plan, pins, modules) without
    /// running discovery. Production builds discovery through
    /// `discover_plan`, which derives the plan FROM the modules; the seam
    /// enforces the same invariant: every plan key must be re-observable
    /// from an owning module entry, or the first loader-arming rebuild
    /// legitimately retires it and counter staging refuses Topology on the
    /// all-inactive plan.
    #[cfg(test)]
    pub(crate) fn inject_counter_start_state_for_test(
        &mut self,
        scope: Scope,
        views: Vec<ProcessView>,
        mut plan: plan::AttachPlan,
        pinned: PinnedObjects,
        modules: Vec<ReconciledModule>,
    ) {
        let owned: BTreeSet<(PinnedObjectId, u64)> = modules
            .iter()
            .flat_map(|module| {
                module
                    .scanned
                    .tables
                    .iter()
                    .zip(module.entry_objects.iter())
                    .flat_map(|(table, ids)| {
                        table
                            .entries
                            .iter()
                            .zip(ids.iter())
                            .map(|(entry, object)| (*object, entry.file_offset))
                    })
            })
            .collect();
        for slot in &plan.slots {
            assert!(
                owned.contains(&(slot.object, slot.file_offset)),
                "injected counter plan slot {} ({:?}@0x{:x}) has no owning module entry; \
                 loader arming would retire it",
                slot.index,
                slot.object,
                slot.file_offset
            );
        }
        // Discovery allocates stable module IDs during admission; the seam
        // must too, or capture-facts publication cannot resolve them.
        let losses = self
            .publish
            .capture_facts
            .bind_plan_module_ids(&mut plan, &modules, &self.inputs.manifests, &pinned)
            .expect("injected counter modules bind stable module IDs");
        assert!(
            losses.is_empty(),
            "injected counter plans are consistent by construction"
        );
        self.inputs.scope = scope;
        self.view_table.views = views;
        self.publish.plan = plan;
        self.publish.pinned = pinned;
        self.publish.modules = modules;
        self.refresh_held_view_ids();
        self.publish.note_plan_moved();
    }

    /// Test-only counter growth step through the production apply path:
    /// builds the candidate for these fresh slots and applies it. Returns
    /// completions, static failures, and the cumulative counter PARTIAL
    /// reasons.
    #[cfg(test)]
    pub(crate) fn apply_counter_growth_for_test(
        &mut self,
        session: &mut dyn EngineSession,
        plan: plan::AttachPlan,
        new: Vec<plan::Slot>,
        pinned: PinnedObjects,
    ) -> Result<(usize, usize, Vec<String>)> {
        // Production candidates evolve from committed pins (absorb), so
        // loader contexts always resolve; bare fresh pins would trip the
        // missing-contexts admission and stage nothing.
        let mut candidate_pins = self.publish.pinned.clone();
        for skip in candidate_pins.absorb(pinned) {
            self.mark_partial(&skip.subject, &skip.reason);
        }
        let candidate = LiveCandidate {
            pinned: candidate_pins,
            modules: Vec::new(),
            plan,
            delta: plan::AttachDelta {
                new,
                replace: Vec::new(),
                retire: Vec::new(),
            },
            views: BTreeSet::new(),
            corroboration: Vec::new(),
            manifest_fallbacks: Vec::new(),
            selection_claims: BTreeMap::new(),
            selection_tables: BTreeMap::new(),
            selection_admission: None,
            manifest_selection_admissions: Vec::new(),
            manifest_inventory_slots: BTreeMap::new(),
            loader_plan_proof: None,
            exec_preservations: Vec::new(),
            exec_completions: Vec::new(),
            built_by_full_rebuild: false,
            modules_unchanged: false,
        };
        let mut additions_allowed = true;
        let outcome =
            self.apply_candidate(session, candidate, &mut additions_allowed, false, &[])?;
        let partials = self
            .publish
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject.contains("counter"))
            .map(|skip| skip.reason.clone())
            .collect();
        Ok((
            outcome.static_completions.len(),
            outcome.static_failures.len(),
            partials,
        ))
    }
}
