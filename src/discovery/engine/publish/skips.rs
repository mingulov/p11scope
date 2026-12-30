//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/publish.rs
//! The filed skips: one record lives in the counters, in the plan and in
//! the published history, so filing and withdrawing it is done here only.

use super::*;

/// The report folds many steps into one row; the explicit diagnostics switch
/// says which step filed a new one. With `-v` the operator is told of those
/// the report can call only `DISCOVERY_UNAVAILABLE`: their texts can name a
/// path or a process, so they go to the operator's own stderr alone. Each gap
/// is told once in a capture.
pub(in crate::discovery::engine) fn report_new_gaps(
    told: &mut BTreeSet<(String, String)>,
    now: &[Skipped],
) {
    let all = crate::run::capture_diagnostics_env_on();
    if !all && !crate::run::capture_diagnostics_on() {
        return;
    }
    let unnamed = |skip: &Skipped| {
        crate::render::capture_skipped_out(skip).reason
            == crate::report_reasons::DISCOVERY_UNAVAILABLE
    };
    for skip in untold_gaps(told, now) {
        if all || unnamed(skip) {
            let text = format!("{}: {}", skip.subject, skip.reason);
            let text = crate::render::escape_controls(&text);
            let _ = crate::sink::try_stderr_line(&format!("p11scope: gap filed: {text}"));
        }
    }
}

/// The gaps of `now` that were not told yet; they are told from here on.
pub(in crate::discovery::engine) fn untold_gaps<'a>(
    told: &mut BTreeSet<(String, String)>,
    now: &'a [Skipped],
) -> Vec<&'a Skipped> {
    now.iter()
        .filter(|skip| told.insert(scan_gap_key(skip)))
        .collect()
}

impl PublishState {
    /// Files one skip under its dedup key, newest text winning, and dirties
    /// the publication inputs: the batch-tail merge folds the filed skips
    /// into the published history, so any marker (even a dedup hit after a
    /// real mutation, like a repeated eviction message) counts as a change.
    pub(in crate::discovery::engine) fn file_skip(&mut self, skip: Skipped) {
        skip_dedup::object_skips_upsert(&mut self.counters.object_skips, skip);
        self.note_mutation();
    }

    /// [`Self::file_skip`] for a scan's skips: only a skip that changed
    /// something dirties the inputs.
    pub(in crate::discovery::engine) fn file_scan_skip(&mut self, skip: Skipped) {
        if skip_dedup::object_skips_upsert(&mut self.counters.object_skips, skip) {
            self.note_mutation();
        }
    }

    /// Files a typed deferral: a later count replaces the earlier one.
    pub(in crate::discovery::engine) fn file_deferral(
        &mut self,
        skip: Skipped,
        shape: skip_dedup::DeferralShape,
    ) {
        skip_dedup::object_skips_upsert_deferral(&mut self.counters.object_skips, skip, shape);
        self.note_mutation();
    }

    /// Files a skip whose exact text is not filed yet; `false` when it was.
    pub(in crate::discovery::engine) fn file_exact_skip(&mut self, skip: Skipped) -> bool {
        if self.counters.object_skips.contains(&skip) {
            return false;
        }
        self.counters.object_skips.push(skip);
        true
    }

    /// Files a skip the caller already deduplicated.
    pub(in crate::discovery::engine) fn append_skip(&mut self, skip: Skipped) {
        self.counters.object_skips.push(skip);
    }

    /// Adds a skip the caller already deduplicated to the committed plan.
    pub(in crate::discovery::engine) fn append_plan_skip(&mut self, skip: Skipped) {
        self.plan.skipped.push(skip);
    }

    /// A gap found after the last merge: no later merge carries it, so it is
    /// filed into the counters, the plan and the history at once.
    pub(in crate::discovery::engine) fn file_late_gap(&mut self, gap: Skipped) {
        self.file_exact_skip(gap.clone());
        if !self.plan.skipped.contains(&gap) {
            self.plan.skipped.push(gap.clone());
        }
        self.file_loss(gap);
    }

    /// The postponed work this record named was completed later: the record
    /// leaves every place it was filed in. `false` when it was in none.
    pub(in crate::discovery::engine) fn withdraw_skip(&mut self, record: &Skipped) -> bool {
        let in_history = self
            .capture_facts
            .visible_history_mut()
            .losses
            .remove(&scan_gap_key(record))
            .is_some();
        self.withdraw_unpublished_skip(record) || in_history
    }

    /// [`Self::withdraw_skip`] for a record that never reaches the history.
    pub(in crate::discovery::engine) fn withdraw_unpublished_skip(
        &mut self,
        record: &Skipped,
    ) -> bool {
        let before = self.counters.object_skips.len() + self.plan.skipped.len();
        self.counters.object_skips.retain(|skip| skip != record);
        self.plan.skipped.retain(|skip| skip != record);
        self.counters.object_skips.len() + self.plan.skipped.len() != before
    }

    /// Folds the filed skips into the committed plan; `true` when its skip
    /// list changed. Deferred publication shares this with the full path: a
    /// changed list means the merge would fold newly visible loss, so the
    /// commit must publish.
    pub(in crate::discovery::engine) fn fold_skips(&mut self) -> bool {
        let before = self.plan.skipped.clone();
        record_object_skips(
            &mut self.plan,
            &self.counters.object_skips,
            &self.capture_facts.visible_history().modules,
        );
        report_new_gaps(&mut self.capture_facts.told_gaps, &self.plan.skipped);
        self.plan.skipped != before
    }

    /// Folds the filed skips into a plan that is not committed yet.
    pub(in crate::discovery::engine) fn fold_skips_into(&mut self, plan: &mut plan::AttachPlan) {
        record_object_skips(
            plan,
            &self.counters.object_skips,
            &self.capture_facts.visible_history().modules,
        );
        // A plan that is never committed has gaps of its own.
        report_new_gaps(&mut self.capture_facts.told_gaps, &plan.skipped);
    }

    /// Files the first rebuild's skips into its plan: its counters are not
    /// committed yet.
    pub(in crate::discovery::engine) fn record_skips_into(
        &self,
        plan: &mut plan::AttachPlan,
        skips: &[Skipped],
    ) {
        record_object_skips(plan, skips, &self.capture_facts.visible_history().modules);
    }

    /// Builds the first rebuild's plan without the gaps already answered.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn build_current_plan(
        &self,
        modules: &[ReconciledModule],
        manifests: &[Manifest],
        prearm: &[plan::PrearmPlanPiece],
        pinned: &PinnedObjects,
        counters: &mut DiscoveryCounters,
        corroborated: &BTreeSet<PinnedObjectId>,
        identity_mismatches: usize,
        manifest_fallbacks: usize,
        broad_admit: bool,
        admission_scope: plan::AdmissionScope,
        counter_hint: bool,
        detailed_slots: u32,
    ) -> Result<plan::AttachPlan> {
        initial_plan::build_current_plan(
            modules,
            manifests,
            prearm,
            pinned,
            counters,
            &self.capture_facts.visible_history().modules,
            corroborated,
            identity_mismatches,
            manifest_fallbacks,
            broad_admit,
            admission_scope,
            counter_hint,
            detailed_slots,
        )
    }

    /// A gap the published history keeps, first text winning.
    pub(in crate::discovery::engine) fn file_loss(&mut self, gap: Skipped) {
        self.capture_facts
            .visible_history_mut()
            .losses
            .entry(scan_gap_key(&gap))
            .or_insert(gap);
    }

    /// Adds a finished scan's time, availability and retry noise; `true`
    /// when this is the first scan that could not read target memory.
    pub(in crate::discovery::engine) fn absorb_scan(&mut self, scan: &DiscoveryCounters) -> bool {
        let first_unavailable =
            scan.scan_unavailable.is_some() && self.counters.scan_unavailable.is_none();
        self.counters.scan_unavailable = self.counters.scan_unavailable.or(scan.scan_unavailable);
        self.counters.scan_ms = self.counters.scan_ms.saturating_add(scan.scan_ms);
        self.counters.noise.merge(&scan.noise);
        first_unavailable
    }

    /// A race the capture expects: counted per class, never a gap row.
    pub(in crate::discovery::engine) fn note_noise(&mut self, subject: &str, reason: &str) {
        self.counters.noise.note_skip(subject, reason);
    }

    /// The gap of a member that could not be read; `None` when it had ended.
    pub(in crate::discovery::engine) fn unreadable_member(
        &mut self,
        pid: u32,
        gone: bool,
        detail: &str,
    ) -> Option<Skipped> {
        unreadable_member_skip(pid, gone, detail, &mut self.counters.noise)
    }

    /// Hands over the retry noise counted so far and starts from zero.
    pub(in crate::discovery::engine) fn take_noise(&mut self) -> DiscoveryNoiseAggregator {
        std::mem::take(&mut self.counters.noise)
    }
}

impl Engine {
    /// A gap was settled later: its row leaves every book, or the report
    /// stays partial. `false` when publication held none.
    pub(in crate::discovery::engine) fn withdraw_gap(&mut self, row: &Skipped) -> bool {
        self.cgroup.withdraw_base_skip(row);
        self.view_table.withdraw_scan_skip(row);
        self.publish.withdraw_skip(row)
    }
}
