//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// The provider-information join and what it has disclosed.
    pub(crate) struct InfoLane {
        /// Whether `--key-operations` was requested for this run (text
        /// only: the snapshot distinguishes "requested but unavailable"
        /// from "off"). Set once at run setup; harnesses leave it false.
        key_operations_requested: bool,
        /// Whether `--key-sizes` was requested for this run (v0.8.0
        /// keymeta): the journal length programs load and link, the
        /// stash reserves fully, the Joint key-use reducer admits
        /// length evidence and the text renderer shows sizes. Set once
        /// at run setup beside `key_operations_requested`; harnesses
        /// leave it false.
        key_sizes_requested: bool,
        /// Whether `--provider-info` was requested for this run (text
        /// only: the snapshot distinguishes "requested but none
        /// observed" from "off"). Set once at run setup beside
        /// `key_operations_requested`; harnesses leave it false.
        provider_info_requested: bool,
        /// Keymeta Task 7 (spec §17.5): the INFO join, fed by the
        /// session drain (decoded records with resolved module, caller
        /// and instance) and the attach-side gaps.
        info_join: crate::inventory_provider_info::InfoJoin,
        /// Keymeta Task 7 (spec §17.4): retained endpoints whose INFO
        /// kind a later pass revoked. Their rows are rejected at ingest
        /// (the alias gap was already counted at revocation). Bounded by
        /// the endpoint budget; entries never leave.
        info_revoked: BTreeSet<u32>,
        /// Keymeta Task 7 (spec §17.5): pair-uniqueness probes for INFO
        /// attribution (work pin: at most one per decoded row that needs
        /// a lookup — token/mechanism rows with a bound caller;
        /// provider and unavailable rows probe nothing).
        info_attribution_probes: u64,
        /// Keymeta Task 7 (spec §17.4): saturating run totals of the
        /// six INFO evidence cells, reported once per nonzero category
        /// at the terminal cut — through the terminal gap headroom, so
        /// a saturated generic log never loses them.
        info_evidence_totals: [u64; 6],
        /// Keymeta Task 7 (spec §17.5): the stop already disclosed its
        /// queued-but-unfolded departed INFO folds, once per run.
        info_fold_deferred_disclosed: bool,
        /// Keymeta Task 7 (spec §17.4): the last INFO quantum's cut
        /// outcome, carried independently of terminal eligibility so
        /// an unsettled stop still discloses its cut and run totals.
        info_last_cut: Option<InfoCutOutcome>,
        /// Keymeta Task 7 (spec §17.4): whether any INFO quantum this
        /// run observed anything — sticky, so an expired final quantum
        /// with no fresh readings never erases an earlier observation
        /// from the terminal cut. Quiet runs (P0 included) stay false.
        info_observed_any: bool,
        /// Keymeta Task 7 (spec §17.4): the terminal INFO cut and run
        /// totals already staged, once per run.
        info_cut_disclosed: bool,
        /// Keymeta Task 7 (spec §17.4): the last INFO quantum arrived as
        /// a terminal batch, so its classification is handled even when
        /// it stages no rows (a healthy settled cut stays quiet through
        /// Finish instead of relabelling as unsettled). Finish falls back
        /// only when the last cut was provisional.
        info_last_cut_terminal: bool,
        /// Whether the terminal/stop-time gap phase has flipped (mirrors
        /// the registry's phase for INFO's own headroom budget).
        terminal_phase_entered: bool,
        /// Stop-time per-quantum INFO evidence rows staged since the
        /// phase flipped: capped so the terminal aggregates keep their
        /// reserved headroom slots (the deltas still accumulate into
        /// the run totals, which the cut reports).
        info_stop_evidence_rows: usize,
    }
}

impl InfoLane {
    pub(crate) fn new() -> Self {
        Self {
            key_operations_requested: false,
            key_sizes_requested: false,
            provider_info_requested: false,
            info_join: crate::inventory_provider_info::InfoJoin::new(),
            info_revoked: BTreeSet::new(),
            info_attribution_probes: 0,
            info_evidence_totals: [0; 6],
            info_fold_deferred_disclosed: false,
            info_last_cut: None,
            info_observed_any: false,
            info_cut_disclosed: false,
            info_last_cut_terminal: false,
            terminal_phase_entered: false,
            info_stop_evidence_rows: 0,
        }
    }

    pub(crate) fn join_mut(&mut self) -> &mut crate::inventory_provider_info::InfoJoin {
        &mut self.info_join
    }

    /// The endpoint no longer reports provider information: its rows are
    /// refused from now on.
    pub(crate) fn revoke(&mut self, endpoint: EndpointId) {
        self.info_revoked.insert(endpoint.0);
    }
}

/// Shared-headroom rows held back from INFO detail for other
/// stop-time diagnostics (spec §17.4): stop-time per-quantum
/// evidence rows yield past this many shared slots, so a failure
/// diagnostic staged beside them still retains. The terminal INFO
/// aggregates themselves (cut, run totals, deferred fold) ride the
/// dedicated aggregate headroom above the shared reserve.
const INFO_TERMINAL_DETAIL_HOLDBACK: usize = 5;

/// One INFO quantum's terminal-cut outcome, carried independently
/// of terminal eligibility so an unsettled stop still discloses
/// its cut and totals at Finish. Run-wide: the INFO ring has a
/// single producer per run.
#[derive(Debug, Clone)]
pub(super) struct InfoCutOutcome {
    pub(super) observed: bool,
    pub(super) retired: bool,
    pub(super) complete: bool,
    produced_fresh: bool,
    pub(super) failure: Option<String>,
    produced_error: Option<String>,
    loss: u64,
    consumed: u64,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Record the run's `--key-operations` request for snapshot text.
    pub(crate) fn set_key_operations_requested(&mut self, requested: bool) {
        self.info.key_operations_requested = requested;
    }

    /// Whether `--key-operations` was requested for this run.
    pub(crate) fn key_operations_requested(&self) -> bool {
        self.info.key_operations_requested
    }

    /// Record the run's `--key-sizes` request for the journal lane,
    /// and pose it on the Joint key-use reducer (off-mode lengths
    /// drop with `size_inference_off`, never as absent evidence).
    pub(crate) fn set_key_sizes_requested(&mut self, requested: bool) {
        self.info.key_sizes_requested = requested;
        self.registry.set_joint_key_sizes(requested);
    }

    /// Whether `--key-sizes` was requested for this run.
    pub(crate) fn key_sizes_requested(&self) -> bool {
        self.info.key_sizes_requested
    }

    /// Record the run's `--provider-info` request for snapshot text.
    pub(crate) fn set_provider_info_requested(&mut self, requested: bool) {
        self.info.provider_info_requested = requested;
    }

    /// Whether `--provider-info` was requested for this run.
    pub(crate) fn provider_info_requested(&self) -> bool {
        self.info.provider_info_requested
    }

    /// Record the run's `--provider-info` request on the attach set
    /// (spec §17.7): later absorbs recognize info functions only
    /// when set. Already-absorbed endpoints keep their kinds.
    pub(crate) fn set_info_capture(&mut self, capture: bool) {
        self.attach_set.set_info_capture(capture);
    }

    /// Latch the sizes-unavailable mode after the sizes-off journal
    /// retry seated: the flag was on but the sizes lane failed to
    /// start, so the Joint key-use reducer drops lengths with
    /// `key_sizes_unavailable`, never the needs-flag reason.
    pub(crate) fn note_key_sizes_unavailable(&mut self) {
        self.registry.set_joint_key_sizes_unavailable();
    }

    /// Keymeta Task 7 evidence cell name (spec §17.4): the stable
    /// per-category identity shared by per-quantum deltas and the
    /// terminal run totals, so oracles parse one vocabulary.
    pub(super) fn info_evidence_cell_name(index: usize) -> Option<&'static str> {
        match u32::try_from(index).ok() {
            Some(p11scope_ebpf_common::INFO_EVIDENCE_INSERT_FAILURES) => {
                Some("stash insert failure")
            }
            Some(p11scope_ebpf_common::INFO_EVIDENCE_UNMATCHED_RETURNS) => Some("unmatched return"),
            Some(p11scope_ebpf_common::INFO_EVIDENCE_NESTED_OVERWRITES) => Some("nested overwrite"),
            Some(p11scope_ebpf_common::INFO_EVIDENCE_STASH_MISMATCHES) => Some("stash mismatch"),
            Some(p11scope_ebpf_common::INFO_EVIDENCE_RING_LOSS) => Some("info ring loss"),
            Some(p11scope_ebpf_common::INFO_EVIDENCE_ABANDONED_CALLS) => {
                Some("abandoned in-flight call")
            }
            _ => None,
        }
    }

    /// Stages what the binder decided since the last call: decided rows,
    /// then proven exec transitions, then the census.
    /// Keymeta Task 7 (spec §17.4, §17.5): decode one INFO quantum,
    /// resolve endpoint → module and the header identity → caller
    /// incarnation, and fold each row into the join with the proved
    /// instance where exactly one exists. Bound rows join; unbound
    /// and zero identities refuse with the named counted
    /// `info_caller_unavailable` gap; records naming no admitted
    /// module, undecodable records, unreadable-ring failures and
    /// terminal backlog cuts note registry gaps and drop.
    /// Multi-module endpoints ingest under each admitted module
    /// (identical library facts, both true).
    pub(super) fn ingest_info_batch(&mut self, batch: &crate::attach::capture::InfoBatch) {
        use crate::inventory_provider_info::decode_info_record;
        use p11scope_ebpf_common::inventory_info::{INFO_KIND_PROVIDER, INFO_STATUS_UNAVAILABLE};
        let mut unresolvable = 0u64;
        let mut malformed = batch.malformed;
        for raw in &batch.records {
            let Ok(record) = decode_info_record(raw) else {
                malformed = malformed.saturating_add(1);
                continue;
            };
            // Revoked endpoints (a later pass proved their names
            // aliased): reject outstanding rows. The alias gap was
            // already counted once at revocation.
            if self.info.info_revoked.contains(&record.endpoint) {
                continue;
            }
            let modules = match self.resolve_info_modules(record.endpoint) {
                Ok(modules) => modules,
                Err(()) => {
                    unresolvable = unresolvable.saturating_add(1);
                    continue;
                }
            };
            let caller = (record.task_cookie != 0 && record.exec_id != 0).then(|| {
                self.binder.bound_caller_for_image(
                    batch.domain,
                    DomainCookie::new(batch.domain, record.task_cookie),
                    record.exec_id,
                )
            });
            let caller = caller.flatten();
            for module in modules {
                // Provider rows publish regardless of caller and
                // unavailable rows join to nothing, so neither
                // needs instance attribution; every other row
                // probes the registry's mutation-maintained pair
                // map directly (one lookup per row, never a
                // registry scan).
                let instance = if record.status == INFO_STATUS_UNAVAILABLE
                    || record.kind == INFO_KIND_PROVIDER
                {
                    None
                } else {
                    caller.and_then(|caller| {
                        let unique = self.registry.instance_pair_unique(caller, module);
                        self.info.info_attribution_probes =
                            self.info.info_attribution_probes.saturating_add(1);
                        unique
                    })
                };
                self.info
                    .info_join
                    .ingest(&record, module, caller, instance);
            }
        }
        if unresolvable > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason: format!("{unresolvable} info record(s) named no admitted module; dropped"),
                budget: None,
                units: None,
            });
        }
        if malformed > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason: format!("{malformed} info record(s) failed validation; dropped"),
                budget: None,
                units: None,
            });
        }
        if let Some(failure) = batch.failure.as_deref() {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason: format!("info ring unreadable: {failure}"),
                budget: None,
                units: None,
            });
        }
        // Keymeta Task 7 evidence (spec §17.4, never silent): the
        // stash-level counts since the last quantum reach the
        // operator as counted diagnostics; a failed cell read
        // reports its cause instead of hiding behind zeros. Every
        // delta also lands in the saturating run totals, which the
        // terminal cut reports once per nonzero category.
        for (index, delta) in batch.evidence_delta.iter().enumerate() {
            self.info.info_evidence_totals[index] =
                self.info.info_evidence_totals[index].saturating_add(*delta);
            if *delta == 0 {
                continue;
            }
            let Some(what) = Self::info_evidence_cell_name(index) else {
                continue;
            };
            // Stop-time per-quantum evidence detail yields its rows
            // past the headroom budget: the deltas already landed in
            // the run totals above, which the terminal cut reports.
            // Failure diagnostics below never yield.
            if self.info.terminal_phase_entered {
                if self.info.info_stop_evidence_rows
                    >= TERMINAL_GAP_RESERVE - INFO_TERMINAL_DETAIL_HOLDBACK
                {
                    continue;
                }
                self.info.info_stop_evidence_rows += 1;
            }
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason: format!("info evidence: {delta} {what}(s)"),
                budget: None,
                units: None,
            });
        }
        if let Some(error) = batch.evidence_error.as_deref() {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason: format!("info evidence unreadable: {error}"),
                budget: None,
                units: None,
            });
        }
        // Every quantum's cut outcome carries to the stop,
        // independently of terminal eligibility, so an unsettled
        // cut still discloses at Finish. Mid-run batches stay
        // provisional (registry gaps never retract). Observation
        // presence is run-wide: an expired final quantum keeps the
        // run's earlier observation while the counts stay the last
        // batch's stale readings.
        let batch_observed = batch.produced_fresh
            || batch.produced_error.is_some()
            || !batch.records.is_empty()
            || batch.produced > 0
            || batch.consumed > 0
            || batch.malformed > 0
            || batch.failure.is_some()
            || batch.evidence_delta.iter().any(|delta| *delta > 0)
            || batch.evidence_error.is_some();
        self.info.info_observed_any |= batch_observed;
        let cut = InfoCutOutcome {
            observed: self.info.info_observed_any,
            retired: batch.retired,
            complete: batch.complete,
            produced_fresh: batch.produced_fresh,
            failure: batch.failure.clone(),
            produced_error: batch.produced_error.clone(),
            loss: batch.loss,
            consumed: batch.consumed,
        };
        // Terminal cut (spec §17.4): the session's last INFO quantum
        // over settled retirement discloses here; an unsettled stop
        // discloses its provisional cut at Finish instead. A terminal
        // arrival marks its classification handled even when it stages
        // no rows, so a healthy settled cut never relabels.
        if batch.terminal && self.stage_info_cut(&cut) {
            self.info.info_cut_disclosed = true;
        }
        self.info.info_last_cut_terminal = batch.terminal;
        self.info.info_last_cut = Some(cut);
    }

    /// The terminal-cut reason for one INFO cut outcome (spec §17.4):
    /// the last quantum reports its observed backlog, never certified
    /// loss — exact loss is unproven without producer quiescence
    /// (D3), which Inventory FD retirement does not supply. Cuts
    /// without any INFO observation (P0, or a quiet run) stay quiet,
    /// as does a retired, complete, fresh cut with zero backlog.
    pub(super) fn info_cut_reason(cut: &InfoCutOutcome) -> Option<String> {
        if !cut.observed {
            return None;
        }
        if !cut.retired {
            return Some(format!(
                "info terminal incomplete: retirement unsettled; backlog {} observed \
                 (loss unproven)",
                cut.loss
            ));
        }
        if !cut.complete {
            let cause = cut
                .failure
                .as_deref()
                .unwrap_or("drain bound or deadline reached");
            return Some(format!(
                "info terminal incomplete: {cause}; backlog {} observed (loss unproven)",
                cut.loss
            ));
        }
        if !cut.produced_fresh {
            let cause = cut.produced_error.as_deref().unwrap_or("unreadable");
            return Some(format!(
                "info terminal unavailable: produced counter {cause}; consumed {} observed \
                 (loss unproven)",
                cut.consumed
            ));
        }
        if cut.loss > 0 {
            return Some(format!(
                "info terminal backlog: {} record(s) observed at cut (loss unproven)",
                cut.loss
            ));
        }
        None
    }

    /// One INFO terminal cut: the backlog row plus the run totals,
    /// one stable row per nonzero category. The cut stages as
    /// terminal aggregates, so these retain from the dedicated
    /// aggregate headroom even when per-quantum rows and other
    /// stop-time gaps filled the shared reserve. True when any row
    /// staged.
    pub(super) fn stage_info_cut(&mut self, cut: &InfoCutOutcome) -> bool {
        let mut staged = false;
        if let Some(reason) = Self::info_cut_reason(cut) {
            staged = true;
            self.registry.record_terminal_aggregate(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason,
                budget: None,
                units: None,
            });
        }
        for (index, total) in self.info.info_evidence_totals.iter().enumerate() {
            if *total == 0 {
                continue;
            }
            let Some(what) = Self::info_evidence_cell_name(index) else {
                continue;
            };
            staged = true;
            self.registry.record_terminal_aggregate(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason: format!("info evidence run total: {total} {what}(s)"),
                budget: None,
                units: None,
            });
        }
        staged
    }

    /// Keymeta Task 7 (spec §17.4): the stop discloses an unsettled
    /// INFO cut once — the last provisional quantum's outcome over the
    /// run totals — only when the last cut was provisional. A terminal
    /// batch already classified its cut (quiet stays quiet); a Finish
    /// without any terminal batch means retirement never settled it.
    /// Silent without any INFO observation.
    pub(super) fn disclose_info_cut_at_finish(&mut self) {
        if self.info.info_cut_disclosed || self.info.info_last_cut_terminal {
            return;
        }
        let Some(last) = self.info.info_last_cut.clone() else {
            return;
        };
        let cut = InfoCutOutcome {
            retired: false,
            ..last
        };
        if self.stage_info_cut(&cut) {
            self.info.info_cut_disclosed = true;
        }
    }

    /// Keymeta Task 7 (spec §17.5): the stop names queued-but-
    /// unfolded departed INFO folds — once per run, beside the
    /// terminal cut — instead of silently understating the departed
    /// counts. The deferred rows stay out of the live projection
    /// (snapshots omit queued callers); only the folded counts are
    /// final. Silent when no unfolded rows pend.
    pub(super) fn disclose_info_deferred_fold(&mut self) {
        if self.info.info_fold_deferred_disclosed {
            return;
        }
        let (callers, rows) = self.info.info_join.fold_deferred();
        if rows == 0 {
            return;
        }
        self.info.info_fold_deferred_disclosed = true;
        self.registry.record_terminal_aggregate(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "provider info".into(),
            reason: format!(
                "info departed fold deferred: {callers} caller(s), {rows} row(s) unfolded at stop \
                 (excluded from live rows; folded counts partial)"
            ),
            budget: None,
            units: None,
        });
    }

    /// Endpoint → admitted registry modules for one INFO record, via
    /// the attach set's membership and the registry's projection.
    pub(super) fn resolve_info_modules(&self, endpoint: u32) -> Result<Vec<ModuleId>, ()> {
        let keys = self
            .admitted_modules_for_endpoint(crate::discovery::inventory_attach_set::EndpointId(
                endpoint,
            ))
            .map_err(|_| ())?;
        let modules: Vec<ModuleId> = keys
            .iter()
            .filter_map(|key| self.registry.module_by_key(key))
            .collect();
        if modules.is_empty() {
            Err(())
        } else {
            Ok(modules)
        }
    }

    /// The join's current projection for rendering: per-module
    /// provider facts plus the run-wide token/mechanism rows and
    /// gaps. Streaming views snapshot while the capture still runs.
    pub(crate) fn provider_info_snapshot(
        &self,
    ) -> (
        BTreeMap<ModuleId, crate::inventory_provider_info::ProviderInfo>,
        crate::inventory_provider_info::ProviderObservations,
    ) {
        self.info.info_join.snapshot()
    }

    /// THE shared finish function for settled-aggregate disclosure:
    /// every terminal path (capture, scan-only, scan-fallback,
    /// failed-startup tails) calls exactly this to publish the shed,
    /// unrouted, exhaustion, demoted-placement, unproven-seed and
    /// INFO-lane accumulators as one immutable row per entry. Returns
    /// whether anything staged (callers commit only then); a repeat finds
    /// drained accumulators and stages nothing, so calling twice
    /// (or from overlapping tails) can never duplicate a row.
    pub(crate) fn disclose_settled_aggregates_for_final(&mut self) -> bool {
        let adapter = &self.adapter;
        self.registry
            .name_lost_calls(|caller| adapter.record(caller).map(|record| record.pid));
        let later_calls = self.registry.expect_no_more_looks()
            | self.name_calls_after_refusal(|_| true)
            | self.name_calls_of_changed_files(|_| true)
            | self.name_open_calls()
            | self.name_calls_after_end();
        let staged = later_calls | self.registry.stage_settled_aggregates();
        // A trailing loss-window outage rows with the other settled
        // aggregates instead of dropping with the run.
        staged | self.flush_joint_loss_window_for_final()
    }

    /// The report answers for every call this lane takes from its ring.
    /// Called when a lane is seated.
    pub(crate) fn count_calls_of(
        &mut self,
        lane: &crate::inventory_semantics::AttestedSemanticLane,
    ) {
        self.registry.count_calls_of_ring(lane.calls_taken());
    }

    /// Take what the ring still holds of a lane that is not read any more.
    /// A row that says its end was not reached needs one more commit, also
    /// when nothing else is left to tell.
    pub(crate) fn read_ring_to_end(
        &mut self,
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    ) {
        if !lane.read_ring_to_end() {
            self.registry.note_ring_end_not_reached();
            self.owe_tail_commit();
        }
    }

    /// Enter the terminal/stop-time gap phase: gaps staged from now on
    /// carry the terminal flag and may use the headroom above the bound.
    /// The lane enters it when stopping (stop request, plus the lane stop
    /// for bare stops), before staging any terminal disclosure.
    pub(crate) fn enter_terminal_phase(&mut self) {
        self.info.terminal_phase_entered = true;
        self.registry.enter_terminal_phase();
    }
}
