//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

owned_state! {
    /// Mutations staged for the next publication, and the witness census.
    pub(crate) struct RegistryIntake {
        staged: Vec<Mutation>,
        /// The native binder's latest census (published with the batch).
        witness_census: BindingCensus,
    }
}

impl RegistryIntake {
    pub(crate) fn new() -> Self {
        Self {
            staged: Vec::new(),
            witness_census: BindingCensus::default(),
        }
    }

    /// Stage one change; it takes effect at the next publication.
    pub(crate) fn stage(&mut self, mutation: Mutation) {
        self.staged.push(mutation);
    }

    /// What is staged so far, in order.
    pub(crate) fn staged(&self) -> &[Mutation] {
        &self.staged
    }

    pub(crate) fn take_staged(&mut self) -> Vec<Mutation> {
        std::mem::take(&mut self.staged)
    }

    pub(crate) fn publish_census(&mut self, census: BindingCensus) {
        self.witness_census = census;
    }
}

impl CallerRegistry {
    /// What the edge's entry columns mean, from its coverage. A positive
    /// count always reads as observed; a zero reads observed only under
    /// `WatchedNoUse` or a loss-free `Counted` feed.
    #[cfg_attr(not(test), allow(dead_code))] // Production presents through `entry_observation_for`.
    pub(crate) fn entry_observation(&self, edge: &EdgeRecord) -> EntryObservation {
        self.entry_observation_for(edge, &self.coverage(edge))
    }

    /// [`Self::entry_observation`] under an overlaid `coverage` (the
    /// pending-first-use presentation): the same rule, read from the
    /// presented coverage instead of the staged one.
    pub(crate) fn entry_observation_for(
        &self,
        edge: &EdgeRecord,
        coverage: &UseCoverage,
    ) -> EntryObservation {
        if edge.entry_count > 0 {
            return EntryObservation::Observed;
        }
        match coverage {
            UseCoverage::Counted { lossy: false, .. } | UseCoverage::WatchedNoUse { .. } => {
                EntryObservation::Observed
            }
            UseCoverage::Counted { lossy: true, .. } => EntryObservation::UnknownLossy,
            UseCoverage::Witnessed { .. } => EntryObservation::UnknownCountUnavailable,
            UseCoverage::Unknown(UnknownReason::NotAdmitted) => {
                EntryObservation::UnknownNotAdmitted
            }
            UseCoverage::Unknown(_) => EntryObservation::UnknownUnavailable,
        }
    }

    /// Recency answers "observed recently" from entry last-seen, not
    /// from any sticky bit: true when an entry was observed within
    /// `window_ns` of `now_ns`, or an entry is in flight. The dashboard
    /// display's predicate (the recorded signal is per-pass instead).
    /// Test-gated: unit tests pin the combined predicate; production
    /// splits it through [`Self::entry_recent_within`] plus the
    /// in-flight flag.
    #[cfg(test)]
    pub(crate) fn entry_active_within(
        &self,
        edge: &EdgeRecord,
        now_ns: u64,
        window_ns: u64,
    ) -> bool {
        edge.entry_in_flight || self.entry_recent_within(edge, now_ns, window_ns)
    }

    /// The last-seen half of [`Self::entry_active_within`]: true when an
    /// entry was observed within `window_ns` of `now_ns`, regardless of
    /// in-flight state. The presentation layer splits in-flight from
    /// recent for the dashboard activity column; both share this
    /// predicate, never two window implementations.
    pub(crate) fn entry_recent_within(
        &self,
        edge: &EdgeRecord,
        now_ns: u64,
        window_ns: u64,
    ) -> bool {
        edge.entry_last_seen_ns
            .is_some_and(|last| now_ns.saturating_sub(last) <= window_ns && last <= now_ns)
    }

    /// Stage one mapping of an admitted caller. Only the admission owner
    /// can build the [`Admitted`] value, so nothing else can put a caller or
    /// a "maps this provider" edge into the registry.
    pub(crate) fn note_admitted(
        &mut self,
        admitted: Admitted,
        info: ModuleInfo,
        evidence: MappingEvidence,
        at_ns: u64,
    ) {
        self.intake.staged.push(Mutation::NoteMapping {
            admitted,
            info,
            evidence,
            at_ns,
        });
    }

    /// Apply one admitted mapping now instead of staging it: a caller
    /// admitted on its first call is bound in the same step, and the binder
    /// must see the edge. A pass note staged for the same caller drains
    /// later and overwrites by recency as usual.
    pub(crate) fn apply_admitted(&mut self, admitted: Admitted, info: ModuleInfo, at_ns: u64) {
        self.apply_mapping(admitted, info, MappingEvidence::MapsMatch, at_ns);
    }

    /// Keep the caller's first call into a module it maps, known before the
    /// call is counted; the earliest one stands. It lives and ends with the
    /// edge, so the edge limit bounds it.
    pub(crate) fn note_first_call(&mut self, caller: CallerId, module: ModuleId, at_ns: u64) {
        if let Some(edge) = self.records.edge_mut(caller, module) {
            edge.called_first_ns = Some(edge.called_first_ns.map_or(at_ns, |was| was.min(at_ns)));
        }
    }

    /// Scripted [`Self::note_admitted`] from a deep scan.
    #[cfg(test)]
    pub(crate) fn note_mapping(
        &mut self,
        caller: CallerId,
        pid: u32,
        info: ModuleInfo,
        at_ns: u64,
    ) {
        let admitted = Admitted::for_test(caller, pid);
        self.note_admitted(admitted, info, MappingEvidence::DeepScan, at_ns);
    }

    /// Scripted [`Self::note_admitted`] from a maps match.
    #[cfg(test)]
    pub(crate) fn note_maps_match(
        &mut self,
        caller: CallerId,
        pid: u32,
        info: ModuleInfo,
        at_ns: u64,
    ) {
        let admitted = Admitted::for_test(caller, pid);
        self.note_admitted(admitted, info, MappingEvidence::MapsMatch, at_ns);
    }

    /// Stage one observed entry batch. Counts come from observed entries
    /// only: BPF usage events or owned-harness scripted events. Fed by
    /// the privileged BPF lane; the scan lane stages no entries.
    #[allow(dead_code)] // Privileged BPF usage-feed seam; unit tests pin the semantics.
    pub(crate) fn observe_entries(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        delta: u64,
        at_ns: u64,
    ) {
        self.intake.staged.push(Mutation::ObserveEntries {
            caller,
            module: module.clone(),
            delta,
            at_ns,
        });
    }

    #[allow(dead_code)] // Privileged BPF usage-feed seam; unit tests pin the semantics.
    pub(crate) fn set_in_flight(&mut self, caller: CallerId, module: &ModuleKey, in_flight: bool) {
        self.intake.staged.push(Mutation::SetInFlight {
            caller,
            module: module.clone(),
            in_flight,
        });
    }

    /// Stage one observed semantic call for an edge. The call's facts
    /// come from the existing trusted-slot mechanism path; the feed
    /// boundary copies them, never invents. Fed by the privileged
    /// semantic lane; the scan lane stages no semantic calls.
    ///
    /// D4-positive (an owned multi-mechanism workload through the real
    /// `p11scope inventory` binary showing observed mechanism/operation
    /// context) is EXPLICITLY OPEN: p11scope observes calls only via
    /// eBPF uprobes, which need privilege, so routing trusted events
    /// here belongs to the controller's privileged BPF capture lane
    /// (inventory uprobe activation under `attach::inventory`, decoded
    /// via `events::decode`) — not to this unprivileged scan lane.
    #[allow(dead_code)] // Privileged semantic-feed seam; unit tests pin the semantics.
    pub(crate) fn observe_semantic(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        call: SemanticCall,
    ) {
        self.intake.staged.push(Mutation::ObserveSemantic {
            caller,
            module: module.clone(),
            call,
        });
    }

    /// Stage one witnessed use of an edge (a native `CALLER_USE` row bound
    /// to this caller): positive, monotonic history with no count or
    /// recency. Accepted for retired callers — a row read after exit is
    /// still use — but never invents an edge.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C4 binder.
    pub(crate) fn note_witness(&mut self, caller: CallerId, module: &ModuleKey, first_ns: u64) {
        self.intake.staged.push(Mutation::NoteWitness {
            caller,
            module: module.clone(),
            first_ns,
        });
    }

    /// Stage one witness row the native binder bound to `caller`.
    /// `modules` are the admitted modules whose endpoint set holds the
    /// row's witness endpoint. The row witnesses `caller`'s edge only when
    /// exactly one of them has an edge to `caller`. With none and a single
    /// module, the use is that module's (`no_mapping_edge`, with a gap
    /// naming the caller: a witness never invents a mapping). Anything else
    /// is an `ambiguous shared endpoint` gap and witnesses nothing.
    pub(crate) fn note_bound_witness(
        &mut self,
        caller: CallerId,
        modules: Vec<ModuleKey>,
        first_ns: u64,
    ) {
        self.intake.staged.push(Mutation::NoteBoundWitness {
            caller,
            modules,
            first_ns,
        });
    }

    /// Stage one witness row the native binder could not bind: positive
    /// module-level use, with the reason and a named gap, when `modules` is
    /// a single module; an `ambiguous shared endpoint` gap and no use when
    /// several modules share the endpoint. No tgid is recorded: the row's
    /// process is exactly what could not be identified. `entries` is the
    /// row's held entry count at drop; it folds into the single module's
    /// lower bound and is ignored for shared or unresolved rows.
    /// Test-direct staging (production always knows the image).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn note_unbound_witness(
        &mut self,
        modules: Vec<ModuleKey>,
        first_ns: u64,
        reason: UnboundReason,
        entries: u64,
    ) {
        self.note_unbound_witness_with_image(modules, first_ns, reason, entries, None);
    }

    /// Stage one unbound row with its unidentified image (slice 1):
    /// the image feeds the per-module and run-wide image sets on the
    /// committed single-module path, beside `rows`/`entries`.
    pub(crate) fn note_unbound_witness_with_image(
        &mut self,
        modules: Vec<ModuleKey>,
        first_ns: u64,
        reason: UnboundReason,
        entries: u64,
        image: Option<UnboundImage>,
    ) {
        self.intake.staged.push(Mutation::NoteUnboundWitness {
            modules,
            first_ns,
            reason,
            entries,
            image,
        });
    }

    /// Stage `calls` more of an unidentified image: its counter was read
    /// again after its row was told of.
    pub(crate) fn note_later_unidentified_calls(
        &mut self,
        module: ModuleKey,
        cookie: DomainCookie,
        calls: u64,
    ) {
        self.intake
            .staged
            .push(Mutation::NoteLaterUnidentifiedCalls {
                module,
                cookie,
                calls,
            });
    }

    /// Stage one decided witness row whose endpoint resolved to no admitted
    /// module (the caller records the gap): counted, never shown.
    pub(crate) fn note_unresolved_witness(&mut self) {
        self.intake.staged.push(Mutation::NoteUnresolvedWitness);
    }

    /// Stage R-C51-1 for `caller`'s edge on `module` (`None`: every edge
    /// of the caller): an unbound CALLER_USE row named its pid. The edge's
    /// watch (ongoing or frozen) reads unknown `use_before_admission`, and
    /// none starts again; positive history stays.
    pub(crate) fn note_use_before_admission(
        &mut self,
        caller: CallerId,
        module: Option<ModuleKey>,
    ) {
        self.intake.staged.push(Mutation::NoteUseBeforeAdmission {
            caller,
            module,
            reason: UnknownReason::UseBeforeAdmission,
        });
    }

    /// The same sticky downgrade for a row that stayed unbound after
    /// the caller's admission because the caller exited before the row
    /// could be matched: the edge reads unknown
    /// `caller_exited_before_match`, never "before admission".
    pub(crate) fn note_caller_exited_before_match(
        &mut self,
        caller: CallerId,
        module: Option<ModuleKey>,
    ) {
        self.intake.staged.push(Mutation::NoteUseBeforeAdmission {
            caller,
            module,
            reason: UnknownReason::CallerExitedBeforeMatch,
        });
    }

    /// The same sticky downgrade for a row lifecycle loss left unbound
    /// (R-C51-3): the edge reads unknown `loss` with `reason`.
    pub(crate) fn note_unbound_row_loss(
        &mut self,
        caller: CallerId,
        module: Option<ModuleKey>,
        reason: &str,
    ) {
        self.intake.staged.push(Mutation::NoteUseBeforeAdmission {
            caller,
            module,
            reason: UnknownReason::Loss(reason.into()),
        });
    }

    /// Stage the native binder's census (the unbound-witness measurement).
    pub(crate) fn note_witness_census(&mut self, census: BindingCensus) {
        self.intake
            .staged
            .push(Mutation::NoteWitnessCensus { census });
    }

    /// The published native binder census.
    pub(crate) fn witness_census(&self) -> &BindingCensus {
        &self.intake.witness_census
    }

    /// Where the published decided witness rows went.
    pub(crate) fn witness_placement(&self) -> WitnessPlacement {
        self.witness.placement()
    }

    /// Stage one coverage note for an edge from its producer (the capture
    /// facade's attach receipts, the Detailed subset's counting feed).
    pub(crate) fn note_coverage(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        note: CoverageNote,
    ) {
        self.intake.staged.push(Mutation::NoteCoverage {
            caller,
            module: module.clone(),
            note,
        });
    }

    /// Stage one bound pair's absolute entry count: a saturating lower
    /// bound of entries on the module's attached endpoints since the
    /// pair's first record (`first_ns`), observed by the read at
    /// `last_ns` (pass resolution). Only a strict advance past the
    /// staged count moves the edge, so several reads per commit stay
    /// sound and recency never fakes activity. Like a witness, the
    /// count stages for retired callers (pre-exit history); unlike a
    /// witness it never invents an edge (one memoized gap). When
    /// `base` is nonzero, `count` is growth past that accounted base
    /// and accumulates onto the edge instead of installing absolute.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn note_counted_use(
        &mut self,
        counter: Option<CounterKey>,
        caller: CallerId,
        module: &ModuleKey,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        base: u64,
    ) {
        self.intake.staged.push(Mutation::NoteCountedUse {
            counter,
            caller,
            module: module.clone(),
            count,
            first_ns,
            last_ns,
            base,
        });
    }

    /// Stage one bound pair's entry count for publication-time
    /// placement (P3): the witness and the count resolve together at
    /// publication, against the mappings the publication commits —
    /// exactly one edged module takes both. A rejection (no edge,
    /// ambiguity) invents no edge: the publication names the refused
    /// calls in one gap. A re-resolved (`base` nonzero) placement
    /// accumulates by segment and windows its coverage from `since_ns`
    /// (the read that observed `base`). `pending_id` is the coordinator's opaque
    /// handle: the publication reports every pending count's placement
    /// through [`Self::take_pending_count_decisions`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn note_pending_count(
        &mut self,
        counter: Option<CounterKey>,
        pending_id: u64,
        (caller, pid): (CallerId, Option<u32>),
        modules: Vec<ModuleKey>,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        since_ns: u64,
        base: u64,
    ) {
        self.intake.staged.push(Mutation::NotePendingCount {
            counter,
            pending_id,
            caller,
            pid,
            modules,
            count,
            first_ns,
            last_ns,
            since_ns,
            base,
        });
    }

    /// The waiting count `pending_id` was read again: a later waiting count
    /// starts at the same calls and has all of its calls too.
    pub(crate) fn note_contained_count(&mut self, pending_id: u64, later: u64) {
        self.witness.note_contained(pending_id, later);
    }

    /// Callers with calls that the next publication puts in a row or a gap.
    /// `None` when `unit`, asked once per staged change, says to stop.
    pub(crate) fn callers_with_staged_counts(
        &self,
        mut unit: impl FnMut() -> bool,
    ) -> Option<HashSet<CallerId>> {
        let mut callers = HashSet::new();
        for mutation in self.intake.staged() {
            if let Mutation::NoteCountedUse { caller, .. }
            | Mutation::NotePendingCount { caller, .. } = mutation
            {
                callers.insert(*caller);
            }
            if unit() {
                return None;
            }
        }
        Some(callers)
    }

    /// Drains the last publication's pending-count placements, in apply
    /// order: one decision per staged pending count. The coordinator
    /// finalizes its pair targets from these (P3).
    pub(crate) fn take_pending_count_decisions(&mut self) -> Vec<PendingCountDecision> {
        self.witness.take_decisions()
    }

    /// Stage one global health regression (a native identity, pair, or
    /// usage evidence counter rose between `at_ns`, the last clean read,
    /// and `detected_ns`, the read that saw it). The failure cannot be
    /// localized, so every watch interval that reaches past `at_ns`
    /// demotes to `Unknown`; positives stand. A new interval may start
    /// only from `detected_ns` on. The regression itself is a gap.
    pub(crate) fn note_health_regression(
        &mut self,
        reason: impl Into<Arc<str>>,
        at_ns: u64,
        detected_ns: u64,
    ) {
        self.intake.staged.push(Mutation::NoteHealthRegression {
            subject: "usage coverage health regression",
            reason: reason.into(),
            at_ns,
            detected_ns,
            restartable: true,
        });
    }

    /// Stage the end of every watch: the producer stops. Each ongoing
    /// watch freezes as `since..at_ns` (`at_ns` is the last proven-clean
    /// instant); a watch with no clean instant after its start reads
    /// unknown; no watch starts afterwards.
    pub(crate) fn note_watch_end(&mut self, reason: impl Into<Arc<str>>, at_ns: u64) {
        self.intake.staged.push(Mutation::EndWatches {
            reason: reason.into(),
            at_ns,
        });
    }

    /// Stage one watch demotion that is not a health counter: the native
    /// capture lost system-scope lifecycle evidence (C5.2 D4).
    /// Same mechanics as `note_health_regression` (every watched edge,
    /// including one staged earlier in this batch, demotes sticky; later
    /// watches clamp to `at_ns`), under its own gap subject, whose text
    /// says no watch starts again: the producer stops watching for good.
    pub(crate) fn note_watch_demotion(
        &mut self,
        subject: &'static str,
        reason: impl Into<Arc<str>>,
        at_ns: u64,
    ) {
        self.intake.staged.push(Mutation::NoteHealthRegression {
            subject,
            reason: reason.into(),
            at_ns,
            detected_ns: at_ns,
            restartable: false,
        });
    }

    /// Stage the pair-insert-failure demotion (C7 C4): some pair has use
    /// but no row, so every ongoing watch reads `uncounted` and no watch
    /// starts again in this capture (the coordinator withholds them).
    /// Positives and intervals frozen before `at_ns` stand. The caller
    /// stages this before the batch's health regression: demotions only
    /// touch ongoing watches, so the uncounted reason wins over the
    /// coincident loss demotion while both gaps stay recorded.
    pub(crate) fn note_pairs_uncounted(&mut self, reason: impl Into<Arc<str>>, at_ns: u64) {
        self.intake.staged.push(Mutation::NotePairsUncounted {
            reason: reason.into(),
            at_ns,
        });
    }

    /// Stage one pass-wide semantic capture-loss boundary: every live
    /// operation on every semantically-tracked edge ends unknown with
    /// explicit accounting, and the loss itself is a gap — never
    /// silent completion, never silent loss.
    #[allow(dead_code)] // Privileged semantic-feed seam; unit tests pin the semantics.
    pub(crate) fn note_capture_loss(&mut self, reason: String) {
        self.intake
            .staged
            .push(Mutation::NoteSemanticLoss { reason });
    }

    /// Stage one pass-wide count-refresh loss boundary: a refresh
    /// transport failure, or a refresh sweep that skipped a tracked row.
    /// Every counted column becomes a lower bound (`lossy`, never a
    /// quiet claim over the stale count), the observed counts stand, and
    /// the loss itself is a gap — never silent loss.
    pub(crate) fn note_refresh_loss(&mut self, reason: String) {
        self.intake
            .staged
            .push(Mutation::NoteRefreshLoss { reason });
    }

    /// Stage one capture-unproven boundary: lifecycle evidence or scope
    /// custody was lost, so bound-pair growth stages nothing more
    /// (pending first-sight installs still land, now `lossy`) and every
    /// counted column is a lower bound (`lossy`). Observed counts
    /// stand; the lifecycle/custody gap discloses the cause, so this
    /// stages no second gap — never silent loss.
    pub(crate) fn note_counted_loss(&mut self) {
        self.intake.staged.push(Mutation::NoteCountedLoss);
    }

    /// Stage one clean PID-target exit boundary: same staging as
    /// `note_counted_loss`, but the sole cause is the exit (no records
    /// dropped), so counted columns name it until a generic loss
    /// clears the claim.
    pub(crate) fn note_counted_pid_exit(&mut self) {
        self.intake.staged.push(Mutation::NoteCountedPidExit);
    }

    /// Stage which probe of the library was the latest one set when a scan
    /// showed the mapping; the first such note stays.
    pub(crate) fn note_probes_at_sight(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        latest_ns: u64,
    ) {
        self.intake.staged.push(Mutation::NoteProbesAtSight {
            caller,
            module: module.clone(),
            latest_ns,
        });
    }

    /// Stage until when a row's calls were counted, once the counting ended.
    pub(crate) fn note_counted_until(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        until_ns: u64,
    ) {
        self.intake.staged.push(Mutation::NoteCountedUntil {
            caller,
            module: module.clone(),
            until_ns,
        });
    }

    /// Stage one caller retirement: the caller's edges end with the
    /// reason and its counts freeze. Evidence is retained.
    pub(crate) fn retire_caller(&mut self, caller: CallerId, reason: String, at_ns: u64) {
        self.intake.staged.push(Mutation::RetireCaller {
            caller,
            reason,
            at_ns,
        });
    }
}
