//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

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
        self.staged.push(Mutation::NoteMapping {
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
        self.staged.push(Mutation::ObserveEntries {
            caller,
            module: module.clone(),
            delta,
            at_ns,
        });
    }

    #[allow(dead_code)] // Privileged BPF usage-feed seam; unit tests pin the semantics.
    pub(crate) fn set_in_flight(&mut self, caller: CallerId, module: &ModuleKey, in_flight: bool) {
        self.staged.push(Mutation::SetInFlight {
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
        self.staged.push(Mutation::ObserveSemantic {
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
        self.staged.push(Mutation::NoteWitness {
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
        self.staged.push(Mutation::NoteBoundWitness {
            caller,
            modules,
            first_ns,
        });
    }

    /// Stage one unproven-seed exclusion the fresh bind took: `modules`
    /// are the witness's candidates. Attribution resolves at
    /// application (after this publication's mappings commit), never
    /// from the pre-publish snapshot: the bind stages this just
    /// before the bound witness with no edge-mutating mutation
    /// between (a pending count may intervene; it never touches the
    /// edge set), so both see identical edges.
    pub(crate) fn note_unproven_seed_excluded(
        &mut self,
        caller: CallerId,
        modules: Vec<ModuleKey>,
    ) {
        self.staged
            .push(Mutation::NoteUnprovenSeedExcluded { caller, modules });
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
        self.staged.push(Mutation::NoteUnboundWitness {
            modules,
            first_ns,
            reason,
            entries,
            image,
        });
    }

    /// Stage one decided witness row whose endpoint resolved to no admitted
    /// module (the caller records the gap): counted, never shown.
    pub(crate) fn note_unresolved_witness(&mut self) {
        self.staged.push(Mutation::NoteUnresolvedWitness);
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
        self.staged.push(Mutation::NoteUseBeforeAdmission {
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
        self.staged.push(Mutation::NoteUseBeforeAdmission {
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
        self.staged.push(Mutation::NoteUseBeforeAdmission {
            caller,
            module,
            reason: UnknownReason::Loss(reason.into()),
        });
    }

    /// Stage the native binder's census (the unbound-witness measurement).
    pub(crate) fn note_witness_census(&mut self, census: BindingCensus) {
        self.staged.push(Mutation::NoteWitnessCensus { census });
    }

    /// The published native binder census.
    pub(crate) fn witness_census(&self) -> &BindingCensus {
        &self.witness_census
    }

    /// Where the published decided witness rows went.
    pub(crate) fn witness_placement(&self) -> WitnessPlacement {
        self.witness_placement
    }

    /// Run-wide distinct unidentified caller images (slice 1): the
    /// published count — retained plus folded, exact, and a lower
    /// bound while [`Self::unidentified_images_saturated`].
    pub(crate) fn unidentified_images(&self) -> u64 {
        u64::try_from(self.unidentified_images.len())
            .unwrap_or(u64::MAX)
            .saturating_add(self.unidentified_folded_total)
    }

    /// The run-wide image set hit its bound. Sticky.
    pub(crate) fn unidentified_images_saturated(&self) -> bool {
        self.unidentified_images_saturated
    }

    /// Retained run-wide images, oldest first call first (Part C):
    /// the bounded recent sample (at most [`UNBOUND_RETAINED_MAX`]),
    /// never deduplicated. Complete while nothing folded and
    /// [`Self::unidentified_pids_dropped`] is zero; past the
    /// retention bound the oldest images live in the exact
    /// aggregates ([`Self::unidentified_exe_summary`]).
    /// Test-facing (retention twins pin it); production renders the
    /// merged summary.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn unidentified_pids(&self) -> Vec<UnboundPid> {
        #[cfg(test)]
        self.note_registry_visits(self.unidentified_images.len());
        let mut pids: Vec<UnboundPid> = self.unidentified_images.values().cloned().collect();
        pids.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        pids
    }

    /// Bounded merged run-wide exe summary for the presentation:
    /// folded buckets plus retained images grouped alike, domains
    /// merged — every collected image in exactly one group, ranked
    /// busiest first, with the counted overflow past the group
    /// bound. At most [`UNBOUND_FOLD_GROUPS_MAX`] groups: further
    /// merged groups join the overflow with their images and calls,
    /// so groups plus overflow always reconcile to
    /// [`Self::unidentified_images`].
    pub(crate) fn unidentified_exe_summary(&self) -> UnboundExeSummary {
        let mut merged: HashMap<UnboundExeGroupKey, UnboundExeGroup> = HashMap::new();
        #[cfg(test)]
        self.note_registry_visits(self.unidentified_folded.len());
        for (key, bucket) in &self.unidentified_folded {
            merged
                .entry(key.group.clone())
                .or_insert_with(|| UnboundExeGroup::empty(key.group.clone(), bucket.exe.clone()))
                .merge(bucket);
        }
        #[cfg(test)]
        self.note_registry_visits(self.unidentified_images.len());
        for pid in self.unidentified_images.values() {
            let key = UnboundExeGroupKey::of(&pid.exe);
            merged
                .entry(key.clone())
                .or_insert_with(|| UnboundExeGroup::empty(key, pid.exe.clone()))
                .absorb(pid);
        }
        let mut groups: Vec<UnboundExeGroup> = merged.into_values().collect();
        groups.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.first_ns.cmp(&b.first_ns)));
        // The global oldest sample comes first: every group's sample
        // holds its oldest images, so the union of samples holds the
        // global oldest — but only before the drain below drops quiet
        // groups (with their older pids) past the group bound.
        let mut oldest: Vec<UnboundPid> = groups
            .iter()
            .flat_map(|group| group.sample.iter().cloned())
            .collect();
        oldest.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        oldest.truncate(UNBOUND_FOLD_SAMPLE);
        let mut overflow_images = self.unidentified_fold_overflow_images;
        let mut overflow_calls = self.unidentified_fold_overflow_calls;
        if groups.len() > UNBOUND_FOLD_GROUPS_MAX {
            for group in groups.drain(UNBOUND_FOLD_GROUPS_MAX..) {
                overflow_images = overflow_images.saturating_add(group.images);
                overflow_calls = overflow_calls.saturating_add(group.calls);
            }
        }
        debug_assert!(
            groups.len() <= UNBOUND_FOLD_GROUPS_MAX,
            "the merged summary keeps the group bound"
        );
        UnboundExeSummary {
            groups,
            overflow_images,
            overflow_calls,
            oldest,
        }
    }

    /// Distinct images (with their host pids) the run-wide bound
    /// turned away, saturating. Sticky.
    pub(crate) fn unidentified_pids_dropped(&self) -> u64 {
        self.unidentified_pids_dropped
    }

    /// Stage one coverage note for an edge from its producer (the capture
    /// facade's attach receipts, the Detailed subset's counting feed).
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3/C5/C6 producers.
    pub(crate) fn note_coverage(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        note: CoverageNote,
    ) {
        self.staged.push(Mutation::NoteCoverage {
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
    pub(crate) fn note_counted_use(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        base: u64,
    ) {
        self.staged.push(Mutation::NoteCountedUse {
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
    /// exactly one edged module takes both. A first-sight rejection
    /// (no edge, ambiguity) drops the count silently: the witness
    /// records the placement gaps, and a count never invents an edge.
    /// A re-resolved (`base` nonzero) rejection has no witness in this
    /// window, so the publication discloses under its own subject
    /// instead of dropping silently (F3-02); its placement accumulates
    /// by segment and windows its coverage from `since_ns` (the read
    /// that observed `base`). `pending_id` is the coordinator's opaque
    /// handle: the publication reports every pending count's placement
    /// through [`Self::take_pending_count_decisions`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn note_pending_count(
        &mut self,
        pending_id: u64,
        caller: CallerId,
        modules: Vec<ModuleKey>,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        since_ns: u64,
        base: u64,
    ) {
        self.staged.push(Mutation::NotePendingCount {
            pending_id,
            caller,
            modules,
            count,
            first_ns,
            last_ns,
            since_ns,
            base,
        });
    }

    /// Drains the last publication's pending-count placements, in apply
    /// order: one decision per staged pending count. The coordinator
    /// finalizes its pair targets from these (P3).
    pub(crate) fn take_pending_count_decisions(&mut self) -> Vec<PendingCountDecision> {
        std::mem::take(&mut self.pending_count_decisions)
    }

    /// Stage one global health regression (a native identity, pair, or
    /// usage evidence counter rose between `at_ns`, the last clean read,
    /// and `detected_ns`, the read that saw it). The failure cannot be
    /// localized, so every watch interval that reaches past `at_ns`
    /// demotes to `Unknown`; positives stand. A new interval may start
    /// only from `detected_ns` on. The regression itself is a gap.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 health reads.
    pub(crate) fn note_health_regression(
        &mut self,
        reason: impl Into<Arc<str>>,
        at_ns: u64,
        detected_ns: u64,
    ) {
        self.staged.push(Mutation::NoteHealthRegression {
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
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 stops native capture.
    pub(crate) fn note_watch_end(&mut self, reason: impl Into<Arc<str>>, at_ns: u64) {
        self.staged.push(Mutation::EndWatches {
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
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 forwards lifecycle loss.
    pub(crate) fn note_watch_demotion(
        &mut self,
        subject: &'static str,
        reason: impl Into<Arc<str>>,
        at_ns: u64,
    ) {
        self.staged.push(Mutation::NoteHealthRegression {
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
        self.staged.push(Mutation::NotePairsUncounted {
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
        self.staged.push(Mutation::NoteSemanticLoss { reason });
    }

    /// Stage one pass-wide count-refresh loss boundary: a refresh
    /// transport failure, or a refresh sweep that skipped a tracked row.
    /// Every counted column becomes a lower bound (`lossy`, never a
    /// quiet claim over the stale count), the observed counts stand, and
    /// the loss itself is a gap — never silent loss.
    pub(crate) fn note_refresh_loss(&mut self, reason: String) {
        self.staged.push(Mutation::NoteRefreshLoss { reason });
    }

    /// Stage one capture-unproven boundary: lifecycle evidence or scope
    /// custody was lost, so bound-pair growth stages nothing more
    /// (pending first-sight installs still land, now `lossy`) and every
    /// counted column is a lower bound (`lossy`). Observed counts
    /// stand; the lifecycle/custody gap discloses the cause, so this
    /// stages no second gap — never silent loss.
    pub(crate) fn note_counted_loss(&mut self) {
        self.staged.push(Mutation::NoteCountedLoss);
    }

    /// Stage one clean PID-target exit boundary: same staging as
    /// `note_counted_loss`, but the sole cause is the exit (no records
    /// dropped), so counted columns name it until a generic loss
    /// clears the claim.
    pub(crate) fn note_counted_pid_exit(&mut self) {
        self.staged.push(Mutation::NoteCountedPidExit);
    }

    /// Stage one caller retirement: the caller's edges end with the
    /// reason and its counts freeze. Evidence is retained.
    pub(crate) fn retire_caller(&mut self, caller: CallerId, reason: String, at_ns: u64) {
        self.staged.push(Mutation::RetireCaller {
            caller,
            reason,
            at_ns,
        });
    }
}
