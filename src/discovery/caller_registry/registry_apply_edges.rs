//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

owned_state! {
    /// Where witness counts are placed, and the decisions waiting for publication.
    pub(crate) struct WitnessCounts {
        /// Where decided witness rows went (published with the batch).
        witness_placement: WitnessPlacement,
        /// Pending-count placements the last publication decided, in apply
        /// order (P3): drained by the coordinator after each publish.
        pending_count_decisions: Vec<PendingCountDecision>,
    }
}

impl WitnessCounts {
    pub(crate) fn new() -> Self {
        Self {
            witness_placement: WitnessPlacement::default(),
            pending_count_decisions: Vec::new(),
        }
    }

    pub(crate) fn placement(&self) -> WitnessPlacement {
        self.witness_placement
    }

    /// A witness row named no module.
    pub(crate) fn note_unresolved(&mut self) {
        self.witness_placement.unresolved += 1;
    }

    /// The last publication's count placements, in apply order.
    pub(crate) fn take_decisions(&mut self) -> Vec<PendingCountDecision> {
        std::mem::take(&mut self.pending_count_decisions)
    }
}

impl CallerRegistry {
    /// Same-file double-load evidence (F7b/F7c): the mapping note's
    /// scan evidence shows this object loaded twice in the caller's
    /// process. The merged edge stands (one key, one module — the
    /// `dlopen` shape stays correct), but its semantics fail closed:
    /// live operations end unknown, the latch forces the label
    /// unknown from detection on (retained counters stand as
    /// history), and every later call voids at the gate — until a
    /// later note shows one load again. The named gap fires on the
    /// false→true transition only, so a steady double-load never
    /// spams the gap retention.
    pub(super) fn apply_double_load(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        pid: u32,
        double_loaded: bool,
    ) {
        let Some(edge) = self.records.edge_mut(caller, module) else {
            return;
        };
        if !double_loaded {
            edge.double_loaded = false;
            if let Some(state) = edge.semantics.as_mut() {
                state.clear_double_load();
            }
            return;
        }
        if edge.double_loaded {
            return;
        }
        edge.double_loaded = true;
        if let Some(state) = edge.semantics.as_mut() {
            state.mark_double_load();
        }
        let gap = RegistryGap {
            caller: Some(caller),
            module: Some(module),
            pid: Some(pid),
            subject: "same-file double-load detected".into(),
            reason: "this object is mapped twice with duplicate executable file offsets; observed calls cannot attribute to one instance and establish no claim"
                .into(),
            budget: None,
            units: None,
        };
        self.push_gap(gap);
    }

    /// One bound row's publication-time placement (P3): the caller
    /// edge its witness and count take together, from the same committed
    /// state — exactly one edged module, or the rejection the witness
    /// records. Both [`Self::apply_bound_witness`] and
    /// [`Self::apply_pending_count`] decide through this one function, so
    /// a count lands exactly where its witness did, or drops exactly
    /// where its witness went module-level.
    pub(super) fn place_bound_row(&self, caller: CallerId, modules: &[ModuleKey]) -> RowPlacement {
        let edged: Vec<(&ModuleKey, ModuleId)> = modules
            .iter()
            .filter_map(|key| {
                self.records
                    .module_id(key)
                    .filter(|id| self.records.edge(caller, *id).is_some())
                    .map(|id| (key, id))
            })
            .collect();
        match (edged.as_slice(), modules) {
            ([(key, id)], _) => RowPlacement::Edge {
                key: (*key).clone(),
                id: *id,
            },
            ([], [key]) => RowPlacement::NoMapping { key: key.clone() },
            ([], []) => RowPlacement::Unresolved,
            _ => RowPlacement::Shared,
        }
    }

    /// The edge a coverage note names, or `None` with a gap: coverage
    /// notes never invent edges. Retired callers stay addressable —
    /// positive history survives retirement.
    pub(super) fn apply_bound_witness(
        &mut self,
        caller: CallerId,
        modules: &[ModuleKey],
        first_ns: u64,
    ) {
        match self.place_bound_row(caller, modules) {
            RowPlacement::Edge { id, .. } => {
                let edge = self.records.edge_mut(caller, id).expect("edged");
                let first = edge
                    .coverage
                    .witnessed_first_ns
                    .map_or(first_ns, |was| was.min(first_ns));
                edge.coverage.witnessed_first_ns = Some(first);
                self.witness.witness_placement.edge += 1;
                self.coverage.pair_changed(caller, id);
            }
            RowPlacement::NoMapping { key } => {
                // The caller is identified; only its mapping is missing.
                let id = self.records.module_id(&key);
                self.push_coverage_gap(
                    caller,
                    &key,
                    id,
                    WITNESS_WITHOUT_MAPPING,
                    format!(
                        "{} has no mapping edge to this module: the witnessed use stays \
                         module-level; a witness never invents a mapping",
                        caller.label()
                    ),
                );
                self.apply_unbound_use(
                    &key,
                    first_ns,
                    NO_MAPPING_EDGE,
                    "the bound caller has no mapping edge to the module",
                    false,
                    // Bound rows keep their counts in the pending-count
                    // pipeline; only unbound rows fold here.
                    0,
                    // The caller is known: never an unidentified image.
                    None,
                );
            }
            RowPlacement::Unresolved => self.witness.witness_placement.unresolved += 1,
            RowPlacement::Shared => {
                self.apply_shared_endpoint(modules, "bound to a caller incarnation");
            }
        }
    }

    /// One pending count's publication: placement comes from
    /// [`Self::place_bound_row`] — the same decision its witness took —
    /// and admission mirrors the coordinator's `stage_pair_count` (only
    /// admitted modules count). On placement the count and its `Counted`
    /// coverage apply exactly as if staged placed — a demoted count
    /// accumulates its growth onto the edge (round 4, re-place); a
    /// first-sight rejection drops silently (the witness records the
    /// placement gaps, and no gap is owed twice), while a demoted
    /// rejection discloses under its own subject instead (F3-02). Every
    /// outcome is reported through [`Self::take_pending_count_decisions`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_pending_count(
        &mut self,
        pending_id: u64,
        caller: CallerId,
        modules: &[ModuleKey],
        count: u64,
        first_ns: u64,
        last_ns: u64,
        since_ns: u64,
        base: u64,
    ) {
        let outcome = match self.place_bound_row(caller, modules) {
            RowPlacement::Edge { key, .. } => {
                let admitted = self
                    .records
                    .module_id(&key)
                    .and_then(|id| self.records.module(id))
                    .is_some_and(|record| record.admission == AdmissionState::Admitted);
                if !admitted {
                    PendingCountOutcome::Unadmitted { module: key }
                } else {
                    self.apply(
                        Mutation::NoteCountedUse {
                            caller,
                            module: key.clone(),
                            count,
                            first_ns,
                            last_ns,
                            base,
                        },
                        None,
                    );
                    self.apply(
                        Mutation::NoteCoverage {
                            caller,
                            module: key.clone(),
                            note: CoverageNote::Counted { since_ns },
                        },
                        None,
                    );
                    PendingCountOutcome::Placed { module: key }
                }
            }
            RowPlacement::NoMapping { .. } | RowPlacement::Unresolved => {
                PendingCountOutcome::Rejected {
                    reason: PendingRejection::NoEdge,
                }
            }
            RowPlacement::Shared => PendingCountOutcome::Rejected {
                reason: PendingRejection::Ambiguous,
            },
        };
        if base > 0
            && let PendingCountOutcome::Rejected { reason } = &outcome
        {
            self.disclose_demoted_rejection(caller, modules, count, *reason);
        }
        self.witness
            .pending_count_decisions
            .push(PendingCountDecision {
                pending_id,
                outcome,
            });
    }

    /// One demoted count's rejection disclosure (F3-02): the pair's
    /// witness resolved cleanly when the pair was sole-owned, so no
    /// witness in this window records the placement — the count records
    /// its own disclosure gaps, naming the unattributed growth, so a
    /// rejected demoted count never finalizes silently. The disclosure
    /// is gap-only: the rejected count has no witness row, so it must
    /// never account a witness placement or invent a module-level use
    /// row (round 4, census). Every arm pushes direct under its own
    /// subject, memoized nowhere: count disclosures share no memo
    /// bucket with witness gaps in either direction, and repeat
    /// rejections each disclose (identical repeats fold into the gap's
    /// repeat count; distinct ones stand on their own, bounded by the
    /// gap retention bound like every other gap). Ambiguity takes one
    /// gap per sharer; a single unedged candidate records a
    /// caller-scoped gap naming the missing edge; no candidate at all
    /// reports caller-wide (the endpoint left the attach set entirely).
    pub(super) fn disclose_demoted_rejection(
        &mut self,
        caller: CallerId,
        modules: &[ModuleKey],
        count: u64,
        reason: PendingRejection,
    ) {
        match (reason, modules) {
            (PendingRejection::Ambiguous, _) => {
                for key in modules {
                    let id = self.records.module_id(key);
                    self.push_gap(RegistryGap {
                        caller: None,
                        module: id,
                        pid: None,
                        subject: DEMOTED_COUNT_REJECTED.into(),
                        reason: with_key(
                            format!(
                                "a native witness endpoint is shared by {} admitted modules \
                                 (re-resolved with {count} unattributed calls after sharing appeared): \
                                 which module was used is ambiguous, so no edge and no module-level use \
                                 is recorded",
                                modules.len()
                            ),
                            id,
                            key,
                        ),
                        budget: None,
                        units: None,
                    });
                }
            }
            (PendingRejection::NoEdge, [key]) => {
                let id = self.records.module_id(key);
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: id,
                    pid: None,
                    subject: DEMOTED_COUNT_REJECTED.into(),
                    reason: with_key(
                        format!(
                            "{} has no mapping edge to this module: the re-resolved count ({count} calls) \
                             names no carrier, so no edge and no module-level use is recorded; a count never \
                             invents a mapping",
                            caller.label()
                        ),
                        id,
                        key,
                    ),
                    budget: None,
                    units: None,
                });
            }
            (PendingRejection::NoEdge, []) => {
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: None,
                    pid: None,
                    subject: DEMOTED_COUNT_REJECTED.into(),
                    reason: format!(
                        "the pair re-resolved after its endpoint left the attach set ({count} calls): no module \
                         can carry them, so no edge and no module-level use is recorded; history stands on the \
                         stale edge"
                    ),
                    budget: None,
                    units: None,
                });
            }
            // Multi-candidate placements reject ambiguous, never NoEdge.
            (PendingRejection::NoEdge, _) => {}
        }
    }

    /// A retirement boundary is uncertainty, never a witness or a count.
    /// The coordinator supplies disjoint absolute ranges through its watermark.
    /// `why` names the cause where one is known, or is empty.
    pub(crate) fn note_retirement_count_gap(
        &mut self,
        caller: CallerId,
        base: u64,
        absolute: u64,
        why: &str,
    ) {
        if absolute <= base {
            return;
        }
        self.record_gap(RegistryGap {
            caller: Some(caller), module: None, pid: None,
            subject: DEMOTED_COUNT_REJECTED.into(),
            reason: format!("the current physical owner is not proven for absolute count range ({base}, {absolute}] ({} unattributed calls); historical counts remain and no witness or module-level use is recorded{why}", absolute - base),
            budget: None,
            units: None,
        });
    }

    /// A revival past a counted fold is uncertainty, never a witness
    /// or a count: the folded base lives only in the class
    /// aggregate, so the current absolute cannot rebase past it.
    pub(crate) fn note_fold_revival_count_gap(
        &mut self,
        caller: CallerId,
        base: u64,
        absolute: u64,
    ) {
        if absolute <= base {
            return;
        }
        self.record_gap(RegistryGap {
            caller: Some(caller), module: None, pid: None,
            subject: REVIVED_FOLDED_COUNT.into(),
            reason: format!("the pair revived past a counted fold for absolute count range ({base}, {absolute}] ({} unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded", absolute - base),
            budget: None,
            units: None,
        });
    }

    /// One row whose endpoint several admitted modules share, with no
    /// single module (or single caller edge) to carry it: a gap per module,
    /// no edge, no module-level use.
    pub(super) fn apply_shared_endpoint(&mut self, modules: &[ModuleKey], text: &str) {
        self.witness.witness_placement.ambiguous += 1;
        for key in modules {
            let id = self.records.module_id(key);
            self.push_witness_gap(
                key,
                id,
                WITNESS_SHARED_ENDPOINT,
                format!(
                    "a native witness endpoint is shared by {} admitted modules ({text}): \
                     which module was used is ambiguous, so no edge and no module-level use \
                     is recorded",
                    modules.len()
                ),
            );
        }
    }

    /// One row of module-level use. `unidentified`: the row's caller image
    /// is unknown (a binder reason), so the module gets the
    /// unidentified-caller gap; a `no_mapping_edge` row's caller is known
    /// and its gap names the caller instead. `image` feeds the
    /// per-module and run-wide slice-1 sets on this committed path only
    /// (shared, unresolved and `no_mapping_edge` rows never insert).
    #[allow(clippy::too_many_arguments)] // The image joins the existing explicit apply seam; bundling would churn both call sites for no gain.
    pub(super) fn apply_unbound_use(
        &mut self,
        key: &ModuleKey,
        first_ns: u64,
        code: &'static str,
        text: &str,
        unidentified: bool,
        entries: u64,
        image: Option<UnboundImage>,
    ) {
        let Some(id) = self.records.module_id(key) else {
            self.witness.witness_placement.unresolved += 1;
            self.push_witness_gap(
                key,
                None,
                WITNESS_UNKNOWN_MODULE,
                format!(
                    "a native witness names a module no mapping note registered ({text}); \
                     the use cannot be shown"
                ),
            );
            return;
        };
        self.witness.witness_placement.module += 1;
        let limits = self.unidentified.limits();
        let module_refresh: bool;
        {
            let module = self.records.module_mut(id).expect("indexed module");
            let unbound = module.unbound_use.get_or_insert(UnboundUse {
                first_ns,
                rows: 0,
                reasons: BTreeMap::new(),
                entries: 0,
                images: HashMap::new(),
                images_saturated: false,
                pids_dropped: 0,
            });
            unbound.first_ns = unbound.first_ns.min(first_ns);
            unbound.rows = unbound.rows.saturating_add(1);
            unbound.entries = unbound.entries.saturating_add(entries);
            let count = unbound.reasons.entry(code).or_default();
            *count = count.saturating_add(1);
            // Pre-insert membership: the run-wide set below tells a
            // folded refresh apart from a genuinely new cookie by it
            // (the module never folds, so it remembers past the
            // run-wide ring window).
            module_refresh = image
                .as_ref()
                .is_some_and(|image| unbound.images.contains_key(&image.cookie));
            if let Some(image) = image.clone() {
                Self::insert_unbound_image(
                    &mut unbound.images,
                    &mut unbound.images_saturated,
                    &mut unbound.pids_dropped,
                    limits.per_module,
                    image,
                );
            }
        }
        if let Some(image) = image {
            self.insert_run_wide_unbound_image(limits.global, module_refresh, image);
        }
        if unidentified {
            let module = self.records.module(id).expect("indexed module");
            let path = module.paths.iter().next().cloned().unwrap_or_default();
            self.push_witness_gap(
                key,
                Some(id),
                UNBOUND_USE_SUBJECT,
                format!(
                    "{path}: native witness rows of this module were not bound to a caller \
                     incarnation (first: {text}); module-level positive use only, never \
                     attributed by pid"
                ),
            );
        }
    }
}
