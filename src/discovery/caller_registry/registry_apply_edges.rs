//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;
use crate::attach::capture::Unread;
use crate::discovery::inventory_attach_set::CHANGED_SUBJECT;

owned_state! {
    /// Where witness counts are placed, and the decisions waiting for publication.
    pub(crate) struct WitnessCounts {
        /// Where decided witness rows went (published with the batch).
        witness_placement: WitnessPlacement,
        /// Pending-count placements the last publication decided, in apply
        /// order (P3): drained by the coordinator after each publish.
        pending_count_decisions: Vec<PendingCountDecision>,
        /// Waiting counts whose calls a later waiting count has too, with that
        /// later one: when both are refused, only the later one names them.
        contained_counts: std::collections::HashMap<u64, u64>,
        /// Calls of a waiting count that an earlier one already put in a row,
        /// and which row, unless they are in several.
        placed_before: std::collections::HashMap<u64, (u64, Option<ModuleKey>)>,
    }
}

impl WitnessCounts {
    pub(crate) fn new() -> Self {
        Self {
            witness_placement: WitnessPlacement::default(),
            pending_count_decisions: Vec::new(),
            contained_counts: std::collections::HashMap::new(),
            placed_before: std::collections::HashMap::new(),
        }
    }

    pub(crate) fn placement(&self) -> WitnessPlacement {
        self.witness_placement
    }

    /// A witness row named no module.
    /// Whether every decided witness row went to a library.
    pub(super) fn all_placed(&self) -> bool {
        self.witness_placement.ambiguous == 0 && self.witness_placement.unresolved == 0
    }

    pub(crate) fn note_unresolved(&mut self) {
        self.witness_placement.unresolved += 1;
    }

    /// A row that was told at its module gets a caller.
    pub(crate) fn take_back_module_row(&mut self) {
        self.witness_placement.module = self.witness_placement.module.saturating_sub(1);
    }

    /// A later waiting count has all calls of this one.
    pub(crate) fn note_contained(&mut self, pending_id: u64, later: u64) {
        self.contained_counts.insert(pending_id, later);
    }

    pub(super) fn is_contained_in(&self, pending_id: u64, later: u64) -> bool {
        self.contained_counts.get(&pending_id) == Some(&later)
    }

    /// The last publication's count placements, in apply order.
    pub(crate) fn take_decisions(&mut self) -> Vec<PendingCountDecision> {
        std::mem::take(&mut self.pending_count_decisions)
    }
}

/// The gap that names the calls of a refused count: the one place that
/// gives such a gap its number. It has the pid of its process, because a
/// process without a row is in no list of callers.
fn refused_count_gap(
    (caller, pid): (Option<CallerId>, Option<u32>),
    module: Option<ModuleId>,
    subject: &str,
    calls: u64,
    reason: String,
) -> RegistryGap {
    RegistryGap {
        caller,
        module,
        pid,
        subject: subject.into(),
        reason,
        budget: None,
        units: Some(calls),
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

    /// The row of a running program whose library no look showed: the
    /// program loaded, used and unloaded it between two looks. The count
    /// names the program and the file the hook is on, and a call runs only
    /// where the file is mapped, so the row is made from it. Whether it is
    /// still mapped is not known. A retired caller gets no new row, and a
    /// use that is not told for one admitted module stays as it is.
    pub(super) fn admit_called_edge(
        &mut self,
        caller: CallerId,
        modules: &[ModuleKey],
        first_ns: u64,
    ) {
        let RowPlacement::NoMapping { key } = self.place_bound_row(caller, modules) else {
            return;
        };
        if self.retired.contains(caller) {
            return;
        }
        let Some(id) = self.records.module_id(&key).filter(|id| {
            self.records
                .module(*id)
                .is_some_and(|record| record.admission == AdmissionState::Admitted)
        }) else {
            return;
        };
        // At a limit the use stays in the gaps, as without this row.
        if self.records.admit_caller(caller).is_err()
            || self
                .records
                .admit_edge(caller, id, MappingEvidence::CountedCall, first_ns)
                .is_err()
        {
            return;
        }
        if let Some(edge) = self.records.edge_mut(caller, id) {
            edge.mapping = MappingState::Uncertain;
            edge.mapping_reason = Some(
                "no look showed this library in the program; its calls through the hooks did"
                    .into(),
            );
        }
        self.note_edge_mapping_insert(id, MappingState::Uncertain);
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
        self.admit_called_edge(caller, modules, first_ns);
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
    /// refused count names its calls in one gap. Every outcome is reported
    /// through [`Self::take_pending_count_decisions`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_pending_count(
        &mut self,
        counter: Option<CounterKey>,
        pending_id: u64,
        (caller, pid): (CallerId, Option<u32>),
        modules: &[ModuleKey],
        count: u64,
        first_ns: u64,
        last_ns: u64,
        since_ns: u64,
        base: u64,
    ) {
        let placed_before = self.witness.placed_before.remove(&pending_id);
        let (mut in_row, mut row) = placed_before.unwrap_or((0, None));
        if count > 0 {
            self.admit_called_edge(caller, modules, first_ns);
        }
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
                    // The first calls may be in the row of another provider.
                    let elsewhere = in_row > 0 && row.as_ref() != Some(&key);
                    let told = if elsewhere { in_row } else { 0 };
                    row = (!elsewhere).then(|| key.clone());
                    in_row = in_row.max(count);
                    self.apply(
                        Mutation::NoteCountedUse {
                            counter,
                            caller,
                            module: key.clone(),
                            count: count.saturating_sub(told),
                            first_ns,
                            last_ns,
                            base: base + told,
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
        if let Some(later) = self.witness.contained_counts.remove(&pending_id) {
            if in_row > 0 {
                self.witness.placed_before.insert(later, (in_row, row));
            }
        } else if let PendingCountOutcome::Rejected { reason } = &outcome
            && count > in_row
        {
            self.disclose_refused_count(
                (caller, pid),
                modules,
                count - in_row,
                base + in_row > 0,
                *reason,
            );
        }
        self.witness
            .pending_count_decisions
            .push(PendingCountDecision {
                pending_id,
                outcome,
            });
    }

    /// Names the calls of one refused count, once: `count` of them, and why
    /// no row takes them. `counted_before` says whether this pair already has
    /// calls in a row. It records no witness and no module-level use, and it
    /// shares no memo with the witness gaps, so every refusal is told.
    fn disclose_refused_count(
        &mut self,
        who: (CallerId, Option<u32>),
        modules: &[ModuleKey],
        count: u64,
        counted_before: bool,
        reason: PendingRejection,
    ) {
        let (module, why) = match (reason, modules) {
            (PendingRejection::Ambiguous, _) => (
                None,
                format!(
                    "their endpoint is shared by {} admitted modules, and which of them was \
                     used is ambiguous",
                    modules.len()
                ),
            ),
            (PendingRejection::NoEdge, [key]) => {
                let id = self.records.module_id(key);
                let why = "no mapping ties the caller to this module".to_owned();
                (id, with_key(why, id, key))
            }
            (PendingRejection::NoEdge, _) => {
                (None, "their endpoint left the attach set".to_owned())
            }
        };
        let subject = if counted_before {
            DEMOTED_COUNT_REJECTED
        } else {
            FIRST_COUNT_REJECTED
        };
        self.push_gap(refused_count_gap(
            (Some(who.0), who.1),
            module,
            subject,
            count,
            format!("{count} unattributed calls: {why}, so no row takes them"),
        ));
    }

    /// A retirement boundary is uncertainty, never a witness or a count.
    /// The coordinator supplies disjoint absolute ranges through its watermark.
    /// `why` names the cause where one is known, or is empty.
    pub(crate) fn note_retirement_count_gap(
        &mut self,
        who: (Option<CallerId>, Option<u32>),
        base: u64,
        absolute: u64,
        why: &str,
    ) {
        if absolute <= base {
            return;
        }
        let calls = absolute - base;
        self.record_gap(refused_count_gap(
            who,
            None,
            DEMOTED_COUNT_REJECTED,
            calls,
            format!(
                "the current physical owner is not proven for absolute count range \
                 ({base}, {absolute}] ({calls} unattributed calls); historical counts remain and \
                 no witness or module-level use is recorded{why}"
            ),
        ));
    }

    /// Calls through the hooks of a library file after its bytes were changed,
    /// or, when `unread`, after a change of which p11scope could not tell
    /// before the end whether it was one of the bytes.
    pub(crate) fn note_calls_of_changed_file(
        &mut self,
        caller: Option<CallerId>,
        pid: u32,
        calls: u64,
        unread: Option<Unread>,
    ) {
        if calls == 0 {
            return;
        }
        let what = match unread {
            Some(Unread::InTime) => {
                "the library file was touched while the program used it and could not be read \
                 again in time"
            }
            Some(Unread::Failed) => {
                "the library file was touched while the program used it and could not be read again"
            }
            None => "the library file was changed while the program used it",
        };
        self.record_gap(RegistryGap {
            caller,
            module: None,
            pid: Some(pid),
            subject: DEMOTED_COUNT_REJECTED.into(),
            reason: format!(
                "{what}; up to {calls} calls made after that are not in the row of the old file"
            ),
            budget: None,
            units: Some(calls),
        });
    }

    /// Hooks stay in a library file that has other bytes now.
    pub(crate) fn note_stuck_hooks(&mut self) {
        self.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: CHANGED_SUBJECT.into(),
            reason: "some probes could not be taken out of a library file that was written over; \
                     programs that load it before the capture ends can crash"
                .into(),
            budget: None,
            units: None,
        });
    }

    /// A revival past a counted fold is uncertainty, never a witness
    /// or a count: the folded base lives only in the class
    /// aggregate, so the current absolute cannot rebase past it.
    pub(crate) fn note_fold_revival_count_gap(
        &mut self,
        who: (CallerId, Option<u32>),
        base: u64,
        absolute: u64,
    ) {
        if absolute <= base {
            return;
        }
        let calls = absolute - base;
        self.record_gap(refused_count_gap(
            (Some(who.0), who.1),
            None,
            REVIVED_FOLDED_COUNT,
            calls,
            format!(
                "the pair revived past a counted fold for absolute count range \
                 ({base}, {absolute}] ({calls} unattributed calls); the folded base stays in the \
                 class aggregate and no pre-revival use is recorded"
            ),
        ));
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
