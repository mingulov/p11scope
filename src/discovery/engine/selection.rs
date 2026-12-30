//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::claim_gate::ClaimLosses;
pub(super) use self::publication::*;
pub(super) use self::selection_names::*;
pub(super) use self::table_reads::*;
pub(crate) use self::unseen_answers::UnseenAnswers;

mod claim_gate;
mod coverage;
mod lowering;
mod publication;
mod selection_names;
mod table_reads;
mod unseen_answers;

owned_state! {
    pub(in crate::discovery::engine) struct SelectionState {
        next_selection_binding_id: Option<u64>,
        selection_bindings: BTreeMap<u64, SelectionBindingFact>,
        selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
        selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
        gate: claim_gate::ClaimGate,
        /// The owned target while a silent hook can still prove something.
        owned: Option<NonZeroU64>,
        /// The hooks that were set in the stop in which their library was
        /// mapped. They cover it from its first call, as long as every stop of
        /// the process held.
        held_since_mapped: BTreeSet<u64>,
        /// `C_GetInterface` has its answers at its binding.
        answers: unseen_answers::Answers,
        /// How many size questions the hooks saw, by the libraries that can
        /// have been asked.
        size_questions: unseen_answers::SizeQuestions,
        /// Since when the calls of a getter are counted, by its place.
        counted_since: BTreeMap<plan::AttachKey, u64>,
        /// Where the hooks of these getters are.
        getter_hooks: BTreeMap<u32, unseen_answers::GetterHook>,
        /// Task 1.6 experiment: broad admission. Set once from
        /// `P11SCOPE_BROAD_ADMIT=1` in `discover_plan` (production) or directly
        /// by broad tests; `false` preserves selected admission everywhere.
        broad_admit: bool,
        /// Metrics captures without an explicit `--counter-mode` name that
        /// remedy in provider-refusal reasons. Set once from the capture args
        /// in `discover_plan`; every live rebuild keeps it.
        counter_hint: bool,
    }
}

impl SelectionState {
    /// How this capture admits providers; set once when it is planned.
    pub(in crate::discovery::engine) fn configure(
        &mut self,
        broad_admit: bool,
        counter_hint: bool,
    ) {
        self.broad_admit = broad_admit;
        self.counter_hint = counter_hint;
    }

    /// Every provider is admitted, not only selected ones.
    pub(in crate::discovery::engine) fn broad_admit(&self) -> bool {
        self.broad_admit
    }

    /// Refusal reasons name the counter-mode remedy.
    pub(in crate::discovery::engine) fn counter_hint(&self) -> bool {
        self.counter_hint
    }

    /// The hooks that watch what an interface getter returned.
    pub(in crate::discovery::engine) fn bindings(&self) -> &BTreeMap<u64, SelectionBindingFact> {
        &self.selection_bindings
    }

    /// The committed selection claims.
    pub(in crate::discovery::engine) fn claims(
        &self,
    ) -> &BTreeMap<SelectionClaimKey, SelectionClaim> {
        &self.selection_claims
    }

    /// The committed selected tables.
    pub(in crate::discovery::engine) fn tables(
        &self,
    ) -> &BTreeMap<SelectionTableKey, SelectionTableFact> {
        &self.selection_tables
    }

    /// A commit replaced the plan: the bindings follow its module numbers
    /// and the candidate's claims and tables are the committed ones.
    pub(in crate::discovery::engine) fn commit(
        &mut self,
        modules: &[plan::ModuleSummary],
        claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
        tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    ) {
        for binding in self.selection_bindings.values_mut() {
            if let Some(module) = modules
                .iter()
                .find(|module| module.object == binding.object)
            {
                binding.provider = module.id;
            }
        }
        self.selection_claims = claims;
        self.selection_tables = tables;
    }

    /// The bounded terminal graph installs its copy of the claims and
    /// tables; the caller keeps the replaced ones for its bounded reclaim.
    pub(in crate::discovery::engine) fn exchange(
        &mut self,
        claims: &mut BTreeMap<SelectionClaimKey, SelectionClaim>,
        tables: &mut BTreeMap<SelectionTableKey, SelectionTableFact>,
    ) {
        std::mem::swap(claims, &mut self.selection_claims);
        std::mem::swap(tables, &mut self.selection_tables);
    }

    /// The hooks of `context` were detached: their coverage fails closed (a
    /// naturally closed one stays closed).
    pub(in crate::discovery::engine) fn retire_context(&mut self, context: LoaderContextId) {
        for binding in self.selection_bindings.values_mut() {
            if binding.context == context {
                binding.retired = true;
                binding.coverage.retire();
            }
        }
    }

    /// The owned target ended: naturally, or with its coverage unproven.
    pub(in crate::discovery::engine) fn close_owned(&mut self, natural_exit: bool) {
        for binding in self.selection_bindings.values_mut() {
            if natural_exit {
                binding.coverage.close_naturally();
            } else {
                binding.coverage.invalidate();
            }
        }
    }

    /// The binding's process exited as expected.
    pub(in crate::discovery::engine) fn close_naturally(&mut self, binding: u64) {
        if let Some(binding) = self.selection_bindings.get_mut(&binding) {
            binding.coverage.close_naturally();
        }
    }

    /// The owned target's image is known: every live binding waits for its
    /// first call, or stays uncovered after a loss.
    pub(in crate::discovery::engine) fn begin_owned(&mut self, coverage: SelectionCoverageState) {
        self.owned = match coverage {
            SelectionCoverageState::OwnedPending(generation) => Some(generation),
            _ => None,
        };
        for binding in self.selection_bindings.values_mut() {
            if binding.attached && !binding.retired {
                binding.coverage = coverage;
            }
        }
    }

    /// The hook was set in the stop in which its library was mapped.
    pub(in crate::discovery::engine) fn open_since_mapped(&mut self, binding: u64) {
        if let Some(generation) = self.owned
            && let Some(fact) = self.selection_bindings.get_mut(&binding)
            && fact.attached
            && !fact.retired
        {
            fact.coverage = SelectionCoverageState::OwnedOpen(generation);
            self.held_since_mapped.insert(binding);
        }
    }

    /// Whether the binding covers its library only if every stop held.
    pub(in crate::discovery::engine) fn needs_every_stop(&self, binding: u64) -> bool {
        self.held_since_mapped.contains(&binding)
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            next_selection_binding_id: Some(1),
            selection_bindings: BTreeMap::new(),
            selection_claims: BTreeMap::new(),
            selection_tables: BTreeMap::new(),
            gate: claim_gate::ClaimGate::default(),
            owned: None,
            held_since_mapped: BTreeSet::new(),
            answers: BTreeMap::new(),
            size_questions: BTreeMap::new(),
            counted_since: BTreeMap::new(),
            getter_hooks: BTreeMap::new(),
            broad_admit: false,
            counter_hint: false,
        }
    }
}
