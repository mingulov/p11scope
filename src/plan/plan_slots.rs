//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

impl AttachPlan {
    /// Whether two plans agree on everything the rebuild derives. The
    /// recorded skip list is excluded: every commit's publication
    /// re-derives it from capture-facts history on both paths, and the
    /// unchanged-tick path reproduces the build-time merge exactly. The
    /// remaining exclusions are rebuild outputs that are pure functions of
    /// the verified build inputs (module refusals, refused surfaces,
    /// decoded-occurrence counts) or carried constants (vendor scalars):
    /// they agree on every rebuild-vs-rebuild steady tick, and the
    /// exclusion bridges only walk-vs-rebuild constructor differences
    /// while reuse state converges. (Token and mutation generations are
    /// transparent to equality by their own impls.)
    pub(crate) fn matches_for_stability(&self, other: &Self) -> bool {
        let mut ours = self.clone();
        let mut theirs = other.clone();
        for plan in [&mut ours, &mut theirs] {
            plan.skipped.clear();
            plan.modules_skipped.clear();
            plan.surfaces.clear();
            plan.entries_seen = 0;
            plan.vendor_interfaces = 0;
            plan.interface_list.clear();
            plan.reclaimed.clear();
        }
        ours == theirs
    }

    /// Object authority for one slot of the sealed plan: the slot must be
    /// current, single-owned, authorized, unambiguous and S1-consistent,
    /// its names must freshly agree, and its frozen cookie must name a
    /// canonical non-NONE object protocol whose function remains among the
    /// slot's names. The frozen cookie is preserved, never reselected.
    #[cfg_attr(not(test), allow(dead_code))] // Slices B/C admit markers from this.
    pub(crate) fn object_slot_eligibility(&self, slot: u32) -> ObjectSlotEligibility {
        let Some(entry) = self.slots.get(slot as usize) else {
            let (_, agreement) = crate::kinds::descriptor_index_with_object_agreement(&[]);
            return ObjectSlotEligibility::Refused {
                reason: SemanticRefusal::IncompleteProvider,
                agreement,
            };
        };
        let (_, agreement) = crate::kinds::descriptor_index_with_object_agreement(&entry.names);
        let refused = |reason| ObjectSlotEligibility::Refused { reason, agreement };
        if entry.index != slot {
            return refused(SemanticRefusal::IncompleteProvider);
        }
        if entry.module_ids.is_empty() {
            return refused(SemanticRefusal::IncompleteProvider);
        }
        if entry.module_ids.len() >= 2 {
            return refused(SemanticRefusal::Descriptor);
        }
        if !entry.semantic_authorized {
            return refused(SemanticRefusal::Unattested);
        }
        if entry.semantic_ambiguous {
            return refused(SemanticRefusal::Descriptor);
        }
        if entry.descriptor_index == 0
            || entry.descriptor_index >= p11scope_ebpf_common::MAX_DESCRIPTORS
        {
            return refused(SemanticRefusal::Descriptor);
        }
        if entry.semantics != crate::kinds::DESCRIPTORS[entry.descriptor_index as usize] {
            return refused(SemanticRefusal::Descriptor);
        }
        if agreement != AliasAgreement::Agree {
            return refused(SemanticRefusal::Descriptor);
        }
        // The frozen cookie is preserved, never reselected: its function
        // must remain among the slot's names with a canonical non-NONE
        // object protocol. Extensions can only narrow, never upgrade.
        let function = entry.descriptor_index - 1;
        if !entry
            .names
            .iter()
            .any(|name| crate::kinds::function_id(name) == Some(function))
        {
            return refused(SemanticRefusal::Descriptor);
        }
        if p11scope_ebpf_common::object_wire::canonical_object_wire(function)
            == p11scope_ebpf_common::object_wire::none_object_wire()
        {
            return refused(SemanticRefusal::Descriptor);
        }
        ObjectSlotEligibility::Eligible {
            descriptor_index: entry.descriptor_index,
        }
    }

    /// Initial subset only: retain descriptor decisions made with every rival
    /// claim still present, then allocate a fresh dense slot space.
    pub(crate) fn attested_subset(
        &self,
        providers: &BTreeSet<PinnedObjectId>,
        degraded: &BTreeSet<AttachKey>,
    ) -> Result<Self, String> {
        if self.counter_consumed_end != 0
            || !self.retired_slots.is_empty()
            || !self.provisional_get_function_list.is_empty()
        {
            return Err("semantic subsets require a fresh initial plan".into());
        }
        let selected: BTreeSet<_> = self
            .modules
            .iter()
            .filter(|module| providers.contains(&module.object))
            .map(|module| module.id)
            .collect();
        let mut slots: Vec<_> = self
            .slots
            .iter()
            .filter(|slot| slot.module_ids.iter().any(|id| selected.contains(id)))
            .cloned()
            .collect();
        let referenced: BTreeSet<_> = slots
            .iter()
            .flat_map(|slot| slot.module_ids.iter().copied())
            .collect();
        let ids: BTreeMap<_, _> = self
            .modules
            .iter()
            .filter(|module| referenced.contains(&module.id))
            .enumerate()
            .map(|(index, module)| (module.id, ModuleId(index as u32)))
            .collect();
        let old_standard: Vec<bool> = slots
            .iter()
            .map(|slot| self.standard_layout_slots.contains(&slot.index))
            .collect();
        for (index, slot) in slots.iter_mut().enumerate() {
            slot.index = index as u32;
            if degraded.contains(&AttachKey::of(slot)) {
                slot.descriptor_index = 0;
                slot.semantics = SlotSemantics::COUNT_ONLY;
                slot.semantic_authorized = false;
                slot.semantic_ambiguous = true;
            }
            for id in &mut slot.module_ids {
                *id = ids[id];
            }
        }
        let mut subset = Self::from_slots_with_policy(slots, AdmissionPolicy::detailed())?;
        subset.modules = self
            .modules
            .iter()
            .filter(|module| referenced.contains(&module.id))
            .cloned()
            .map(|mut module| {
                module.id = ids[&module.id];
                module
            })
            .collect();
        subset.slot_ordinals = self
            .slot_ordinals
            .iter()
            .filter(|(key, _)| subset.slot_by_key.contains_key(key))
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        subset.slot_unnamed_reasons = self
            .slot_unnamed_reasons
            .iter()
            .filter(|(key, _)| subset.slot_by_key.contains_key(key))
            .map(|(key, value)| (*key, value.clone()))
            .collect();
        subset.object_identities = self.object_identities.clone();
        subset.counter_hint = self.counter_hint;
        subset.standard_layout_slots = subset
            .slots
            .iter()
            .enumerate()
            .filter(|(index, slot)| old_standard[*index] && slot.semantic_authorized)
            .map(|(index, _)| index as u32)
            .collect();
        subset.standard_layout_evidence = self.standard_layout_evidence.clone();
        subset.validate_slot_index()?;
        Ok(subset)
    }

    pub fn from_slots(slots: Vec<Slot>) -> Self {
        Self::from_indexed_slots(slots, AdmissionPolicy::detailed())
            .expect("slots must have dense indices and unique exact targets")
    }

    pub fn from_slots_with_policy(
        slots: Vec<Slot>,
        admission_policy: AdmissionPolicy,
    ) -> Result<Self, String> {
        admission_policy.validate_count(slots.len())?;
        let plan = Self::from_indexed_slots(slots, admission_policy)?;
        plan.validate_slot_index()?;
        Ok(plan)
    }

    pub(super) fn from_indexed_slots(
        slots: Vec<Slot>,
        admission_policy: AdmissionPolicy,
    ) -> Result<Self, String> {
        let mut slot_by_key = BTreeMap::new();
        let aggregate_owners: Vec<_> = slots
            .iter()
            .map(|slot| AggregateOwner::from_module_ids(&slot.module_ids))
            .collect();
        for (position, slot) in slots.iter().enumerate() {
            if slot.index as usize != position {
                return Err(format!(
                    "slot index {} does not match its allocated position {position}",
                    slot.index
                ));
            }
            if slot_by_key.insert(AttachKey::of(slot), position).is_some() {
                return Err("one exact target may occupy one slot".into());
            }
        }
        Ok(Self {
            slots,
            modules: vec![],
            uncorroborated_candidates: 0,
            skipped: vec![],
            modules_skipped: vec![],
            refused_module_objects: vec![],
            entries_seen: 0,
            surfaces: vec![],
            vendor_interfaces: 0,
            interface_list: "absent".into(),
            module_ambiguous: aggregate_owners
                .iter()
                .filter(|owner| matches!(owner, AggregateOwner::Ambiguous))
                .count(),
            slot_by_key,
            retired_keys: BTreeMap::new(),
            revivable: BTreeMap::new(),
            provisional_get_function_list: BTreeMap::new(),
            reclaimed: BTreeMap::new(),
            retired_slots: BTreeSet::new(),
            aggregate_owners,
            counter_consumed_end: 0,
            admission_policy,
            admission_scope: AdmissionScope::Named,
            counter_hint: false,
            slot_ordinals: BTreeMap::new(),
            slot_unnamed_reasons: BTreeMap::new(),
            object_identities: BTreeMap::new(),
            first_plan_objects: BTreeSet::new(),
            first_plan_had_provider: false,
            standard_layout_slots: BTreeSet::new(),
            stopped_reading: BTreeSet::new(),
            standard_layout_evidence: BTreeSet::new(),
            mutations: MutationCount::default(),
            token: PlanToken::default(),
        })
    }

    /// Whether this slot's semantic authority is standard-layout scan
    /// evidence only (no manifest/confirmed table behind it).
    pub(crate) fn is_standard_layout_slot(&self, slot: u32) -> bool {
        self.standard_layout_slots.contains(&slot)
    }

    /// Number of standard-layout-only slots in this plan.
    pub(crate) fn standard_layout_slot_count(&self) -> u64 {
        self.standard_layout_slots.len() as u64
    }

    /// Slots that cannot produce semantic attribution in this plan:
    /// unauthorized slots, plus authorized slots whose descriptor was
    /// frozen count-only at attach (verified only after probes linked,
    /// so their BPF cookies read no argument). Reporting the frozen
    /// remainder as unverified keeps the named gap and its remedy
    /// honest until an upgrade path lands (review F2, option (c)).
    pub(crate) fn semantic_unverified_slot_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| {
                !slot.semantic_authorized
                    || (slot.descriptor_index == 0 && !slot.semantic_ambiguous)
            })
            .count()
    }

    /// What the probe of this slot does with the arguments of a call. The
    /// attached descriptor decides: proof that came after the probe was
    /// attached does not change what the probe reads.
    pub(crate) fn argument_reads(&self, slot: &Slot) -> ArgumentReads {
        if self.stopped_reading.contains(&AttachKey::of(slot)) {
            ArgumentReads::AtFirst
        } else if slot.descriptor_index != 0 {
            ArgumentReads::Always
        } else {
            ArgumentReads::Never
        }
    }

    /// Layout-evidence labels behind the standard-layout slots.
    pub(crate) fn standard_layout_evidence(&self) -> Vec<&'static str> {
        self.standard_layout_evidence.iter().copied().collect()
    }

    /// Every table ordinal that reached this slot's exact target, sorted.
    pub(crate) fn ordinals_of(&self, slot: &Slot) -> Vec<SlotOrdinal> {
        self.slot_ordinals
            .get(&AttachKey::of(slot))
            .map(|ordinals| ordinals.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Why this slot's names stayed unknown, as stable schema tokens,
    /// sorted. Empty unless the slot's names are `[UNKNOWN_FUNCTION_NAME]`.
    pub(crate) fn unnamed_reasons_of(&self, slot: &Slot) -> Vec<&'static str> {
        // Extend surgery can leave a retired unknown slot and a fresh
        // named slot sharing one AttachKey while the key-keyed reasons
        // map keeps the unknown sibling's entry (the retain covers
        // retired positions too). Gate on this slot's own names so a
        // named row never borrows its sibling's reasons.
        if slot.names.as_slice() != [UNKNOWN_FUNCTION_NAME] {
            return Vec::new();
        }
        self.slot_unnamed_reasons
            .get(&AttachKey::of(slot))
            .map(|reasons| reasons.iter().copied().map(UnprovenNames::token).collect())
            .unwrap_or_default()
    }

    /// Test-only read of the standard-layout slot set, so carry twins
    /// can assert the verified basis before driving the re-proof.
    #[cfg(test)]
    pub(crate) fn standard_layout_slots_for_test(&self) -> &BTreeSet<u32> {
        &self.standard_layout_slots
    }

    /// Test-only: drops every unnamed-reason entry, so counter-staging
    /// twins can compare the same plan with and without reasons.
    #[cfg(test)]
    pub(crate) fn strip_unnamed_reasons_for_test(&mut self) {
        self.mutations.bump();
        self.slot_unnamed_reasons.clear();
    }

    /// Drops unnamed-reason entries no surviving slot can read. An
    /// entry stays only while some slot under its key still names
    /// `unknown` — retired rows keep rendering, so they count too.
    /// Shared by extend surgery and the unlinked-cell give-backs so
    /// the map cannot outlive its rows.
    pub(super) fn retain_readable_unnamed_reasons(&mut self) {
        let unknown_keys: BTreeSet<AttachKey> = self
            .slots
            .iter()
            .filter(|slot| slot.names.as_slice() == [UNKNOWN_FUNCTION_NAME])
            .map(AttachKey::of)
            .collect();
        self.slot_unnamed_reasons
            .retain(|key, _| unknown_keys.contains(key));
    }

    /// Borrow presentation metadata before reserving its eventual owned copy.
    pub(crate) fn borrowed_ordinals_of(
        &self,
        slot: &Slot,
    ) -> impl Iterator<Item = SlotOrdinal> + '_ {
        self.slot_ordinals
            .get(&AttachKey::of(slot))
            .into_iter()
            .flat_map(|ordinals| ordinals.iter().copied())
    }

    pub(crate) fn ordinal_count(&self, slot: &Slot) -> usize {
        self.slot_ordinals
            .get(&AttachKey::of(slot))
            .map_or(0, BTreeSet::len)
    }

    /// The pinned identity of the object this slot attaches into, when the
    /// plan was built with the pins in hand.
    pub(crate) fn target_object_of(&self, slot: &Slot) -> Option<TargetObject> {
        self.object_identities.get(&slot.object).cloned()
    }

    pub(crate) fn borrowed_target_object_of(&self, slot: &Slot) -> Option<&TargetObject> {
        self.object_identities.get(&slot.object)
    }

    /// The one display label for `slot` ([`presented_label`]).
    pub(crate) fn label_of(&self, slot: &Slot) -> String {
        presented_label(&slot.names, &self.ordinals_of(slot), slot.file_offset)
    }

    /// Records the pinned identity of every object a slot or module of this
    /// plan uses. Called wherever a plan is built from pins, so a later
    /// report can identify a target even after its pin retires.
    pub(super) fn note_object_identities(&mut self, pinned: &PinnedObjects) {
        self.mutations.bump();
        let objects: BTreeSet<PinnedObjectId> = self
            .slots
            .iter()
            .map(|slot| slot.object)
            .chain(self.modules.iter().map(|module| module.object))
            .collect();
        for id in objects {
            if let Some(summary) = pinned.summary(id) {
                self.object_identities.insert(
                    id,
                    TargetObject {
                        dev: (summary.key.device.major, summary.key.device.minor),
                        ino: summary.key.inode,
                        sha256: (!summary.sha256.is_empty()).then(|| summary.sha256.to_string()),
                    },
                );
            }
        }
    }

    /// The plan as it reads after its pin was filed under another key.
    #[cfg(test)]
    pub(crate) fn set_target_object_for_test(
        &mut self,
        object: PinnedObjectId,
        target: TargetObject,
    ) {
        self.object_identities.insert(object, target);
    }

    pub const fn admission_policy(&self) -> AdmissionPolicy {
        self.admission_policy
    }

    pub const fn admission_scope(&self) -> AdmissionScope {
        self.admission_scope
    }

    /// Re-admit this plan's exact slots under a counter budget, preserving
    /// slots, activity, modules and evidence. Rebuilds do not preserve the
    /// policy: `rebuild_discovered` always lowers a Detailed plan, so Engine
    /// callers that need Counters must re-admit the retained plan afterwards
    /// (counter starts do this via `restore_counters_policy_after_retain`).
    pub(crate) fn with_counters_policy(
        &self,
        budget: crate::capacity::CounterBudget,
    ) -> Result<Self, String> {
        budget.validate_count(self.slots.len())?;
        let mut next = self.clone();
        next.admission_policy = AdmissionPolicy::Counters(budget);
        Ok(next)
    }

    /// Shed every slot's argument-read authority ahead of counter
    /// re-admission: descriptor, semantics and authorization back to
    /// count-only, identities and names untouched. Counter captures
    /// never read arguments, so a manifest-authorized discovery plan
    /// converts losslessly. [`with_counters_policy`](Self::with_counters_policy)
    /// keeps its preserving contract: a semantic plan handed to it
    /// directly still fails Counters validation downstream.
    pub(crate) fn demote_slots_to_count_only(&mut self) {
        self.mutations.bump();
        for slot in &mut self.slots {
            slot.descriptor_index = 0;
            slot.semantics = SlotSemantics::COUNT_ONLY;
            slot.semantic_authorized = false;
        }
    }

    /// The one counter re-admission triple both engine sites share:
    /// validate the budget before any mutation (a refusal leaves the
    /// plan untouched), shed argument-read authority counters never
    /// use, then flip to the Counters policy. A future site that
    /// admits counters must call this, never the preserving
    /// [`with_counters_policy`](Self::with_counters_policy) directly.
    pub(crate) fn admit_counters_under_budget(
        &mut self,
        budget: crate::capacity::CounterBudget,
    ) -> Result<(), String> {
        budget.validate_count(self.slots.len())?;
        self.demote_slots_to_count_only();
        *self = self.with_counters_policy(budget)?;
        Ok(())
    }

    /// Restore the staged counter prefix on a freshly rebuilt plan, which
    /// always starts unconsumed. The caller passes the committed staged
    /// length (the directory high-water); lengths past the slots refuse.
    pub(crate) fn adopt_counter_consumed(&mut self, consumed: u32) -> Result<(), String> {
        if consumed as usize > self.slots.len() {
            return Err(format!(
                "counter staged prefix {consumed} exceeds {} plan slots",
                self.slots.len()
            ));
        }
        self.counter_consumed_end = consumed;
        Ok(())
    }

    /// Exclusive end of consumed counter history, independent of publication.
    #[cfg_attr(not(test), allow(dead_code))] // The counter staging adapter is a separate slice.
    pub(crate) const fn counter_consumed_end(&self) -> u32 {
        self.counter_consumed_end
    }

    /// Consume the complete fresh tail of this same historical plan exactly
    /// once. The caller must finish charged topology/provider/commit-absence
    /// preflight first and acquire this floor before directory/native mutation.
    /// This allocation-free port grants no map, link or publication authority.
    /// Rollback deactivates failed cells without refunding their positions;
    /// previously published cells likewise survive later inactivity.
    #[cfg_attr(not(test), allow(dead_code))] // The counter staging adapter is a separate slice.
    pub(crate) fn consume_counter_extent(
        &mut self,
        first: u32,
        end: u32,
    ) -> Result<(), CounterHistoryError> {
        self.mutations.bump();
        let AdmissionPolicy::Counters(budget) = self.admission_policy else {
            return Err(CounterHistoryError::Policy);
        };
        if first >= end
            || end as usize != self.slots.len()
            || u64::from(end) > budget.endpoint_limit()
        {
            return Err(CounterHistoryError::Extent);
        }
        if first != self.counter_consumed_end {
            return Err(CounterHistoryError::Frontier);
        }
        if self.slots.iter().enumerate().any(|(position, slot)| {
            slot.index as usize != position
                || (position >= first as usize && !self.is_active(slot.index))
        }) {
            return Err(CounterHistoryError::Topology);
        }
        self.counter_consumed_end = end;
        Ok(())
    }
}
