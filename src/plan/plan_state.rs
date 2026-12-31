//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan.rs

use p11scope_file_functions::STANDARD_GETTER_NAMES;

use super::*;

/// Mutation generation of one [`AttachPlan`] value. Bumped first by every
/// `&mut self` method so the conservative cursor's fence notices in-place
/// writes. Transparent to plan equality.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct MutationCount(pub(super) u64);

impl PartialEq for MutationCount {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl MutationCount {
    pub(super) fn bump(&mut self) {
        self.0 = self.0.wrapping_add(1);
    }
}

/// Identity of one [`AttachPlan`] value. Minted from a process-wide counter
/// the way `mint_pin_copy_cache_id` mints pin generations; the counter never
/// wraps, and exhaustion (or contention loss) yields [`PLAN_TOKEN_POISON`],
/// which the fence always refuses. `Clone` mints a fresh token, so no
/// whole-plan replacement can replay an old fence. Transparent to plan
/// equality; prints nothing.
// consumed by T4: read only by the plan fence until the graph polls it.
pub(super) struct PlanToken(pub(super) u64);

/// Token value the plan fence always refuses: minted only when the token
/// counter is exhausted.
pub(super) const PLAN_TOKEN_POISON: u64 = u64::MAX;

pub(super) static NEXT_PLAN_TOKEN: AtomicU64 = AtomicU64::new(0);

impl PlanToken {
    pub(super) fn mint() -> Self {
        Self(
            NEXT_PLAN_TOKEN
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                    old.checked_add(1)
                })
                .unwrap_or(PLAN_TOKEN_POISON),
        )
    }
}

impl Clone for PlanToken {
    fn clone(&self) -> Self {
        Self::mint()
    }
}

impl Default for PlanToken {
    fn default() -> Self {
        Self::mint()
    }
}

impl PartialEq for PlanToken {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl std::fmt::Debug for PlanToken {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(())
    }
}

/// The one physical attachment identity. A pathname is diagnostic data, not
/// identity: attachment always uses the retained pinned object fd.
#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct AttachKey {
    pub object: PinnedObjectId,
    pub file_offset: u64,
}

impl AttachKey {
    pub(crate) fn of(slot: &Slot) -> Self {
        Self {
            object: slot.object,
            file_offset: slot.file_offset,
        }
    }
}

/// A getter of a library whose tables do not show it (yet): its calls are
/// counted from the moment the library is hooked. The slot is the one that a
/// table with this function would get.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ProvisionalGetter {
    /// The standard name: a table calls it so whatever the export is called.
    pub(crate) name: &'static str,
    pub(crate) module: ModuleId,
    pub(crate) object: PinnedObjectId,
    pub(crate) object_path: String,
    pub(crate) file_offset: u64,
}

/// The getter that a slot of this one name counts.
pub(super) fn getter_of(names: &[String]) -> Option<&'static str> {
    let [name] = names else { return None };
    let mut getters = STANDARD_GETTER_NAMES.iter().copied();
    getters.find(|getter| getter == name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectionTableTarget {
    pub(crate) object: PinnedObjectId,
    pub(crate) object_path: String,
    pub(crate) file_offset: u64,
    pub(crate) name: &'static str,
    pub(crate) ordinal: Option<u16>,
    /// Why `name` is unknown, when it is: `Some` exactly when `name` is
    /// `UNKNOWN_FUNCTION_NAME` (no exact-standard v3 query proved it).
    pub(crate) unproven: Option<UnprovenNames>,
    // Foreign targets can acquire this binding only through comparable pins.
    pub(super) provider: PinnedObjectId,
}

/// One selection table's claims per exact target: the display path,
/// the claimed names, their positions, and why unproven names stay
/// unknown.
pub(super) struct GroupedSelectionClaims {
    pub(super) path: String,
    pub(super) names: BTreeSet<&'static str>,
    pub(super) ordinals: BTreeSet<u16>,
    pub(super) unproven: BTreeSet<UnprovenNames>,
}

impl SelectionTableTarget {
    pub(crate) fn provider_local(
        object: PinnedObjectId,
        object_path: String,
        file_offset: u64,
        name: &'static str,
    ) -> Self {
        Self {
            object,
            object_path,
            file_offset,
            name,
            ordinal: standard_ordinal(name),
            unproven: (name == UNKNOWN_FUNCTION_NAME)
                .then_some(UnprovenNames::SelectionWithoutStandardProof),
            provider: object,
        }
    }

    pub(crate) fn from_pinned(
        provider: PinnedObjectId,
        object: PinnedObjectId,
        object_path: String,
        file_offset: u64,
        name: &'static str,
        ordinal: u16,
        pinned: &PinnedObjects,
    ) -> Option<Self> {
        matches!((pinned.abi_for(provider), pinned.abi_for(object)),
            (Some(provider), Some(target)) if provider == target)
        .then_some(Self {
            object,
            object_path,
            file_offset,
            name,
            ordinal: Some(ordinal),
            unproven: (name == UNKNOWN_FUNCTION_NAME)
                .then_some(UnprovenNames::SelectionWithoutStandardProof),
            provider,
        })
    }
}

/// The finite link work induced by one complete rebuilt-plan snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct AttachDelta {
    pub new: Vec<Slot>,
    pub replace: Vec<Slot>,
    pub retire: Vec<Slot>,
}

/// Refusal before counter history is consumed; no native authority is implied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CounterHistoryError {
    Policy,
    Extent,
    Frontier,
    Topology,
}

/// The retired generations remembered for one exact target: at most one
/// count-only and one semantic retired position. A flip-flopping key keeps
/// both shapes, so an exact-shape return reoccupies its own generation
/// instead of burning a fresh slot per alternation, and growth stays
/// capped at two generations per key. An active key may hold memory for
/// its retired other-shape generation; only a position that is still
/// retired, keyed and shaped as remembered is ever revived (see
/// [`RetiredMemory::facts`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RetiredPositions {
    pub(super) semantic: Option<usize>,
    pub(super) count_only: Option<usize>,
}

impl RetiredPositions {
    pub(crate) fn get(self, semantic: bool) -> Option<usize> {
        if semantic {
            self.semantic
        } else {
            self.count_only
        }
    }

    /// Whether either remembered generation sits at `position`.
    pub(crate) fn contains(self, position: usize) -> bool {
        self.semantic == Some(position) || self.count_only == Some(position)
    }

    pub(super) fn set(&mut self, semantic: bool, position: usize) {
        if semantic {
            self.semantic = Some(position);
            if self.count_only == Some(position) {
                self.count_only = None;
            }
        } else {
            self.count_only = Some(position);
            if self.semantic == Some(position) {
                self.semantic = None;
            }
        }
    }

    /// Drops every remembered generation at `position`. Returns whether
    /// nothing is remembered anymore.
    pub(super) fn clear_position(&mut self, position: usize) -> bool {
        if self.semantic == Some(position) {
            self.semantic = None;
        }
        if self.count_only == Some(position) {
            self.count_only = None;
        }
        self.is_empty()
    }

    pub(super) fn is_empty(self) -> bool {
        self.semantic.is_none() && self.count_only.is_none()
    }

    /// Every remembered position, semantic first.
    pub(crate) fn iter(self) -> impl Iterator<Item = usize> {
        [self.semantic, self.count_only].into_iter().flatten()
    }

    #[cfg(test)]
    pub(crate) fn at(semantic: bool, position: usize) -> Self {
        let mut remembered = Self::default();
        remembered.set(semantic, position);
        remembered
    }
}

/// Remembers `position` — whose retired slot reads `semantic` — for `key`,
/// keeping the key's remembered other-shape generation.
pub(crate) fn remember_retired(
    memory: &mut BTreeMap<AttachKey, RetiredPositions>,
    key: AttachKey,
    position: usize,
    semantic: bool,
) {
    memory.entry(key).or_default().set(semantic, position);
}

/// Forgets `key`'s remembered generations at `position` (a reclaimed index
/// is active now); generations the key still holds elsewhere stay, and a
/// key with nothing left leaves the memory.
pub(super) fn forget_memory_at(
    memory: &mut BTreeMap<AttachKey, RetiredPositions>,
    key: &AttachKey,
    position: usize,
) {
    if let Some(remembered) = memory.get_mut(key)
        && remembered.clear_position(position)
    {
        memory.remove(key);
    }
}

/// Keeps the remembered generations `keep` maps to a new position (an
/// excision's compaction or a withdrawal's floor); anything unmapped, and
/// any key left with nothing, leaves the memory.
pub(super) fn retain_memory(
    memory: &mut BTreeMap<AttachKey, RetiredPositions>,
    keep: impl Fn(usize) -> Option<usize>,
) {
    *memory = memory
        .iter()
        .filter_map(|(key, remembered)| {
            let mut mapped = RetiredPositions::default();
            for (semantic, position) in
                [(true, remembered.semantic), (false, remembered.count_only)]
            {
                if let Some(next) = position.and_then(&keep) {
                    mapped.set(semantic, next);
                }
            }
            (!mapped.is_empty()).then_some((*key, mapped))
        })
        .collect();
}

/// Facts about one retired slot index that decide whether a returning
/// exact target may reoccupy it. Shared by merge accounting, extension
/// capacity validation and extend allocation through [`reclaimable`].
pub(super) struct RetiredSlotFacts<'a> {
    pub(super) position: usize,
    pub(super) key: AttachKey,
    pub(super) slot: &'a Slot,
    pub(super) identity: Option<&'a TargetObject>,
}

/// The returning target's side of the reclaim decision.
pub(super) struct ReclaimTarget<'a> {
    pub(super) key: AttachKey,
    pub(super) path: &'a str,
    pub(super) names: &'a [String],
    pub(super) descriptor_index: u32,
    pub(super) semantic_authorized: bool,
    pub(super) identity: Option<&'a TargetObject>,
}

/// The one reclaim predicate: a returning exact target may reoccupy a
/// retired index only when it is the same exact target, or — for a new pin
/// of the same file — the same file offset, path and names, with a
/// positive file identity match on both sides. A missing identity never
/// reclaims: path names are not identity. A count-only return onto a
/// retired semantic cell (the forward flip) reoccupies it as count-only,
/// the way the kept path keeps a count-only cell's descriptor at zero;
/// it loses nothing, so it reoccupies directly, same-key (names subset)
/// or cross-pin (exact names). A semantic return onto a retired
/// count-only cell (the reverse flip) is not matched here at all: it goes
/// through [`reclaimable_reverse_flip`] and takes a fresh semantic index
/// while the budget has room, so flip-flopping generations keep both
/// shapes within two generations per key. Aggregated ownership is applied
/// separately (a reclaim that would make a semantic cell ambiguous
/// downgrades it to count-only and reports the ambiguity) so merge can
/// account the same set before module IDs are resolved.
pub(super) fn reclaimable(old: &RetiredSlotFacts<'_>, new: &ReclaimTarget<'_>) -> bool {
    if AttachKey::of(old.slot) != old.key {
        return false;
    }
    if old.key == new.key {
        if old.slot.descriptor_index == new.descriptor_index && old.slot.names == new.names {
            return true;
        }
        // A same-key return that presents no learned names, or only names the
        // retired cell already carried, is the same exact target as a
        // count-only cell: it reoccupies its own retired index instead of
        // burning a fresh one. Extend restores the old authorized names the
        // way the kept path restores them over `unknown`, keeps the cell
        // count-only, and attaches a new link, so the retired cell's
        // descriptor is never applied. Anything wider or different, or any
        // authorized/descriptor-bearing return, stays an exact-shape match
        // only (a semantic return onto a count-only cell is the reverse
        // flip, handled separately).
        return new.descriptor_index == 0
            && !new.semantic_authorized
            && !new.names.is_empty()
            && new
                .names
                .iter()
                .all(|name| name == UNKNOWN_FUNCTION_NAME || old.slot.names.contains(name));
    }
    if old.key.file_offset != new.key.file_offset {
        return false;
    }
    if old.slot.object_path != new.path {
        return false;
    }
    let (Some(old_identity), Some(new_identity)) = (old.identity, new.identity) else {
        return false;
    };
    if old_identity != new_identity
        || old_identity.sha256.is_none()
        || new_identity.sha256.is_none()
    {
        return false;
    }
    // A new pin of the same file reoccupies a retired cell of the
    // same shape, or forward-flips onto a retired semantic cell when
    // the return is count-only: that loses nothing (extend keeps the
    // old authorized names, stays count-only and attaches a new link),
    // so it reoccupies directly. Names stay exact across pins; the
    // reverse flip (a semantic return onto a count-only cell) is
    // matched separately.
    if old.slot.names != new.names {
        return false;
    }
    if old.slot.descriptor_index == new.descriptor_index {
        return true;
    }
    old.slot.descriptor_index != 0
        && new.descriptor_index == 0
        && !new.semantic_authorized
        && !new.names.is_empty()
}

/// The reverse flip: a semantic return onto its own (same key) or its
/// file's (cross-ID new pin) retired count-only cell. Same name rules as
/// [`reclaimable`] — a names subset same-key, exact names across pins —
/// and the same positive file identity match across pins. Callers only
/// reoccupy through this predicate when no fresh semantic index fits, and
/// then report the lowering as a counted capacity lowering.
pub(super) fn reclaimable_reverse_flip(
    old: &RetiredSlotFacts<'_>,
    new: &ReclaimTarget<'_>,
) -> bool {
    if AttachKey::of(old.slot) != old.key {
        return false;
    }
    if old.slot.descriptor_index != 0 || new.descriptor_index == 0 {
        return false;
    }
    if new.names.is_empty() {
        return false;
    }
    if old.key == new.key {
        return new
            .names
            .iter()
            .all(|name| name == UNKNOWN_FUNCTION_NAME || old.slot.names.contains(name));
    }
    if old.key.file_offset != new.key.file_offset {
        return false;
    }
    if old.slot.object_path != new.path {
        return false;
    }
    let (Some(old_identity), Some(new_identity)) = (old.identity, new.identity) else {
        return false;
    };
    old_identity == new_identity
        && old_identity.sha256.is_some()
        && new_identity.sha256.is_some()
        && old.slot.names == new.names
}

/// Migration predicate for a same-file new pin arriving while the old pin
/// is still active: same offset, path, names, descriptor and a positive
/// file identity match on both sides. Every mismatch fails closed.
pub(super) fn migration_matches(
    old: &Slot,
    old_identity: Option<&TargetObject>,
    new: &Slot,
    new_identity: Option<&TargetObject>,
) -> bool {
    if old.file_offset != new.file_offset || old.object_path != new.object_path {
        return false;
    }
    if old.descriptor_index != new.descriptor_index || old.names != new.names {
        return false;
    }
    let (Some(old_identity), Some(new_identity)) = (old_identity, new_identity) else {
        return false;
    };
    old_identity == new_identity && old_identity.sha256.is_some() && new_identity.sha256.is_some()
}

/// See [`RetiredMemory::cross_index`].
pub(super) type RetiredIndex<'a> = BTreeMap<(u64, &'a str), Vec<(AttachKey, bool)>>;

/// Retired-slot memory borrowed from a plan (or from merge's
/// [`ExistingAllocation`]) for reclaim decisions.
pub(super) struct RetiredMemory<'a> {
    pub(super) revivable: &'a BTreeMap<AttachKey, RetiredPositions>,
    pub(super) retired_keys: &'a BTreeMap<AttachKey, RetiredPositions>,
    pub(super) retired_slots: &'a BTreeSet<usize>,
    pub(super) slots: &'a [Slot],
    pub(super) identities: &'a BTreeMap<PinnedObjectId, TargetObject>,
}

impl RetiredMemory<'_> {
    /// The retired facts for `old_key`'s remembered `semantic` generation,
    /// or `None` unless that generation is still cleared revivable at its
    /// remembered, still-retired position with a matching key and shape.
    /// Every inconsistency fails closed.
    pub(super) fn facts(
        &self,
        old_key: &AttachKey,
        semantic: bool,
    ) -> Option<RetiredSlotFacts<'_>> {
        let position = self.revivable.get(old_key)?.get(semantic)?;
        if self
            .retired_keys
            .get(old_key)
            .and_then(|remembered| remembered.get(semantic))
            != Some(position)
        {
            return None;
        }
        if !self.retired_slots.contains(&position) {
            return None;
        }
        let slot = self.slots.get(position)?;
        if AttachKey::of(slot) != *old_key || (slot.descriptor_index != 0) != semantic {
            return None;
        }
        Some(RetiredSlotFacts {
            position,
            key: *old_key,
            slot,
            identity: self.identities.get(&slot.object),
        })
    }

    /// The retired facts for the generation of `old_key` remembered at
    /// `position`, with its shape, or `None` when neither generation names
    /// that position. Re-checks a ticketed position against the memory.
    pub(super) fn facts_at(
        &self,
        old_key: &AttachKey,
        position: usize,
    ) -> Option<(RetiredSlotFacts<'_>, bool)> {
        for semantic in [true, false] {
            if let Some(facts) = self.facts(old_key, semantic)
                && facts.position == position
            {
                return Some((facts, semantic));
            }
        }
        None
    }

    /// Retired generations by `(file offset, path)` for cross-ID candidate
    /// lookup without scanning every revivable key once per new target.
    /// Merge builds it once and reads it for every provider.
    /// Each entry names its old key and shape; callers match exact-shape
    /// candidates before flip candidates.
    pub(super) fn cross_index(&self) -> RetiredIndex<'_> {
        let mut index = RetiredIndex::new();
        for old_key in self.revivable.keys() {
            for semantic in [true, false] {
                let Some(facts) = self.facts(old_key, semantic) else {
                    continue;
                };
                index
                    .entry((old_key.file_offset, facts.slot.object_path.as_str()))
                    .or_default()
                    .push((*old_key, semantic));
            }
        }
        index
    }
}

pub(super) fn reclaim_target_from_slot<'a>(
    slot: &'a Slot,
    identities: &'a BTreeMap<PinnedObjectId, TargetObject>,
) -> ReclaimTarget<'a> {
    ReclaimTarget {
        key: AttachKey::of(slot),
        path: &slot.object_path,
        names: &slot.names,
        descriptor_index: slot.descriptor_index,
        semantic_authorized: slot.semantic_authorized,
        identity: identities.get(&slot.object),
    }
}

#[expect(clippy::disallowed_fields, reason = "the numbers are for the output")]
pub(super) fn target_object_from_summary(
    summary: &crate::discovery::identity::PinnedSummary<'_>,
) -> TargetObject {
    TargetObject {
        dev: (summary.key.device.major, summary.key.device.minor),
        ino: summary.key.inode,
        sha256: (!summary.sha256.is_empty()).then(|| summary.sha256.to_string()),
        identity: summary.identity(),
    }
}

/// The slot shape a key's targets would build when every target survives
/// table admission: one presented name, no aliases, and one authorization
/// value across all of them. Only that robust shape is used for merge's
/// reclaim accounting: any subset of the key's targets then builds exactly
/// the predicted names and descriptor, so merge and extend agree by
/// construction. A key a second group also targets is charged only when
/// `reclaim_tickets` proved every claiming group would build the same
/// count-only shape on its own, so no admission subset can change it.
struct PredictedShape<'a> {
    name: &'a str,
    path: &'a str,
    authorized: bool,
    /// Every target of the key so far agrees and none carries an alias.
    robust: bool,
}

/// Every key of `group` with its predicted shape, in key order. One pass over
/// the targets: a rescan lists the same provider once per process that maps
/// it, so looking each key up in all targets would cost keys times targets.
fn predicted_reclaim_shapes<'a>(
    group: &'a [Discovered<'a>],
) -> BTreeMap<AttachKey, PredictedShape<'a>> {
    let mut shapes: BTreeMap<AttachKey, PredictedShape<'a>> = BTreeMap::new();
    for target in group.iter().flat_map(|module| &module.targets) {
        #[cfg(test)]
        reclaim_visits::note();
        let name = presented_name(target.name_authorized, target.name);
        let shape = shapes
            .entry(AttachKey {
                object: target.object,
                file_offset: target.file_offset,
            })
            .or_insert(PredictedShape {
                name,
                path: target.object_path,
                authorized: target.semantic_authorized,
                robust: true,
            });
        shape.robust &= target.aliases.is_empty()
            && shape.name == name
            && shape.path == target.object_path
            && shape.authorized == target.semantic_authorized;
    }
    shapes
}

/// Merge's reclaim accounting: each new key of `group` eligible for one
/// retired position. Each key tries its own exact-shape generation
/// first, then a same-file exact-shape generation, then its own
/// other-shape generation, then a same-file other-shape generation (a
/// semantic return reverse-flips while a count-only return
/// forward-flips onto a retired semantic cell) — but that preference
/// is per key, not across the group: keys are ticketed greedily in
/// sorted-key order, so one key's flip can claim a position another
/// key would have matched exactly. One position per key and one key
/// per position. Reverse-flip tickets ride free here; extend takes a
/// fresh semantic index for them while the budget has room and
/// reoccupies only at capacity, reporting the counted lowering.
/// Forward flips reoccupy directly, same-key or cross-pin.
#[allow(clippy::too_many_arguments)]
pub(super) fn reclaim_tickets(
    group: &[Discovered<'_>],
    memory: &RetiredMemory<'_>,
    index: &RetiredIndex<'_>,
    new_identities: &BTreeMap<PinnedObjectId, TargetObject>,
    existing: &BTreeMap<AttachKey, usize>,
    claimed: &BTreeSet<AttachKey>,
    claimed_positions: &BTreeSet<usize>,
    policy: AdmissionPolicy,
    shared_unstable: &BTreeSet<AttachKey>,
) -> BTreeMap<AttachKey, usize> {
    #[cfg(test)]
    if reclaim_visits::uses_reference() {
        return super::tests::reference_reclaim_tickets(
            group,
            memory,
            new_identities,
            existing,
            claimed,
            claimed_positions,
            policy,
            shared_unstable,
        );
    }
    let mut tickets = BTreeMap::new();
    let mut claimed_here = BTreeSet::new();
    for (key, shape) in predicted_reclaim_shapes(group) {
        if existing.contains_key(&key) || claimed.contains(&key) {
            continue;
        }
        // A target a second group also names may build count-only or not
        // depending on whether that group is admitted: the solo shape decides
        // it. Only a proof that every claiming group builds the same
        // count-only shape on its own lets the key ride free; anything else
        // is charged fresh, so a full budget refuses it as a counted gap
        // instead of overrunning the merge charge at extend.
        if shared_unstable.contains(&key) {
            continue;
        }
        if !shape.robust {
            continue;
        }
        let path = shape.path;
        let semantic_authorized = shape.authorized;
        let names = [shape.name.to_string()];
        let descriptor = if policy.forces_count_only() || !semantic_authorized {
            0
        } else {
            crate::kinds::descriptor_index(&names).0
        };
        let target = ReclaimTarget {
            key,
            path,
            names: &names,
            descriptor_index: descriptor,
            semantic_authorized,
            identity: new_identities.get(&key.object),
        };
        let semantic = descriptor != 0;
        let free = |position: usize| {
            !claimed_positions.contains(&position) && !claimed_here.contains(&position)
        };
        // The key's own exact-shape generation first.
        let mut found = memory
            .facts(&key, semantic)
            .filter(|facts| free(facts.position) && reclaimable(facts, &target))
            .map(|facts| facts.position);
        // Then a same-file exact-shape generation.
        if found.is_none()
            && let Some(candidates) = index.get(&(key.file_offset, path))
        {
            for (old_key, old_semantic) in candidates {
                if *old_semantic != semantic {
                    continue;
                }
                let Some(facts) = memory.facts(old_key, *old_semantic) else {
                    continue;
                };
                if free(facts.position) && reclaimable(&facts, &target) {
                    found = Some(facts.position);
                    break;
                }
            }
        }
        // Then the key's own other-shape generation: a count-only return
        // forward-flips onto its retired semantic cells (lossless, direct);
        // a semantic return reverse-flips (extend prefers a fresh index).
        if found.is_none()
            && let Some(facts) = memory.facts(&key, !semantic)
            && free(facts.position)
        {
            let flip = if semantic {
                reclaimable_reverse_flip(&facts, &target)
            } else {
                reclaimable(&facts, &target)
            };
            if flip {
                found = Some(facts.position);
            }
        }
        // Finally a same-file other-shape generation: a semantic
        // return reverse-flips (extend prefers a fresh index), while a
        // count-only return forward-flips onto a retired semantic cell
        // (lossless, direct).
        if found.is_none()
            && let Some(candidates) = index.get(&(key.file_offset, path))
        {
            for (old_key, old_semantic) in candidates {
                if *old_semantic == semantic {
                    continue;
                }
                let Some(facts) = memory.facts(old_key, *old_semantic) else {
                    continue;
                };
                let flip = if semantic {
                    reclaimable_reverse_flip(&facts, &target)
                } else {
                    reclaimable(&facts, &target)
                };
                if free(facts.position) && flip {
                    found = Some(facts.position);
                    break;
                }
            }
        }
        if let Some(position) = found {
            claimed_here.insert(position);
            tickets.insert(key, position);
        }
    }
    tickets
}
