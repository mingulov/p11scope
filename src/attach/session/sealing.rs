//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/session.rs

use super::*;

/// Session-owned attachment authority. Fields and constructor stay private.
pub(crate) struct AttachedSemanticSet {
    pub(in crate::attach) domain: crate::attach::capture::NativeDomainId,
    pub(in crate::attach) subset: crate::inventory_semantics::AttestedSubset,
    pub(in crate::attach) generation: u64,
    /// Whether a journal producer is linked for this attachment: only a
    /// linked attachment may install key-operation (Joint) feeds. The
    /// production seal derives this from the actually loaded journal pair;
    /// the test sealer marks its attachments linked for the Joint suites.
    pub(in crate::attach) journal_linked: bool,
}

impl std::fmt::Debug for AttachedSemanticSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttachedSemanticSet(<retained>)")
    }
}

impl AttachedSemanticSet {
    /// The native identity domain this attachment was sealed under.
    pub(crate) fn domain(&self) -> crate::attach::capture::NativeDomainId {
        self.domain
    }

    /// The attachment's sealing generation: minted only by a
    /// successful sealing, observed (never supplied) by the journal's
    /// closure install, grant and audit.
    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether a journal producer is linked for this attachment. The
    /// attested start retains the sealed value on the Session, and the
    /// producers drain derives its linkage from that retained fact.
    pub(crate) fn journal_linked(&self) -> bool {
        self.journal_linked
    }
}

/// Whether a loaded program inventory carries the actually linked journal
/// pair: BOTH journal roots present. The production seal derives its linkage
/// from the live loaded inventory through this predicate, so a missing root
/// (partial attach) seals unlinked; naming a missing root stays the inventory
/// seams' job.
pub(in crate::attach) fn journal_pair_present(programs: &BTreeSet<&str>) -> bool {
    journal::PROGRAMS.iter().all(|root| programs.contains(root))
}

/// Doctor-facing journal-pair availability, derived from the same
/// loaded-pair predicate and flavor contract the production seal
/// consumes — never from a build flag or a second inventory read.
/// Preflight only: this fact loads nothing, seals nothing and
/// authorizes nothing; it only names why the pair is or is not
/// available in this build's production journal object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JournalPairPreflight {
    /// Both journal roots are present and the object flavor is clean.
    Available,
    /// This build omits the production journal object entirely.
    UnavailableInBuild,
    /// The object parses but one or both journal roots are missing;
    /// the payload names the missing roots.
    PairMissing(String),
    /// The embedded bytes do not parse as a BPF object.
    LoadError(String),
    /// Both roots are present but the object is not a clean journal
    /// object (ordinary roots present, or a journal map mismatch).
    WrongDomain(String),
}

/// Pair availability for this build's production journal object: the
/// build gate resolves the embedded bytes, then the same parsed-object
/// derivation as the seal decides. Doctor renders this verbatim.
pub(crate) fn journal_pair_preflight() -> JournalPairPreflight {
    match (journal::JournalSpec { key_sizes: false }).prepare() {
        Ok(prepared) => journal_pair_preflight_from_bytes(prepared.object),
        // Preparation refuses only through the build gate today, so a
        // refusal here means the build omits the production object.
        Err(_) => JournalPairPreflight::UnavailableInBuild,
    }
}

/// Pair availability over candidate object bytes: unparseable bytes
/// are a load error, never a missing pair.
pub(crate) fn journal_pair_preflight_from_bytes(object: &[u8]) -> JournalPairPreflight {
    match aya_obj::Object::parse(object) {
        Ok(parsed) => journal_pair_preflight_from_parsed(&parsed),
        Err(_) => JournalPairPreflight::LoadError("journal object unparseable".into()),
    }
}

/// Pair availability over one parsed object: missing roots are named
/// through the seal's own pair predicate, and a present pair must
/// still pass the full journal flavor contract (no ordinary roots,
/// exact journal maps) before it reads as available.
pub(crate) fn journal_pair_preflight_from_parsed(parsed: &aya_obj::Object) -> JournalPairPreflight {
    let programs: BTreeSet<&str> = parsed.programs.keys().map(String::as_str).collect();
    if !journal_pair_present(&programs) {
        let missing: Vec<&str> = journal::PROGRAMS
            .iter()
            .copied()
            .filter(|root| !programs.contains(root))
            .collect();
        return JournalPairPreflight::PairMissing(missing.join(", "));
    }
    match journal::journal_flavor_from_parsed(parsed) {
        Ok(_) => JournalPairPreflight::Available,
        Err(error) => JournalPairPreflight::WrongDomain(format!("{error:#}")),
    }
}

/// Seal one operator-attested subset into Session-owned attachment
/// authority with a NATIVE mint: validates exactly like the test
/// sealer, then mints the generation from the mmapable attach cell
/// (BPF stamps exec'ing records from it as `exec_attach_gen`), so a
/// journal seal's generation always names a natively published
/// endpoint set. A failed native mint refuses the sealing. Production
/// seals here; the interim userspace counter never feeds production
/// authority.
/// The mint publishes closure only when the loaded object carries the
/// journal pair (the only journal loader is the `--key-operations`
/// lane): ordinary seals keep generation 0 with the attach cell
/// untouched, so marker hooks stop at the gated read. No production
/// consumer needs a nonzero ordinary closure — every generation check
/// is same-seal equality — and the kernel exec stamp needs no gate.
/// (Too many arguments is the honest shape: every seal input is
/// injected, none supplied.)
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_attached_subset_native(
    ebpf: &Ebpf,
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    owned_sides: &BTreeSet<StaticEndpoint>,
    watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
) -> std::result::Result<AttachedSemanticSet, crate::inventory_semantics::SemanticRefusal> {
    // Native reads for the seal core: the actually loaded program inventory
    // and the attach-cell mint. Derivation, validation and construction live
    // in the core, shared with the host twins' scripted inventory and mint.
    let programs: BTreeSet<&str> = ebpf.programs().map(|(name, _)| name).collect();
    let maps = instance::InstanceMaps { ebpf };
    // Closure publishes only under the loaded journal pair: ordinary
    // objects seal with generation 0 and never touch the attach cell.
    let journal_pair = journal_pair_present(&programs);
    seal_attached_subset_from_programs(
        subset,
        domain,
        policy,
        descriptors,
        retained,
        owned_sides,
        watched,
        &programs,
        || {
            if !journal_pair {
                return Ok(0);
            }
            maps.mint_attach_generation()
        },
    )
}

/// Production seal core over an already-read loaded program inventory with an
/// injected generation mint. The native wrapper reads the inventory from the
/// live object and mints from the attach cell; host twins substitute a
/// scripted inventory (parsed from the real embedded bytes) and a scripted
/// mint. Validation, linkage derivation and construction are production in
/// both cases; only the two native reads differ.
#[allow(clippy::too_many_arguments)]
pub(in crate::attach) fn seal_attached_subset_from_programs(
    subset: crate::inventory_semantics::AttestedSubset,
    domain: crate::attach::capture::NativeDomainId,
    policy: CapturePolicy,
    descriptors: Result<Vec<SlotSemantics>>,
    retained: &BTreeMap<u32, RetainedStaticTarget>,
    owned_sides: &BTreeSet<StaticEndpoint>,
    watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
    programs: &BTreeSet<&str>,
    mint: impl FnOnce() -> Result<u64>,
) -> std::result::Result<AttachedSemanticSet, crate::inventory_semantics::SemanticRefusal> {
    let mut attached = AttachedSemanticSet {
        domain,
        subset,
        generation: 0,
        // Derived from the actually loaded pair, never a literal or a
        // copied flag: only a session whose loaded object carries both
        // journal roots seals linked.
        journal_linked: journal_pair_present(programs),
    };
    // Seal time: no downgrade could have committed before the seal.
    attached.validate_with(
        domain,
        policy,
        descriptors,
        retained,
        owned_sides,
        watched,
        &BTreeSet::new(),
    )?;
    // Only a successful sealing mints: the generation always names a
    // complete validated endpoint set, never a refused one or a bare
    // counter value. Production mints from the attach cell; host twins
    // observe their scripted mint. A failed mint names its site.
    attached.generation = mint().map_err(|_| {
        crate::inventory_semantics::SemanticRefusal::Attachment(
            crate::inventory_semantics::AttachmentSite::SealMint,
        )
    })?;
    Ok(attached)
}

/// The seal refusal a key-operations start reports. A refused instance
/// tracking leaves no provider file watched, so the seal refuses with
/// `ProviderInstanceUnproven(SealWatchedMissing)`; that refusal then names
/// the typed instance cause (an unreadable kernel config, an LTO kernel, a
/// failed hook) instead, which is what the operator can act on. Every
/// other refusal (changed pins, a mismatched watched target, other
/// sites), and a missing watch while tracking runs, passes through.
pub(in crate::attach) fn seal_refusal_with_instance_cause(
    refusal: crate::inventory_semantics::SemanticRefusal,
    instance: Option<InstanceHooksCause>,
) -> crate::inventory_semantics::SemanticRefusal {
    use crate::inventory_semantics::SemanticRefusal;
    match (refusal, instance) {
        (
            SemanticRefusal::ProviderInstanceUnproven(
                crate::inventory_semantics::UnprovenSite::SealWatchedMissing,
            ),
            Some(cause),
        ) => SemanticRefusal::InstanceTracking(cause),
        (refusal, _) => refusal,
    }
}

/// Retain a successful seal's derived linkage in the Session's sealed cell:
/// only a successful attested seal retains; a refused seal keeps no linkage.
/// `Session::start_attested` retains through this; host twins retain the same
/// sealed fact through this.
pub(in crate::attach) fn retain_sealed_linkage(
    cell: &mut Option<bool>,
    attached: &AttachedSemanticSet,
) {
    *cell = Some(attached.journal_linked());
}

/// Derive producers-drain linkage from the Session's retained sealed fact: a
/// sealed attachment carries its derived linkage to the drain, while a
/// never-sealed session drains unlinked. `Session::drain_producers` derives
/// through this; host twins derive the same returned linkage through this.
pub(in crate::attach) fn drain_linkage_from_sealed(sealed: Option<bool>) -> bool {
    sealed.unwrap_or(false)
}

/// Whose files have to be the proven ones for a validation to pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::attach) enum JudgedFiles {
    /// Every provider's: hooks are being set in all of them.
    All,
    /// This provider's only: a running session is asked about one of its
    /// providers, and a changed file of another one is no answer to that.
    Of(PinnedObjectId),
}

impl JudgedFiles {
    fn covers(self, object: PinnedObjectId) -> bool {
        match self {
            Self::All => true,
            Self::Of(one) => one == object,
        }
    }

    fn all_proven(self, pins: &crate::discovery::identity::PinnedObjects) -> bool {
        match self {
            Self::All => pins.check_unchanged_in_time() == Ok(true),
            Self::Of(one) => pins
                .changed_among([one])
                .is_ok_and(|changed| changed.is_empty()),
        }
    }
}

#[allow(clippy::too_many_arguments)]
impl AttachedSemanticSet {
    /// [`Self::validate_files_with`] over the files of all providers.
    pub(in crate::attach) fn validate_with(
        &self,
        domain: crate::attach::capture::NativeDomainId,
        policy: CapturePolicy,
        descriptors: Result<Vec<SlotSemantics>>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        owned_sides: &BTreeSet<StaticEndpoint>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
        switched: &BTreeSet<u32>,
    ) -> std::result::Result<(), crate::inventory_semantics::SemanticRefusal> {
        self.validate_files_with(
            domain,
            policy,
            descriptors,
            retained,
            owned_sides,
            watched,
            switched,
            JudgedFiles::All,
        )
    }

    pub(in crate::attach) fn validate_files_with(
        &self,
        domain: crate::attach::capture::NativeDomainId,
        policy: CapturePolicy,
        descriptors: Result<Vec<SlotSemantics>>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        owned_sides: &BTreeSet<StaticEndpoint>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
        switched: &BTreeSet<u32>,
        judged: JudgedFiles,
    ) -> std::result::Result<(), crate::inventory_semantics::SemanticRefusal> {
        // `switched` names the slots whose `SLOT_COUNT_ONLY` cell reads
        // set: a retained slot narrowed to count-only on its live link
        // keeps validating exactly on those. Seal-time callers pass an
        // empty set (no downgrade could have committed before the seal).
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        use crate::inventory_semantics::UnprovenSite;
        if domain != self.domain || policy != CapturePolicy::Allowlisted {
            return Err(SemanticRefusal::Attachment(Site::SealDomainPolicy));
        }
        if descriptors.map_err(|_| SemanticRefusal::Descriptor)? != *crate::kinds::DESCRIPTORS {
            return Err(SemanticRefusal::Descriptor);
        }
        let plan = self.subset.plan();
        let pins = self.subset.pins();
        if plan.validate_slot_index().is_err() || self.subset.required().is_empty() {
            return Err(SemanticRefusal::IncompleteProvider);
        }
        if !judged.all_proven(pins) {
            return Err(SemanticRefusal::ProviderInstanceUnproven(
                UnprovenSite::SealPinsChanged,
            ));
        }
        let mut checked = BTreeSet::new();
        for (provider, required) in self.subset.required() {
            if required.is_empty() {
                return Err(SemanticRefusal::IncompleteProvider);
            }
            for index in required {
                let slot = plan
                    .slots
                    .get(*index as usize)
                    .ok_or(SemanticRefusal::Attachment(Site::SealPlanSlot))?;
                let actual = retained
                    .get(index)
                    .ok_or(SemanticRefusal::Attachment(Site::SealRetained))?;
                // In-place downgrade (A′): a set switch with a
                // retained semantic descriptor is a userspace/BPF
                // disagreement (a failed read-back without rollback,
                // an inverted guard, or an outside writer) and
                // refuses. A retained slot narrowed to count-only on
                // its live link keeps validating while its
                // SLOT_COUNT_ONLY cell is set, compared on the ruled
                // fields only — attach key, object, object path, ABI
                // pin, descriptor 0, COUNT_ONLY — since the merger
                // keeps evolving names, owners, aliasing and
                // ambiguity flags past the stored replace output
                // (controller rulings 2026-11-16 07:43 REPLACE-INPLACE
                // I1 and 14:57 t3 B1/I3). Anything else still refuses.
                if switched.contains(index) && actual.slot.descriptor_index != 0 {
                    return Err(SemanticRefusal::Attachment(Site::SealCountOnly));
                }
                let downgraded = switched.contains(index)
                    && crate::plan::AttachKey::of(&actual.slot) == crate::plan::AttachKey::of(slot)
                    && actual.slot.object == slot.object
                    && actual.slot.object_path == slot.object_path
                    && actual.slot.descriptor_index == 0
                    && actual.slot.semantics == SlotSemantics::COUNT_ONLY;
                // One site per linkage clause: a refused seal names the
                // exact disagreement, never a bare attachment code.
                if !downgraded && actual.slot != *slot {
                    return Err(SemanticRefusal::Attachment(Site::SealSlot));
                }
                if !owned_sides.contains(&(*index, ProbeSide::Entry)) {
                    return Err(SemanticRefusal::Attachment(Site::SealEntrySide));
                }
                if !owned_sides.contains(&(*index, ProbeSide::Return)) {
                    return Err(SemanticRefusal::Attachment(Site::SealReturnSide));
                }
                if Some(actual.abi) != pins.abi_for(slot.object) {
                    return Err(SemanticRefusal::Attachment(Site::SealAbi));
                }
                // The file that was hooked, not the one that would be now.
                let same_file = match &actual.held {
                    Some(held) => {
                        held.attach_path() == actual.path && held.same_object_as(pins, slot.object)
                    }
                    None => pins.attach_path_for(slot.object).as_ref() == Ok(&actual.path),
                };
                if !same_file {
                    return Err(SemanticRefusal::Attachment(Site::SealPath));
                }
                // One watched dependency image cannot establish the provider's
                // load instance. Equal digests/local IDs never replace held custody.
                let target = watched(slot.object).ok_or(
                    SemanticRefusal::ProviderInstanceUnproven(UnprovenSite::SealWatchedMissing),
                )?;
                if slot.object != *provider
                    || !target.same_object_as(pins, *provider)
                    || judged.covers(slot.object) && target.check_unchanged() != Ok(true)
                {
                    return Err(SemanticRefusal::ProviderInstanceUnproven(
                        UnprovenSite::SealTargetMismatch,
                    ));
                }
                checked.insert(*index);
            }
        }
        if checked.len() != plan.slots.len() {
            return Err(SemanticRefusal::IncompleteProvider);
        }
        Ok(())
    }

    /// Bind a frozen object table to this attested receipt: the publication
    /// domain must match, the receipt revalidates against fresh facts, and
    /// every required slot records its object eligibility plus retained ABI.
    /// Inactive in slice A.
    #[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
    pub(in crate::attach) fn freeze_object_table_with<S>(
        self,
        frozen: FrozenObjectDescriptors<S>,
        readback: SemanticAttachmentReadback<'_>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
    ) -> ObjectResult<FrozenObjectTable<S>> {
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        if frozen.domain != self.domain {
            return Err(SemanticRefusal::Attachment(Site::FreezeDomain));
        }
        // Freeze time (slice B/C): no production path builds this
        // yet; when one revalidates a live session it must thread the
        // session's switched set instead of this empty seal-time set.
        self.validate_with(
            readback.domain,
            readback.policy,
            readback.descriptors,
            readback.retained,
            readback.owned_sides,
            watched,
            &BTreeSet::new(),
        )?;
        let plan = self.subset.plan();
        let pins = self.subset.pins();
        let mut slots = BTreeMap::new();
        for indices in self.subset.required().values() {
            for index in indices {
                let slot = plan
                    .slots
                    .get(*index as usize)
                    .ok_or(SemanticRefusal::IncompleteProvider)?;
                let abi = pins
                    .abi_for(slot.object)
                    .ok_or(SemanticRefusal::IncompleteProvider)?;
                slots.insert(*index, (plan.object_slot_eligibility(*index), abi));
            }
        }
        Ok(FrozenObjectTable {
            descriptors: frozen,
            attached: self,
            slots,
        })
    }
}
