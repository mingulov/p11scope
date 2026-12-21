//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

pub(super) fn attach_lifecycle_with<S, T>(
    state: &mut S,
    mut attach: impl FnMut(&mut S, &'static str) -> Result<T>,
    mut detach: impl FnMut(&mut S, &'static str, T) -> Result<()>,
) -> Result<Vec<T>> {
    let mut links = Vec::new();
    for program in ["sched_process_exec", "sched_process_exit", "task_newtask"] {
        match attach(state, program) {
            Ok(link) => links.push((program, link)),
            Err(error) => {
                let mut rollback_errors = Vec::new();
                for (attached_program, link) in links.into_iter().rev() {
                    if let Err(rollback) = detach(state, attached_program, link) {
                        rollback_errors
                            .push(format!("rolling back {attached_program}: {rollback:#}"));
                    }
                }
                let error = error.context(format!("attaching required {program}"));
                return if rollback_errors.is_empty() {
                    Err(error)
                } else {
                    Err(error.context(format!(
                        "lifecycle rollback failures: {}",
                        rollback_errors.join("; ")
                    )))
                };
            }
        }
    }
    Ok(links.into_iter().map(|(_, link)| link).collect())
}

/// Session-owned attachment authority. Fields and constructor stay private.
pub(crate) struct AttachedSemanticSet {
    pub(super) domain: crate::attach::capture::NativeDomainId,
    pub(super) subset: crate::inventory_semantics::AttestedSubset,
    pub(super) generation: u64,
    /// Whether a journal producer is linked for this attachment: only a
    /// linked attachment may install key-operation (Joint) feeds. The
    /// production seal derives this from the actually loaded journal pair;
    /// the test sealer marks its attachments linked for the Joint suites.
    pub(super) journal_linked: bool,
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

/// One Session's retained drain producers: its native identity
/// domain plus its retained EVENTS domain. Private fields:
/// production builds one only through [`Session::drain_producers`]
/// (which retains both); the drain grant mints through the pair, so
/// a spliced foreign admission refuses at mint instead of pairing.
#[derive(Clone)]
pub(crate) struct SessionDrainProducers {
    pub(super) native: crate::attach::capture::NativeDomainId,
    pub(super) events: events::EventsDomain,
    /// Whether a journal producer is linked for this lane: only a
    /// linked lane may install key-operation (Joint) feeds. The producers
    /// drain derives this from the Session's retained sealed fact. A
    /// capability, not identity: [`SessionDrainProducers::same_producers`]
    /// ignores it.
    pub(super) journal_linked: bool,
}

/// Session-owned Q metadata. No constructor, Clone or Copy permits a caller
/// to manufacture quiescence from ring positions or a terminal summary.
/// This records producer bounds, not a clean prefix, completed drain, process
/// death, or permission to detach. Later reads must remain within the bounds.
pub(crate) struct CollectedFinishQ {
    pub(super) producers: SessionDrainProducers,
    pub(super) discovery: events::DiscoveryDomain,
    pub(super) events: events::EventsConsumptionCut,
    pub(super) discovery_positions: aya::maps::ring_buf::RingBufPositions,
    pub(super) grant: Option<crate::semantics_objects::journal::SessionDrainGrant>,
}

#[cfg_attr(not(test), allow(dead_code))] // Staged Q API; no machine/terminal consumer is active.
impl CollectedFinishQ {
    pub(crate) fn matches_owner(
        &self,
        producers: &SessionDrainProducers,
        discovery: &events::DiscoveryDomain,
    ) -> bool {
        self.producers.same_producers(producers) && self.discovery.same_allocation(discovery)
    }

    #[cfg(test)]
    pub(crate) fn matches_discovery_drain<S: events::RecordSource>(
        &self,
        producers: &SessionDrainProducers,
        drain: &events::DiscoveryDrain<S>,
    ) -> bool {
        self.producers.same_producers(producers) && drain.same_domain(&self.discovery)
    }

    pub(crate) fn matches_retained_grant(
        &self,
        grant: &crate::semantics_objects::journal::SessionDrainGrant,
    ) -> bool {
        self.grant.as_ref().is_some_and(|retained| {
            retained == grant && retained.matches_producers(&self.producers)
        })
    }

    /// Observation metadata only: Q does not acquire a later admission grant.
    pub(crate) fn observed_without_grant(&self) -> bool {
        self.grant.is_none()
    }

    pub(crate) fn events_stop(&self) -> usize {
        self.events.producer_bound()
    }

    pub(crate) fn discovery_stop(&self) -> usize {
        self.discovery_positions.producer
    }

    pub(crate) fn covers_events_bounds(&self, cut: &events::EventsConsumptionCut) -> bool {
        cut.within_producer_bound(&self.events)
    }

    pub(crate) fn events_at_bound(&self, cut: &events::EventsConsumptionCut) -> bool {
        cut.at_producer_bound(&self.events)
    }
}

/// Private borrowed view. Production supplies only the owning Session's
/// retained fields; tests substitute the native read leaves beneath it.
pub(super) struct CollectedFinishQOwner<'a> {
    pub(super) gate: &'a StopGate,
    pub(super) producers: &'a SessionDrainProducers,
    pub(super) discovery: &'a events::DiscoveryDomain,
    pub(super) detach: &'a OwnedProducerDetach,
}

pub(super) fn validate_collected_finish_q_owner(
    owner: &CollectedFinishQOwner<'_>,
    expected: &SessionDrainProducers,
    grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
) -> Result<()> {
    anyhow::ensure!(
        owner.producers.same_producers(expected),
        "collected Finish Q requires the original Session producers"
    );
    anyhow::ensure!(
        matches!(owner.detach, OwnedProducerDetach::NotStarted),
        "collected Finish Q cannot follow producer detach"
    );
    anyhow::ensure!(
        grant.is_none_or(|retained| retained.matches_producers(owner.producers)),
        "collected Finish Q refuses a foreign retained drain grant"
    );
    Ok(())
}

pub(super) fn observe_collected_finish_q_with(
    owner: CollectedFinishQOwner<'_>,
    expected: &SessionDrainProducers,
    grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    read_events: impl FnOnce() -> Result<events::EventsConsumptionCut>,
    read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
) -> Result<Option<CollectedFinishQ>> {
    validate_collected_finish_q_owner(&owner, expected, grant)?;
    if !owner.gate.quiescent() {
        return Ok(None);
    }
    let events = read_events()?;
    anyhow::ensure!(
        owner.producers.matches_events(events.events()),
        "collected Finish Q refuses another EVENTS allocation"
    );
    let discovery_positions = read_discovery()?;
    anyhow::ensure!(
        discovery_positions.consumer.is_multiple_of(8)
            && discovery_positions.producer.is_multiple_of(8)
            && discovery_positions.capacity != 0
            && discovery_positions.capacity.is_power_of_two()
            && discovery_positions.consumer != usize::MAX
            && discovery_positions.producer != usize::MAX
            && discovery_positions
                .producer
                .checked_sub(discovery_positions.consumer)
                .is_some_and(|unread| unread <= discovery_positions.capacity),
        "collected Finish Q refuses invalid DISCOVERY positions"
    );
    // Q must still hold after BOTH original ring observations. No dequeue,
    // callback, OBJECT_START scrub or lifecycle proof occurs in this observer.
    if !owner.gate.quiescent() {
        return Ok(None);
    }
    Ok(Some(CollectedFinishQ {
        producers: owner.producers.clone(),
        discovery: owner.discovery.clone(),
        events,
        discovery_positions,
        grant: grant.copied(),
    }))
}

impl SessionDrainProducers {
    pub(crate) fn same_producers(&self, other: &Self) -> bool {
        self.native == other.native && self.events.same_allocation(&other.events)
    }

    pub(crate) fn matches_events(&self, events: &events::EventsDomain) -> bool {
        self.events.same_allocation(events)
    }

    /// The retained native domain the admission is checked against.
    pub(crate) fn native_domain(&self) -> crate::attach::capture::NativeDomainId {
        self.native
    }

    /// The retained EVENTS-map identity the grant binds.
    pub(crate) fn events_id(&self) -> u64 {
        self.events.id()
    }

    /// Whether a journal producer is linked for this lane, as derived by
    /// the producers drain from the Session's retained sealed fact.
    pub(crate) fn journal_linked(&self) -> bool {
        self.journal_linked
    }

    /// Pair one scene's genuine test producers: its fixture's minted
    /// native domain plus its retained test EVENTS domain. The
    /// common-owner check still runs at mint — this pairs values, it
    /// never authorizes a splice. Linked, like the test sealer, so the
    /// Joint suites keep exercising the linked 0.6.0 world.
    #[cfg(test)]
    pub(crate) fn test_pair(
        native: crate::attach::capture::NativeDomainId,
        events: events::EventsDomain,
    ) -> Self {
        Self {
            native,
            events,
            journal_linked: true,
        }
    }

    /// Pair one scene's genuine test producers for the unlinked v0.5.0
    /// world: no journal producer, so the Joint birth path bars and the
    /// lane stays S1-only with one disclosure.
    #[cfg(test)]
    pub(crate) fn test_pair_unlinked(
        native: crate::attach::capture::NativeDomainId,
        events: events::EventsDomain,
    ) -> Self {
        Self {
            native,
            events,
            journal_linked: false,
        }
    }
}

/// Whether a loaded program inventory carries the actually linked journal
/// pair: BOTH journal roots present. The production seal derives its linkage
/// from the live loaded inventory through this predicate, so a missing root
/// (partial attach) seals unlinked; naming a missing root stays the inventory
/// seams' job.
pub(super) fn journal_pair_present(programs: &BTreeSet<&str>) -> bool {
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
pub(super) fn seal_attached_subset_from_programs(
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
pub(super) fn seal_refusal_with_instance_cause(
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
pub(super) fn retain_sealed_linkage(cell: &mut Option<bool>, attached: &AttachedSemanticSet) {
    *cell = Some(attached.journal_linked());
}

/// Derive producers-drain linkage from the Session's retained sealed fact: a
/// sealed attachment carries its derived linkage to the drain, while a
/// never-sealed session drains unlinked. `Session::drain_producers` derives
/// through this; host twins derive the same returned linkage through this.
pub(super) fn drain_linkage_from_sealed(sealed: Option<bool>) -> bool {
    sealed.unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
impl AttachedSemanticSet {
    pub(super) fn validate_with(
        &self,
        domain: crate::attach::capture::NativeDomainId,
        policy: CapturePolicy,
        descriptors: Result<Vec<SlotSemantics>>,
        retained: &BTreeMap<u32, RetainedStaticTarget>,
        owned_sides: &BTreeSet<StaticEndpoint>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
        switched: &BTreeSet<u32>,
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
        if pins.check_unchanged() != Ok(true) {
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
                if Some(&actual.path) != pins.attach_path_for(slot.object).as_ref().ok() {
                    return Err(SemanticRefusal::Attachment(Site::SealPath));
                }
                // One watched dependency image cannot establish the provider's
                // load instance. Equal digests/local IDs never replace held custody.
                let target = watched(slot.object).ok_or(
                    SemanticRefusal::ProviderInstanceUnproven(UnprovenSite::SealWatchedMissing),
                )?;
                if slot.object != *provider
                    || !target.same_object_as(pins, *provider)
                    || target.check_unchanged() != Ok(true)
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
    pub(super) fn freeze_object_table_with<S>(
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

/// DISCOVERY ring bytes for a cgroup or system capture (RB-2). Every exec
/// and thread-group-leader exit in scope produces one 920-byte discovery
/// record; 2 MiB holds about 2,260 of them, the margin a busy host needs
/// between drains, for 2 MiB of locked kernel memory per capture. The
/// compiled ring is the same size, so a named process loads it too.
/// `--ring-bytes` still sizes only EVENTS.
pub(crate) const SHARED_SCOPE_DISCOVERY_BYTES: u32 = 2 * 1024 * 1024;

pub(crate) fn discovery_ring_bytes(scope: &Scope) -> u32 {
    match scope {
        Scope::Pid(_) => p11scope_ebpf_common::DISCOVERY_BYTES,
        Scope::Cgroup { .. } | Scope::System => {
            SHARED_SCOPE_DISCOVERY_BYTES.max(p11scope_ebpf_common::DISCOVERY_BYTES)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SessionPreparation {
    ValidatePolicy,
    ValidateRuntime,
    ValidateStopGate,
    ValidatePrograms,
    PublishScope,
    PrepareIdentity,
    PublishDescriptors,
    PublishAsync,
    PublishShapes,
    PublishAttributes,
    PublishObjects,
    PublishJournalClasses,
    FreezePublished,
    SelectScope,
    LoadProgram(&'static str),
    LoadImagePrograms,
    LoadCounterPrograms,
    FreezeDeferred(&'static str),
    PublishTailCalls,
    PrepareEventsDomain,
}

// BTF and object creation are prerequisites. This is the single loaded-object
// preparation order used by startup; activation cannot bypass a preparation failure.
pub(super) fn prepare_session_with(
    object_has_unsafe: bool,
    roots: StaticRoots,
    journal: bool,
    key_sizes: bool,
    mut operation: impl FnMut(SessionPreparation) -> Result<()>,
) -> Result<()> {
    use SessionPreparation::*;
    for step in [
        ValidatePolicy,
        ValidateRuntime,
        ValidateStopGate,
        ValidatePrograms,
        PublishScope,
        PrepareIdentity,
        PublishDescriptors,
        PublishAsync,
        PublishShapes,
        PublishAttributes,
        PublishObjects,
        FreezePublished,
        SelectScope,
    ] {
        // The journal class array is RDONLY_PROG like DESCRIPTORS: userspace
        // fill runs before the published freeze, and only for journal roots.
        if journal && step == FreezePublished {
            operation(PublishJournalClasses)?;
        }
        operation(step)?;
    }
    if journal {
        for name in journal::journal_load_programs(key_sizes) {
            operation(LoadProgram(name))?;
        }
    } else {
        for name in expected_programs(object_has_unsafe) {
            operation(LoadProgram(name))?;
        }
    }
    operation(LoadImagePrograms)?;
    if roots == StaticRoots::CounterBanks {
        operation(LoadCounterPrograms)?;
    }
    for (name, meta) in BASE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) && name != TAIL_POLICY_MAP {
            operation(FreezeDeferred(name))?;
        }
    }
    if journal {
        operation(FreezeDeferred("JOURNAL_CLASSES"))?;
    }
    operation(PublishTailCalls)?;
    operation(PrepareEventsDomain)?;
    Ok(())
}

pub(super) fn activate_after_preparation_with<T>(
    preparation: Result<()>,
    activate: impl FnOnce() -> Result<T>,
) -> Result<T> {
    preparation?;
    activate()
}

pub(super) fn read_pid_health_with(
    ebpf: &Ebpf,
    health: &mut pid_continuity::OwnerHealth,
    prepared_owner_limit: u64,
    tap: &PidLifecycleTap,
) -> std::result::Result<u64, PidContinuityRefusal> {
    let owner = (|| -> Result<ThreadOwnerControl> {
        let control: Array<_, ThreadOwnerControl> =
            Array::try_from(ebpf.map("OWNER_CTL").context("OWNER_CTL map")?)?;
        Ok(control.get(&0, 0)?)
    })()
    .map_err(|_| PidContinuityRefusal::Unavailable);
    let loss = (|| -> Result<u64> {
        let counters: PerCpuArray<_, u64> =
            PerCpuArray::try_from(ebpf.map("COUNTERS").context("COUNTERS map")?)?;
        pid_continuity::checked_discovery_loss(
            counters
                .get(&DISCOVERY_COUNTER_RING_LOSS, 0)?
                .iter()
                .copied(),
        )
        .map_err(|reason| anyhow!("PID continuity loss: {reason:?}"))
    })()
    .map_err(|_| PidContinuityRefusal::Loss);
    health.check(owner, loss, prepared_owner_limit, tap)
}

/// A refused attested start, by stage: the journal preparation, the
/// shared session factory (host probe, load, attach), the
/// object-decode freeze, the native domain read, or the seal itself.
/// A seal refusal keeps its inner site; every other stage maps to
/// its own attachment site. Display keeps the underlying chain for
/// the journal gate's finite build reason.
#[derive(Debug)]
pub(crate) enum StartAttestedError {
    JournalPrepare(anyhow::Error),
    SessionFactory(anyhow::Error),
    ObjectDecode(anyhow::Error),
    NativeDomain(anyhow::Error),
    Seal(crate::inventory_semantics::SemanticRefusal),
}

impl std::fmt::Display for StartAttestedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::JournalPrepare(error) => write!(f, "journal prepare refused: {error:#}"),
            Self::SessionFactory(error) => write!(f, "session factory refused: {error:#}"),
            Self::ObjectDecode(error) => write!(f, "object decode refused: {error:#}"),
            Self::NativeDomain(error) => write!(f, "native domain refused: {error:#}"),
            Self::Seal(refusal) => write!(f, "attested semantic attachment refused: {refusal}"),
        }
    }
}

impl std::error::Error for StartAttestedError {}

impl StartAttestedError {
    /// The finite refusal for the lane: the seal's own refusal with
    /// its site, or the failed stage's attachment site.
    pub(crate) fn refusal(&self) -> crate::inventory_semantics::SemanticRefusal {
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        match self {
            Self::JournalPrepare(_) => SemanticRefusal::Attachment(Site::SessionJournalPrepare),
            Self::SessionFactory(_) => SemanticRefusal::Attachment(Site::SessionFactory),
            Self::ObjectDecode(_) => SemanticRefusal::Attachment(Site::SessionObjectDecode),
            Self::NativeDomain(_) => SemanticRefusal::Attachment(Site::SessionNativeDomain),
            Self::Seal(refusal) => *refusal,
        }
    }
}

/// Shed the transient startup grant once attach is complete: a multi
/// session whose dynamic probes link drops `CAP_SYS_ADMIN` (no
/// `perf_event_open` remains past attach — measured lane F15: dynamic
/// links need `CAP_BPF`+`CAP_PERFMON`, never sysadmin); a singles
/// session, or a multi session whose dynamics stay on perf (an unproven
/// pid filter), keeps it for dynamic perf re-attach. An owned `run`
/// session (`owned`) never sheds when it holds `CAP_SYS_ADMIN`; a
/// setcap `run` needs none (bisected to be50cad25; controller ruling
/// 2026-11-08, F1). The stored return-probe approval is re-keyed to the
/// post-shed context when the shed provably changed only capabilities,
/// so the next attach's admission check reuses it instead of re-running
/// the self-probe (whose forked child would exit unlisted and count a
/// descendant gap). The sets come from `capget`,
/// never `/proc` (a broken `/proc` must not zero the shed).
/// The shed is per-thread, so the pre-spawned cleanup worker sheds to
/// the same keep. Sets already at keep skip the drop entirely (no
/// `capset`, no worker shed, no re-key), so a post-shed hook fires only
/// for a capture that actually shed. Fail-closed like the startup drop.
pub(crate) fn drop_post_setup_capabilities_for(
    backend: AttachBackend,
    dynamic_multi: bool,
    owned: bool,
    worker: Option<&CleanupWorker>,
    retained: &mut Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
) -> std::io::Result<()> {
    if owned {
        return Ok(());
    }
    let multi = backend == AttachBackend::Multi;
    if !multi || !dynamic_multi {
        return Ok(());
    }
    let sets = crate::caps::read_sets_via_capget()?;
    let keep = crate::caps::post_setup_keep(multi, dynamic_multi, owned, sets.effective);
    if !crate::caps::post_setup_shed_needed(keep, sets) {
        return Ok(());
    }
    let snapshot = crate::uretprobe_hazard::pre_shed_snapshot();
    crate::caps::drop_to_keep(keep)?;
    if let Some(worker) = worker {
        worker.shed_to(keep)?;
    }
    crate::uretprobe_hazard::rekey_approval_to_current(retained, &snapshot);
    Ok(())
}

impl Session {
    pub(super) fn require_return_probe_admission(&mut self) -> Result<()> {
        crate::uretprobe_hazard::ensure_admission(&mut self.return_probe_admission)
            .map_err(crate::uretprobe_hazard::refusal_error)
    }

    #[cfg(feature = "h6-reexec-diagnostic")]
    pub(crate) fn reexec_diagnostic(&self) -> Option<reexec_diagnostic::Diagnostic> {
        self.reexec_diagnostic.clone()
    }

    pub(crate) const fn capture_policy(&self) -> CapturePolicy {
        self.policy
    }

    /// The session's stop-gate mapping.
    pub(crate) fn stop_gate(&self) -> &StopGate {
        &self.stop_gate
    }

    /// Observe this Session's actual producer Q without consuming either
    /// retained ring. A pending result retains all Session ownership.
    #[allow(dead_code)] // No machine/terminal activation in this slice.
    pub(crate) fn observe_collected_finish_q(
        &mut self,
        expected: &SessionDrainProducers,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    ) -> Result<Option<CollectedFinishQ>> {
        let producers = self
            .drain_producers()
            .context("collected Finish Q has no retained native domain")?;
        {
            let owner = CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            };
            validate_collected_finish_q_owner(&owner, expected, grant)?;
            if !owner.gate.quiescent() {
                return Ok(None);
            }
        }
        self.ensure_events_consumer()?;
        self.ensure_discovery_consumer()?;
        let events = self
            .events_consumer
            .as_ref()
            .context("retained EVENTS consumer vanished during Q observation")?;
        let discovery = self
            .discovery_consumer
            .as_ref()
            .context("retained DISCOVERY consumer vanished during Q observation")?;
        observe_collected_finish_q_with(
            CollectedFinishQOwner {
                gate: &self.stop_gate,
                producers: &producers,
                discovery: &self.discovery_domain,
                detach: &self.producer_detach,
            },
            expected,
            grant,
            || {
                events
                    .consumption_cut()
                    .map_err(|reason| anyhow!("collected Finish EVENTS cut refused: {reason:?}"))
            },
            || Ok(events::discovery_drain_positions(discovery)),
        )
    }

    /// Same retained Session and current native Q only. This is not evidence
    /// of completed drain, clean prefix, process death or detach permission.
    #[allow(dead_code)] // Pending-at-Q forwarding remains inactive in the ordinary driver.
    pub(crate) fn matches_collected_finish_q(&self, q: &CollectedFinishQ) -> bool {
        matches!(self.producer_detach, OwnedProducerDetach::NotStarted)
            && self.stop_gate.quiescent()
            && self
                .drain_producers()
                .as_ref()
                .is_some_and(|producers| q.matches_owner(producers, &self.discovery_domain))
    }

    #[allow(clippy::too_many_arguments)]
    // The attested start threads the shared factory directly now (it
    // carries the journal request `start` pins to `None`); only tests
    // keep the direct constructor.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn start(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            None,
            None,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    /// Test-only armed start: like [`Session::start`], but the session
    /// arms in-place count-only narrowing at load, so downgrade tests
    /// exercise the production gate. Production constructors stay
    /// unarmed: downgrade has no production writer yet.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_armed(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            None,
            None,
            false,
            true,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    /// Direct counter start with default return-probe admission. The Engine
    /// shares `start_for_capture` so it can retain its CLI admission.
    #[allow(dead_code)] // Retain the direct constructor; Engine uses start_for_capture.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_counter(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        counter: &counter_banks::CounterSpec,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            Some(counter),
            None,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
    }

    /// The Engine passes only the authority already warned and recorded by
    /// its CLI preflight. Other factories continue to request default safety.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start_for_capture(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        counter: Option<&counter_banks::CounterSpec>,
        admission: Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
        track_short_lived: bool,
    ) -> Result<Self> {
        Self::start_with_selected(
            plan,
            scope,
            objects,
            policy,
            pause_generation,
            ring_bytes,
            owned_child,
            selection,
            None,
            counter,
            None,
            track_short_lived,
            false,
            require_multi_capable_host(),
            || match admission {
                Some(admission) => Ok(admission),
                None => crate::uretprobe_hazard::admit(None, false),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_with_selected(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_generation: Option<OwnedPauseGeneration>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        selection: BackendSelection,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        host: MultiHostVerdict,
        admission: impl FnOnce() -> std::result::Result<
            crate::uretprobe_hazard::ReturnProbeAdmission,
            crate::uretprobe_hazard::Action,
        >,
    ) -> Result<Self> {
        // 6.14 Option B: no factory path starts a counter session
        // with the exe-identity read armed (Detailed objects only).
        if track_short_lived && !policy.allows_track_short_lived() {
            bail!(
                "--track-short-lived arms Detailed captures only; refusing it for counter mode {}",
                policy
                    .counter_mode()
                    .expect("non-Detailed policy here is a counter policy")
                    .name()
            );
        }
        // Count-only arming rides Detailed objects only: counter
        // objects carry no switch cell to gate.
        if count_only_armed && !policy.allows_count_only_armed() {
            bail!(
                "count-only arming needs a Detailed object; refusing it for counter mode {}",
                policy
                    .counter_mode()
                    .expect("non-Detailed policy here is a counter policy")
                    .name()
            );
        }
        let pause_key = pause_key_for(scope, pause_generation.as_ref())?;
        let _host = host?;
        let admission = admission().map_err(crate::uretprobe_hazard::refusal_error)?;
        // Raise before the first link: every return/entry pair burns fds
        // against RLIMIT_NOFILE, and no tracker (the previous raise site)
        // exists yet at attach time. A 1024 soft limit dies near slot 256.
        let _ = crate::process::raise_nofile();
        let SessionBackend { backend, fallback } = select_session_backend(
            selection,
            matches!(scope, Scope::Pid(_)) || selected.is_some(),
            multi_functional_probe,
            kernel_multi_pid_filter,
        )?;
        let started = match Self::start_on_backend(
            plan,
            scope,
            objects,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            &admission,
        ) {
            Ok(session) => Ok((session, fallback)),
            Err(error)
                if selection == BackendSelection::Auto
                    && backend == AttachBackend::Multi
                    && error.downcast_ref::<BackendFallbackRequired>().is_some() =>
            {
                // 48-loaded programs cannot single-attach, so an auto multi
                // attempt the kernel refuses is rebuilt on singles at
                // session granularity; the dropped session detaches every
                // probe it created. Forced multi surfaces the refusal.
                // Only the kernel's refusal, never the context chain (which
                // names the provider path).
                let refusal = error
                    .downcast_ref::<BackendFallbackRequired>()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                let reason = format!("the uprobe-multi attach failed: {refusal}");
                Self::start_on_backend(
                    plan,
                    scope,
                    objects,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    AttachBackend::Singles,
                    selected,
                    counter,
                    journal,
                    track_short_lived,
                    count_only_armed,
                    &admission,
                )
                .map(|session| (session, Some(reason)))
            }
            Err(error) => Err(error),
        };
        let (mut session, fallback) = started?;
        session.selection = selection;
        session.backend_fallback = fallback;
        #[cfg(feature = "h6-reexec-diagnostic")]
        {
            session.reexec_diagnostic = reexec_diagnostic::Diagnostic::selected(
                matches!(scope, Scope::Pid(_)),
                selection == BackendSelection::Singles,
            );
        }
        Ok(session)
    }

    /// The receipt is minted from this new Session's maps and retained links;
    /// the caller supplies only the coordinator's move-only accepted subset.
    /// Every stage maps to the typed error: a refused seal keeps its inner
    /// refusal (with its site) instead of collapsing to a bare code.
    pub(crate) fn start_attested(
        subset: crate::inventory_semantics::AttestedSubset,
        scope: &Scope,
        selection: BackendSelection,
        journal: Option<&journal::JournalSpec>,
    ) -> std::result::Result<(Self, AttachedSemanticSet), StartAttestedError> {
        // Gate the journal request before any host probe or load:
        // builds that omit the production object refuse here with the
        // finite build reason. (The preparation re-resolves the same
        // bytes; resolution is side-effect-free.)
        if let Some(spec) = journal {
            spec.prepare()
                .map(|_| ())
                .map_err(StartAttestedError::JournalPrepare)?;
        }
        // Thread through the shared factory directly: `Self::start`
        // pins the journal request to `None`, which would silently
        // drop the opt-in. Defaults match `Self::start` exactly.
        let mut session = Self::start_with_selected(
            subset.plan(),
            scope,
            subset.pins(),
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            selection,
            None,
            None,
            journal,
            false,
            false,
            require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )
        .map_err(StartAttestedError::SessionFactory)?;
        // H7 slice D: freeze the receipt-bound object rows before minting
        // the receipt. A readback disagreement refuses the attested
        // session; without verified rows no 608-byte record decodes.
        session.object_decode = Some(
            freeze_object_decode_table(&session.ebpf).map_err(StartAttestedError::ObjectDecode)?,
        );
        let domain = session
            .native_domain()
            .context("Detailed image domain unavailable")
            .map_err(StartAttestedError::NativeDomain)?;
        let attached = seal_attached_subset_native(
            &session.ebpf,
            subset,
            domain,
            session.policy,
            session.semantic_descriptors(),
            &session.retained_static,
            &session.current_static_sides(),
            |object| {
                session
                    .instance
                    .watched(object)
                    .map(|watched| watched.retained_target())
            },
        )
        .map_err(|refusal| {
            StartAttestedError::Seal(seal_refusal_with_instance_cause(
                refusal,
                session.instance.refused_cause(),
            ))
        })?;
        // Only a successful seal retains: the producers drain derives its
        // linkage from this sealed fact. A refused seal keeps no linkage.
        retain_sealed_linkage(&mut session.sealed_journal_linked, &attached);
        Ok((session, attached))
    }

    pub(crate) fn validate_semantic_set(&self, attached: &AttachedSemanticSet) -> Result<()> {
        let domain = self
            .native_domain()
            .context("Detailed image domain unavailable")?;
        let switched = self.count_only_switched(attached);
        attached
            .validate_with(
                domain,
                self.policy,
                self.semantic_descriptors(),
                &self.retained_static,
                &self.current_static_sides(),
                |object| {
                    self.instance
                        .watched(object)
                        .map(|watched| watched.retained_target())
                },
                &switched,
            )
            .map_err(|reason| anyhow!("attested semantic attachment refused: {reason}"))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_on_backend(
        plan: &AttachPlan,
        scope: &Scope,
        objects: &PinnedObjects,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        admission: &crate::uretprobe_hazard::ReturnProbeAdmission,
    ) -> Result<Self> {
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChanged.into());
        }
        // The loaded STATS map follows the plan's sized Detailed ceiling,
        // so admission and the kernel table cannot disagree.
        let stats_slots = stats_map_slots(plan.admission_policy(), counter.is_some());
        let ms = |start: Option<u64>, end: Option<u64>| match (start, end) {
            (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
            _ => None,
        };
        let load_start = monotonic_ns();
        let mut session = Self::start_inner(
            scope,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            stats_slots,
        )
        .map_err(|error| {
            if counter.is_some() {
                counter_banks::map_counter_start_error(error)
            } else {
                unsupported_environment_context(error)
            }
        })?;
        let load_end = monotonic_ns();
        session.return_probe_admission = Some(admission.clone());
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::LifecycleActive,
            &session,
        );
        // Counter sessions stage banks through the Engine after start; the
        // bank guard refuses Detailed slot attach once banks exist.
        let static_attach_ms = if policy.counter_mode().is_none() {
            let attach_start = monotonic_ns();
            session
                // Watches cannot have ended before the initial attach (ends
                // happen at capture end or on detected change, both after
                // start), so the start path enforces an empty ended set.
                .attach_plan(plan, objects, &BTreeSet::new())
                .map_err(unsupported_environment_context)?;
            ms(attach_start, monotonic_ns())
        } else {
            None
        };
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "{}",
                Self::startup_session_split_line(ms(load_start, load_end), static_attach_ms)
            );
        }
        // The lifecycle producers ran through the whole static attach: stage
        // what they produced before the Engine's per-view phases (RB-2).
        // The Engine holds nothing yet; whatever does not fit waits in the
        // kernel ring for the next staging call after the first batch.
        session.stage_discovery(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM, 0)?;
        // The error path drops `session`, which detaches every probe.
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChangedWhileAttaching.into());
        }
        #[cfg(test)]
        crate::first_use_probe::discovery_loss(
            crate::first_use_probe::DiscoveryStage::StaticAttached,
            &session,
        );
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_inner(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<Self> {
        let (mut session, prepared_instance) = Self::prepare_inner_unlinked(
            scope,
            policy,
            pause_key,
            ring_bytes,
            owned_child,
            backend,
            selected,
            counter,
            journal,
            track_short_lived,
            count_only_armed,
            stats_slots,
        )?;
        *session.links = activate_after_preparation_with(Ok(()), || {
            attach_lifecycle_with(
                &mut session.ebpf,
                Self::attach_lifecycle_program,
                |ebpf, _, link| detach_registered_link(ebpf, link),
            )
        })?;
        // Preserve ordinary activation order: mandatory lifecycle first,
        // then image continuity, and endpoint attachment only afterwards.
        session.trace_coverage =
            detailed_identity::TraceCoverage::after_activation(scope, monotonic_ns());
        session.instance = InstanceTracking::start(
            &mut session.ebpf,
            &session.image_coverage,
            prepared_instance,
        );
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_inner_unlinked(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<&counter_banks::CounterSpec>,
        journal: Option<&journal::JournalSpec>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<(Self, instance::PreparedInstanceTracking)> {
        match (counter, journal) {
            (None, None) => Self::prepare_inner_unlinked_with_object(
                scope,
                policy,
                pause_key,
                ring_bytes,
                owned_child,
                backend,
                selected,
                None,
                None,
                track_short_lived,
                count_only_armed,
                stats_slots,
            ),
            (Some(spec), None) => {
                let prepared = spec.prepare(backend)?;
                Self::prepare_inner_unlinked_with_object(
                    scope,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    backend,
                    selected,
                    Some(prepared),
                    None,
                    track_short_lived,
                    count_only_armed,
                    stats_slots,
                )
            }
            (None, Some(spec)) => {
                let prepared = spec.prepare()?;
                Self::prepare_inner_unlinked_with_object(
                    scope,
                    policy,
                    pause_key,
                    ring_bytes,
                    owned_child,
                    backend,
                    selected,
                    None,
                    Some(prepared),
                    track_short_lived,
                    count_only_armed,
                    stats_slots,
                )
            }
            (Some(_), Some(_)) => {
                bail!("journal preparation refuses alongside counter preparation: select one")
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "private common preparation adds a closed unselected object profile"
    )]
    pub(super) fn prepare_inner_unlinked_with_object(
        scope: &Scope,
        policy: CapturePolicy,
        pause_key: Option<PauseKey>,
        ring_bytes: Option<u32>,
        owned_child: Option<&OwnedChild>,
        backend: AttachBackend,
        selected: Option<&crate::process::PidPin>,
        counter: Option<counter_banks::CounterPreparation<'_>>,
        journal: Option<journal::JournalPreparation<'_>>,
        track_short_lived: bool,
        count_only_armed: bool,
        stats_slots: Option<u32>,
    ) -> Result<(Self, instance::PreparedInstanceTracking)> {
        if counter.is_some() && journal.is_some() {
            bail!("journal preparation refuses alongside counter preparation: select one");
        }
        // The bytes rule before anything loads or attaches: a stale or
        // mismatched embedded object refuses here with both values named.
        // Counter sessions check their own object's flavor, never the
        // Detailed bytes, and journal sessions check the journal pair.
        let flavor = match (policy.counter_mode(), journal.as_ref()) {
            (Some(mode), None) => {
                let prepared = counter
                    .as_ref()
                    .context("counter policy requires its preparation")?;
                checked_counter_flavor(mode, prepared.object)?
            }
            (None, None) => checked_embedded_flavor()?,
            (None, Some(prepared)) => journal::checked_journal_flavor(prepared.object)?,
            (Some(_), Some(_)) => {
                bail!("journal preparation refuses alongside counter preparation: select one")
            }
        };
        if policy.uses_unsafe_decoders() && !flavor.unsafe_present {
            bail!("unsafe-unvalidated-metadata policy is absent from this eBPF object");
        }
        // One dynamic-attach decision for the load flags below and every
        // later dynamic attach, so they cannot disagree. Singles sessions
        // never run the pid-filter probe (forced singles probes nothing);
        // multi sessions ask the cached functional probe.
        let dynamic_multi = match backend {
            AttachBackend::Multi => dynamic_multi_links(backend, kernel_multi_pid_filter().is_ok()),
            AttachBackend::Singles => false,
        };
        let counter_collection_generation = counter_generation::allocate()?;
        // `--ring-bytes` resizes the EVENTS ringbuf at load (aya rounds to a
        // page-sized power of two like libbpf); omission resolves to the
        // baked-in default, which is a no-op override of the ELF value.
        // The required vmlinux BTF parse populates the process-wide
        // host_btf cache, so no budgeted job tick pays the cold sysfs
        // re-read, parse, or selector scan.
        let host =
            host_btf::shared().context("loading required vmlinux BTF for typed task_newtask")?;
        let domain = if policy.wants_instance_hooks() {
            Some(capture::NativeDomainId::try_mint()?)
        } else {
            None
        };
        let roots = if counter.is_some() {
            StaticRoots::CounterBanks
        } else {
            StaticRoots::Detailed
        };
        // Journal sessions reuse Detailed roots: the journal object retains
        // every ordinary program and map, with the entry/return pair
        // swapped. The flavor check above already refused a counter/journal
        // combination, so at most one preparation selects here.
        let object = match journal.as_ref() {
            Some(prepared) => prepared.object,
            None => counter
                .as_ref()
                .map_or(crate::EBPF_OBJECT, |prepared| prepared.object),
        };
        // A journal (Joint) capture holds the joint-sized EVENTS ring
        // (currently equal to the default, never smaller): its START and
        // END records cost about 0.86 KiB a call, and the ring is read only
        // between seals. An aggregate (metrics/counter) capture writes no
        // per-call record and keeps 4 MiB; every other capture keeps the
        // default. The disclosure uses the same resolver.
        let events_bytes =
            crate::run::resolve_capture_ring_bytes(policy, journal.is_some(), ring_bytes);
        // The stash reservation follows the flag (spec §8.2): journal
        // sessions override `EVIDENCE_START` to full or one row; other
        // objects carry no such map and ignore the override.
        let evidence_start_entries = journal
            .as_ref()
            .map(|prepared| journal::evidence_start_entries(prepared.key_sizes));
        let mut ebpf = load_capture_object_bytes_with_images(
            host.btf(),
            events_bytes,
            discovery_ring_bytes(scope),
            policy.wants_instance_hooks(),
            object,
            stats_slots,
            evidence_start_entries,
        )
        .context("loading BPF object with required task storage")?;
        let native_selection =
            selected_detailed::NativeSelection::publish(&mut ebpf, scope, selected)?;
        let object_has_unsafe = flavor.unsafe_present;
        let unsafe_enabled = object_has_unsafe && policy.uses_unsafe_decoders();
        let generation_token = pause_key.map(|key| key.generation_token);
        let mut uprobe_scope = UProbeScope::AllProcesses;
        let mut stop_gate = None;
        let mut prepared_domain = None;
        let mut prepared_discovery_domain = None;
        let mut root_seed = None;
        let mut image_query = None;
        let mut prepared_instance = None;
        let mut prepared_owner_limit = None;
        let mut unpublished_mechanisms = 0u64;
        // The option served selection above; only the flags reach preparation.
        let key_sizes = journal.as_ref().is_some_and(|prepared| prepared.key_sizes);
        let journal = journal.is_some();
        let preparation =
            prepare_session_with(object_has_unsafe, roots, journal, key_sizes, |step| {
                match step {
                    SessionPreparation::ValidatePolicy => {
                        validate_policy_maps(&ebpf, object_has_unsafe)
                            .context("validating exact policy-map metadata")?;
                        validate_pid_start_tick_map(&ebpf, roots, journal)
                            .context("validating exact PID witness map metadata")?;
                        if journal {
                            journal::validate_journal_maps(&ebpf, key_sizes)
                                .context("validating exact journal map metadata")?;
                        }
                    }
                    SessionPreparation::ValidateRuntime => {
                        validate_runtime_maps(&ebpf, discovery_ring_bytes(scope))
                            .context("validating live-discovery runtime maps")?;
                        image_query::prepare_maps(&ebpf, policy.wants_instance_hooks())?;
                        // The journal object always carries its marker control
                        // map; the birth-marker feature verdict stays Detailed.
                        if !journal {
                            instance::prepare_marker_control(&ebpf, roots)?;
                        } else {
                            journal::prepare_journal_marker_control(&ebpf)?;
                        }
                        selected_detailed::validate_maps(&ebpf)?;
                    }
                    SessionPreparation::ValidateStopGate => {
                        validate_stop_gate(&ebpf).context("stop gate unavailable")?;
                        let data = stop_gate_map_data(&ebpf).context("stop gate unavailable")?;
                        stop_gate = Some(
                            StopGate::from_map_fd(data.fd().as_fd())
                                .context("stop gate unavailable")?,
                        );
                    }
                    SessionPreparation::ValidatePrograms => {
                        (if journal {
                            journal::validate_journal_inventory(&ebpf)
                        } else if roots == StaticRoots::Detailed {
                            validate_program_inventory(&ebpf, object_has_unsafe)
                        } else {
                            validate_program_inventory_with_roots(&ebpf, object_has_unsafe, roots)
                        })
                        .context("validating exact eBPF program inventory")?;
                    }
                    SessionPreparation::PublishScope => {
                        // I4: the witness binds only when the object carries
                        // its map; anything else skips the /proc read. The
                        // selected pin, or the owned child's, anchors the
                        // read against a PID reused during the object load.
                        let pid_start = if crate::scope::reads_pid_witness(
                            scope,
                            ebpf.map("PID_START_TICK").is_some(),
                        ) {
                            let pin = selected.or_else(|| owned_child.map(|child| child.pin()));
                            crate::scope::pid_start_tick_of(scope, pin)
                                .context("publishing scope and capture policy")?
                        } else {
                            None
                        };
                        // A run-tree session publishes the owned child's
                        // pause row beside the cgroup filter; unowned
                        // sessions publish no PID row.
                        crate::scope::publish(
                            &mut ebpf,
                            scope,
                            policy,
                            generation_token,
                            track_short_lived,
                            pid_start,
                            owned_child.map(|child| child.pid()),
                        )
                        .context("publishing scope and capture policy")?;
                        // Count-only arming publishes with the scope,
                        // before CONFIG freezes: armed sessions may
                        // downgrade in place, and only their BPF
                        // entries read the switch cells.
                        if count_only_armed {
                            let mut config: Array<_, u64> =
                                Array::try_from(ebpf.map_mut("CONFIG").context("CONFIG map")?)?;
                            let flags = config.get(&CFG_FLAGS, 0).context("CONFIG flags")?
                                | FLAG_COUNT_ONLY_ARMED;
                            anyhow::ensure!(
                                p11scope_ebpf_common::valid_config(flags),
                                "refusing invalid armed CONFIG {flags:#x}"
                            );
                            config.set(CFG_FLAGS, flags, 0).context("arming CONFIG")?;
                        }
                        debug_assert!(process_creation_capture_enabled(scope, policy));
                    }
                    SessionPreparation::PrepareIdentity => {
                        // Per-object gate (C1): counter sessions load the
                        // gate-free counter object even in gate-1 builds.
                        let gate = identity_gate_required(counter.is_some());
                        prepare_identity(&mut ebpf, scope, owned_child, gate)
                            .context("preparing required image identity and thread ownership")?;
                        // START metadata is immutable. Retain the same validated
                        // capacity-derived limit initialized and read back above.
                        prepared_owner_limit = Some(owner_limit_from_start(&ebpf)?);
                    }
                    SessionPreparation::PublishDescriptors => {
                        let mut semantics: Array<_, SlotSemantics> = Array::try_from(
                            ebpf.map_mut("DESCRIPTORS").context("DESCRIPTORS map")?,
                        )?;
                        publish_descriptors(
                            &mut semantics,
                            |semantics, index, value| {
                                semantics.set(index, value, 0).map_err(anyhow::Error::from)
                            },
                            |semantics| {
                                semantics
                                    .iter()
                                    .collect::<Result<Vec<_>, _>>()
                                    .map_err(anyhow::Error::from)
                            },
                        )
                        .context("publishing DESCRIPTORS")?;
                    }
                    SessionPreparation::PublishAsync => {
                        publish_async_catalog(&mut ebpf).context("publishing ASYNC_FUNCTIONS")?;
                    }
                    SessionPreparation::PublishShapes => {
                        // Embedded defaults with no vendor registry overlay:
                        // every vendor's ids publish by number through the
                        // generic unregistered path. Vendor names live only in
                        // the display-only `vendor_mechanisms` table, which
                        // never gates publication. This binary ships statically
                        // and has no config-file plumbing yet. A future task
                        // can thread a path through here without touching the
                        // publish-before-attach placement.
                        let registry =
                            pkcs11_types::mechanism_registry::MechanismRegistry::load(None)
                                .map_err(|e| anyhow!("loading mechanism registry: {e}"))?;
                        let publication = crate::shapes::publish(&mut ebpf, &registry)
                            .context("publishing MECH_SHAPE")?;
                        unpublished_mechanisms = publication.unpublished;
                    }
                    SessionPreparation::PublishAttributes => {
                        publish_attribute_catalog(&mut ebpf, unsafe_enabled)
                            .context("publishing ATTR_BOOL_BITS")?;
                    }
                    SessionPreparation::PublishObjects => {
                        publish_object_custody_maps(&mut ebpf)
                            .context("publishing OBJECT_DESCRIPTORS")?;
                    }
                    SessionPreparation::PublishJournalClasses => {
                        let mut classes: Array<_, u32> = Array::try_from(
                            ebpf.map_mut("JOURNAL_CLASSES")
                                .context("JOURNAL_CLASSES map")?,
                        )?;
                        journal::publish_journal_classes(
                            &mut classes,
                            |classes, index, value| {
                                classes.set(index, value, 0).map_err(anyhow::Error::from)
                            },
                            |classes| {
                                classes
                                    .iter()
                                    .collect::<Result<Vec<_>, _>>()
                                    .map_err(anyhow::Error::from)
                            },
                        )
                        .context("publishing JOURNAL_CLASSES")?;
                    }
                    SessionPreparation::FreezePublished => {
                        freeze_published_maps(&ebpf).context("freezing published policy maps")?;
                        // I4: the witness content publishes at PublishScope
                        // above; freeze it with the published maps exactly where
                        // the object binds births (the journal object, or a
                        // marker build's Detailed object). Validation already
                        // required the map here, so a miss errors loudly.
                        if roots == StaticRoots::Detailed
                            && pid_witness_expected(journal, cfg!(p11scope_birth_marker))
                        {
                            let map = ebpf.map("PID_START_TICK").context("PID_START_TICK map")?;
                            freeze_map("PID_START_TICK", map)?;
                        }
                    }
                    SessionPreparation::SelectScope => {
                        uprobe_scope = if let Some(pin) = selected {
                            UProbeScope::OneProcess(
                                NonZeroU32::new(pin.pid())
                                    .context("selected pid must be nonzero")?,
                            )
                        } else {
                            match scope {
                                Scope::Pid(pid) => UProbeScope::OneProcess(
                                    std::num::NonZeroU32::new(*pid)
                                        .context("pid must be non-zero")?,
                                ),
                                // Cgroup and system scoping are enforced in BPF, so the
                                // probe itself is process-wide and the CONFIG bit decides.
                                Scope::Cgroup { .. } | Scope::System => UProbeScope::AllProcesses,
                            }
                        };
                    }
                    SessionPreparation::LoadProgram(prog_name) => {
                        if matches!(prog_name, "sched_process_exec" | "sched_process_exit") {
                            let prog: &mut RawTracePoint = ebpf
                                .program_mut(prog_name)
                                .with_context(|| {
                                    format!("program {prog_name} missing from object")
                                })?
                                .try_into()?;
                            prog.load()
                                .with_context(|| format!("loading required raw {prog_name}"))?;
                        } else if prog_name == "task_newtask" {
                            let prog: &mut BtfTracePoint = ebpf
                                .program_mut(prog_name)
                                .context("program task_newtask missing from object")?
                                .try_into()?;
                            prog.load("task_newtask", host.btf())
                                .context("loading required typed task_newtask")?;
                        } else {
                            let prog: &mut UProbe = ebpf
                                .program_mut(prog_name)
                                .with_context(|| {
                                    format!("program {prog_name} missing from object")
                                })?
                                .try_into()?;
                            if loads_with_multi_flag(backend, prog_name, dynamic_multi) {
                                prog.load_multi().with_context(|| {
                                    format!("loading {prog_name} for multi attach")
                                })?;
                            } else {
                                prog.load()
                                    .with_context(|| format!("loading {prog_name}"))?;
                            }
                        }
                    }
                    SessionPreparation::LoadImagePrograms => {
                        if selected.is_some() {
                            selected_detailed::load_bootstrap(&mut ebpf, host.btf())?;
                        }
                        let query_refusal = match domain {
                            Some(domain) => {
                                match image_query::ImageQueryOwner::load(
                                    &mut ebpf,
                                    host.btf(),
                                    domain,
                                    host.supports_pidfd_iter_selector(),
                                ) {
                                    Ok(owner) => {
                                        image_query = Some(owner);
                                        None
                                    }
                                    Err(error) => Some(format!("{error:#}")),
                                }
                            }
                            None => None,
                        };
                        prepared_instance = Some(InstanceTracking::prepare(
                            &mut ebpf,
                            host.btf(),
                            policy,
                            query_refusal,
                        ));
                    }
                    SessionPreparation::LoadCounterPrograms => {
                        counter
                            .as_ref()
                            .context("counter preparation requires its selected profile")?
                            .validate_and_load(&mut ebpf, backend)?;
                    }
                    SessionPreparation::FreezeDeferred(name) => {
                        freeze_map(name, ebpf.map(name).with_context(|| format!("{name} map"))?)
                            .with_context(|| format!("freezing {name}"))?;
                    }
                    SessionPreparation::PublishTailCalls => {
                        publish_and_freeze_tail_calls(&mut ebpf, unsafe_enabled)
                            .context("publishing and freezing tail calls")?;
                    }
                    SessionPreparation::PrepareEventsDomain => {
                        let events_domain = events::EventsDomain::from_events(&ebpf)?;
                        let discovery_domain = events::DiscoveryDomain::from_discovery(&ebpf)?;
                        root_seed = owned_child.map(|child| RootSeed {
                            pin: child.seed_pin(),
                            domain: events_domain.clone(),
                        });
                        prepared_domain = Some(events_domain);
                        prepared_discovery_domain = Some(discovery_domain);
                    }
                }
                Ok(())
            });
        // No producer attached yet; a selected attempt takes custody first.
        preparation?;
        let events_domain = prepared_domain.expect("preparation established the events domain");
        let discovery_domain =
            prepared_discovery_domain.expect("preparation established the discovery domain");
        let image_coverage = image_query::CoverageControl::new(&ebpf)?;

        let pid_lifecycle = pid_lifecycle_tap_for(
            uprobe_scope,
            owned_child.and_then(|child| NonZeroU32::new(child.pid())),
            &discovery_domain,
        );

        Ok((
            Self {
                return_probe_admission: None,
                stop_gate: stop_gate.expect("preparation established the stop gate"),
                native_selection,
                image_coverage,
                image_query,
                ebpf,
                events_domain,
                events_consumer: None,
                discovery_domain,
                trace_coverage: None,
                trace_proof: None,
                discovery_consumer: None,
                discovery_staged: DiscoveryStage::default(),
                root_seed,
                attach_failures: vec![],
                slot_object_failures: 0,
                attach_exhausted: BTreeSet::new(),
                detach_failures: vec![],
                detach_quarantine: BTreeSet::new(),
                quarantine_reasons: BTreeMap::new(),
                producers_detached: false,
                detach_wall_ms: 0,
                attach_mono_ns: None,
                slot_attached_at: BTreeMap::new(),
                key_first_attach: BTreeMap::new(),
                counter_collection_generation,
                successful_static: BTreeSet::new(),
                dynamic_attach_evidence: DynamicAttachEvidence::default(),
                policy,
                embedded_flavor: flavor,
                backend,
                selection: BackendSelection::Auto,
                backend_fallback: None,
                dynamic_multi,
                unpublished_mechanisms,
                uprobe_scope,
                pause_key,
                lifecycle_tracking_unavailable: None,
                process_creation_tracking_unavailable: None,
                retained_static: BTreeMap::new(),
                count_only_disputed: BTreeSet::new(),
                count_only_armed,
                pid_pairs: pid_continuity::PairBook::default(),
                global_retirements: global_retirement::Retirements::default(),
                native_retirement: native_retirement::NativeRetirement::default(),
                deferred_group_slots: BTreeSet::new(),
                submitted_terminal_slots: BTreeSet::new(),
                pid_health: pid_continuity::OwnerHealth::default(),
                prepared_owner_limit: prepared_owner_limit
                    .expect("identity preparation retained exact owner limit"),
                pid_lifecycle,
                links: RevisedLinks::new(),
                instance: InstanceTracking::default(),
                cleanup_worker: Some(CleanupWorker::pre_start()),
                producer_detach: OwnedProducerDetach::NotStarted,
                native_completion_mint: NativeCompletionMint::default(),
                object_decode: None,
                #[cfg(feature = "h6-reexec-diagnostic")]
                reexec_diagnostic: None,
                last_counter_stage_check: None,
                journal,
                key_sizes,
                sealed_journal_linked: None,
                counter_banks: counter
                    .map(|prepared| prepared.banks.with_detail_child_ring_bytes(ring_bytes)),
            },
            prepared_instance.expect("preparation established image program load result"),
        ))
    }

    pub(super) fn read_pid_health(&mut self) -> std::result::Result<u64, PidContinuityRefusal> {
        let tap = self
            .pid_lifecycle
            .as_ref()
            .ok_or(PidContinuityRefusal::Unavailable)?;
        read_pid_health_with(
            &self.ebpf,
            &mut self.pid_health,
            self.prepared_owner_limit,
            tap,
        )
    }

    pub(crate) fn mutation_stopped(&self) -> bool {
        self.stop_gate.stop_requested()
            || self.producer_detach.started()
            || self.producers_detached
            || is_quarantine_stopped(&self.detach_quarantine)
            || self.pid_health.terminal()
            || self
                .pid_lifecycle
                .as_ref()
                .is_some_and(|tap| tap.facts().is_err())
    }

    pub(crate) fn bind_exec(
        &self,
        view: &crate::process::ProcessView,
        serial: u64,
        record: &p11scope_ebpf_common::DiscoveryRecord,
    ) -> Option<ExecBinding> {
        if self.mutation_stopped()
            || !matches!(self.uprobe_scope, UProbeScope::OneProcess(pid) if pid.get() == view.pid())
        {
            return None;
        }
        ExecBinding::bind(
            self.pid_lifecycle.as_ref()?,
            &self.discovery_domain,
            view,
            serial,
            record,
        )
    }

    pub(crate) fn prepare_preservation(
        &mut self,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<PreservationReceipt> {
        if self.mutation_stopped() {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::Stopped,
                    [None; 4],
                );
            });
            return None;
        }
        let loss = match self.read_pid_health() {
            Ok(loss) => loss,
            Err(_) => {
                reexec_diagnostic::observe!(self, |diag| {
                    diag.note(
                        DiagnosticPhase::Rearm,
                        DiagnosticOutcome::NoHealth,
                        [None; 4],
                    );
                });
                return None;
            }
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::Unavailable,
                    [None; 4],
                );
            });
            return None;
        };
        let Some(receipt) = pairs.prepare(
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        ) else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Rearm,
                    DiagnosticOutcome::NoPairs,
                    [
                        Some(slots.len() as u64),
                        Some(ordinary.len() as u64),
                        None,
                        None,
                    ],
                );
            });
            return None;
        };
        let valid = pairs.validate(
            &receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            loss,
            || {
                self.discovery_consumer
                    .as_ref()
                    .map(events::discovery_drain_positions)
            },
        );
        reexec_diagnostic::observe!(self, |diag| {
            diag.note(
                DiagnosticPhase::Rearm,
                if valid {
                    DiagnosticOutcome::Preserved
                } else {
                    DiagnosticOutcome::NoValidation
                },
                [Some(slots.len() as u64), None, None, None],
            );
        });
        valid.then_some(receipt)
    }

    pub(crate) fn prepare_completed_rearm(
        &mut self,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<CompletedRearmReceipt> {
        if self.mutation_stopped() {
            return None;
        }
        let loss = self.read_pid_health().ok()?;
        let tap = self.pid_lifecycle.as_ref()?;
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let receipt = pairs.prepare_completed_rearm(
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        )?;
        let health = &mut self.pid_health;
        let ebpf = &self.ebpf;
        let limit = self.prepared_owner_limit;
        let consumer = &self.discovery_consumer;
        let valid = pairs.validate_completed_rearm(
            &receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            || {
                let loss = read_pid_health_with(ebpf, health, limit, tap).ok()?;
                Some((
                    loss,
                    consumer.as_ref().map(events::discovery_drain_positions)?,
                ))
            },
        );
        (valid && !self.mutation_stopped()).then_some(receipt)
    }

    pub(crate) fn validate_completed_rearm(
        &mut self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            return false;
        }
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            return false;
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let health = &mut self.pid_health;
        let ebpf = &self.ebpf;
        let limit = self.prepared_owner_limit;
        let consumer = &self.discovery_consumer;
        pairs.validate_completed_rearm(
            receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            || {
                let loss = read_pid_health_with(ebpf, health, limit, tap).ok()?;
                Some((
                    loss,
                    consumer.as_ref().map(events::discovery_drain_positions)?,
                ))
            },
        ) && !self.mutation_stopped()
    }

    pub(crate) fn validate_preservation(
        &mut self,
        receipt: &PreservationReceipt,
        binding: &ExecBinding,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::Stopped,
                    [None; 4],
                );
            });
            return false;
        }
        let Ok(loss) = self.read_pid_health() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::NoHealth,
                    [None; 4],
                );
            });
            return false;
        };
        let Some(tap) = self.pid_lifecycle.as_ref() else {
            reexec_diagnostic::observe!(self, |diag| {
                diag.note(
                    DiagnosticPhase::Preflight,
                    DiagnosticOutcome::Unavailable,
                    [None; 4],
                );
            });
            return false;
        };
        let sides = self.current_static_sides();
        let pairs = pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides: &sides,
            retained: &self.retained_static,
        };
        let valid = pairs.validate(
            receipt,
            binding,
            tap,
            &self.discovery_domain,
            view,
            serial,
            objects,
            loss,
            || {
                self.discovery_consumer
                    .as_ref()
                    .map(events::discovery_drain_positions)
            },
        );
        reexec_diagnostic::observe!(self, |diag| {
            diag.note(
                DiagnosticPhase::Preflight,
                if valid {
                    DiagnosticOutcome::Preserved
                } else {
                    DiagnosticOutcome::NoValidation
                },
                [None; 4],
            );
        });
        valid
    }

    /// Attaches every active target that this session has not already linked.
    /// The static `start` wrapper calls this once; live discovery supplies the
    /// same complete plan snapshot later without reloading or republishing maps.
    pub(crate) fn attach_plan(
        &mut self,
        plan: &AttachPlan,
        objects: &PinnedObjects,
        ended: &BTreeSet<crate::plan::AttachKey>,
    ) -> Result<()> {
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChanged.into());
        }
        let targets: Vec<_> = plan
            .slots
            .iter()
            .filter(|slot| plan.is_active(slot.index) && !self.has_slot_link(slot.index))
            .cloned()
            .collect();
        let _ = self.attach_targets(&targets, objects, ended)?;
        if !objects.check_unchanged().map_err(anyhow::Error::msg)? {
            return Err(PinnedProviderChangedWhileAttaching.into());
        }
        Ok(())
    }

    /// The bound the next `EVENTS` poll gets — see `events::poll_quantum`.
    pub fn live_poll_quantum(&self) -> Option<usize> {
        events::poll_quantum(self.producers_detached)
    }

    /// Whether every producer detached: live drains re-poll within the
    /// tick budget, the terminal drain takes one explicitly bounded poll.
    pub(crate) fn producers_detached(&self) -> bool {
        self.producers_detached
    }

    pub(crate) fn diagnostic() -> Result<Self> {
        // Multi where the host proves link_create: the self-probe links
        // instead of opening a perf event, so doctor needs no
        // CAP_SYS_ADMIN at any paranoid. Only the host verdict gates
        // this — the probe attaches and detaches without measuring
        // delivery, so pid-filter coverage is irrelevant. Singles keeps
        // today's behavior on pre-multi hosts.
        let backend = match require_multi_capable_host() {
            Ok(_) => AttachBackend::Multi,
            Err(_) => AttachBackend::Singles,
        };
        Self::start_inner(
            &Scope::Pid(std::process::id()),
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            backend,
            None,
            None,
            None,
            false,
            false,
            host_stats_slots(),
        )
    }

    pub(crate) fn attach_diagnostic_probe(&mut self, path: &Path, offset: u64) -> Result<()> {
        stopped_attachment_admission(self.mutation_stopped(), "diagnostic")?;
        self.admit_diagnostic()?;
        // A multi session links the self-probe: uprobe-multi attach is not
        // gated by perf_event_paranoid, so doctor needs no CAP_SYS_ADMIN
        // where the host proves link_create. Coverage is irrelevant (this
        // attaches and detaches without measuring delivery), so only the
        // host verdict gates the session, never the pid-filter probe. A
        // refused link falls back to the perf single: today's behavior on
        // a host that proves link_create but refuses a pid-filtered link.
        let multi = if self.backend == AttachBackend::Multi {
            multi_prog_fd(&mut self.ebpf, "p11_entry")
                .and_then(|prog_fd| {
                    attach_group(
                        prog_fd,
                        std::process::id(),
                        path,
                        std::slice::from_ref(&offset),
                        &[1],
                        false,
                    )
                    .map_err(anyhow::Error::from)
                })
                .ok()
        } else {
            None
        };
        let id = match multi {
            Some(fd) => IndividualLinkId::Multi(fd),
            None => {
                let probe: &mut UProbe = self
                    .ebpf
                    .program_mut("p11_entry")
                    .context("diagnostic p11_entry program")?
                    .try_into()?;
                let id = probe.attach(
                    [UProbeAttachPoint {
                        location: UProbeAttachLocation::AbsoluteOffset(offset),
                        cookie: None,
                    }],
                    path,
                    UProbeScope::CallingProcess,
                )?;
                IndividualLinkId::Perf(id)
            }
        };
        self.links.push(RegisteredLink::DiagnosticUProbe {
            program: "p11_entry",
            id,
        });
        Ok(())
    }

    pub(crate) fn events_domain(&self) -> events::EventsDomain {
        self.events_domain.clone()
    }

    /// The Session's retained drain producers: its native identity
    /// domain plus its retained EVENTS domain. The drain grant mints
    /// through this pair (never through two independently supplied
    /// halves), so the admission is always checked against the
    /// Session retaining the EVENTS identity it binds. `None` while
    /// the Session retains no native domain.
    // Per-hook linkage read for the linked-DD pump; tests pair via test_pair.
    pub(crate) fn drain_producers(&self) -> Option<SessionDrainProducers> {
        Some(SessionDrainProducers {
            native: self.native_domain()?,
            events: self.events_domain(),
            // Derived from the retained sealed fact, never a literal: a
            // sealed attachment carries its derived linkage to the drain,
            // while a never-sealed session drains unlinked.
            journal_linked: drain_linkage_from_sealed(self.sealed_journal_linked),
        })
    }

    /// The session's single retained `EVENTS` consumer, with exclusive
    /// `&mut` access: one cursor and one malformed total across every
    /// live, root-tail and terminal poll. Built once on first drain; the
    /// reader owns its mappings and never borrows this session's `Ebpf`.
    pub fn event_drain(&mut self) -> Result<&mut events::OwnedDrain> {
        self.event_drain_with_object_table().map(|(drain, _)| drain)
    }

    /// The session's single retained EVENTS consumer plus, on the
    /// attested allowlisted lane with verified object rows, the frozen
    /// receipt-bound decode table. One call hands out both disjoint
    /// borrows, so semantic collection retains object facts on exactly that
    /// lane. Ordinary drains validate their producer's full transport form and
    /// receive its base without semantic object authority.
    pub(crate) fn event_drain_with_object_table(
        &mut self,
    ) -> Result<(&mut events::OwnedDrain, Option<&ObjectRows>)> {
        self.ensure_events_consumer()?;
        let consumer = self
            .events_consumer
            .as_mut()
            .context("retained EVENTS consumer vanished after creation")?;
        let table = self.object_decode.as_ref().map(ObjectDecodeTable::rows);
        Ok((consumer, table))
    }

    /// Borrow the one retained cursor, its frozen decode rows and live fault
    /// maps together. These disjoint borrows add no drain or admission authority.
    /// The selected Joint caller must refuse a missing attested decode table.
    #[allow(dead_code)] // N1 collection bridge is staged until its real grants exist.
    pub(crate) fn joint_collection_io(
        &mut self,
    ) -> Result<(
        &mut events::OwnedDrain,
        Option<&ObjectRows>,
        InstanceMaps<'_>,
    )> {
        self.ensure_events_consumer()?;
        let consumer = self
            .events_consumer
            .as_mut()
            .context("retained EVENTS consumer vanished after creation")?;
        let table = self.object_decode.as_ref().map(ObjectDecodeTable::rows);
        Ok((consumer, table, InstanceMaps { ebpf: &self.ebpf }))
    }

    /// Observe only the SAME retained Session/Q domains and producer bounds.
    /// No consumer creation, polling, scrub or detach is performed here.
    pub(crate) fn collected_finish_discovery_domain(
        &self,
        q: &CollectedFinishQ,
    ) -> Result<&events::DiscoveryDomain> {
        anyhow::ensure!(
            self.matches_collected_finish_q(q),
            "foreign or no-longer-current Finish Q"
        );
        let events = self
            .events_consumer
            .as_ref()
            .context("Finish Q lost its original EVENTS cursor")?
            .consumption_cut()
            .map_err(|reason| anyhow!("Finish EVENTS cut refused: {reason:?}"))?;
        let discovery = events::discovery_drain_positions(
            self.discovery_consumer
                .as_ref()
                .context("Finish Q lost its original DISCOVERY cursor")?,
        );
        anyhow::ensure!(
            q.covers_events_bounds(&events)
                && events.producer_bound() == q.events_stop()
                && discovery.producer == q.discovery_stop()
                && discovery.consumer <= q.discovery_stop()
                && self.matches_collected_finish_q(q),
            "an original producer moved after Finish Q"
        );
        Ok(&self.discovery_domain)
    }

    pub(crate) fn joint_collection_io_at_q(
        &mut self,
        q: &CollectedFinishQ,
    ) -> Result<(
        &mut events::OwnedDrain,
        Option<&ObjectRows>,
        InstanceMaps<'_>,
    )> {
        self.collected_finish_discovery_domain(q)?;
        self.joint_collection_io()
    }

    /// Borrow the EVENTS map descriptor for readiness waits. The idle
    /// wait polls this fd (wake on data or timeout); draining still
    /// goes through `event_drain`, the single consumer.
    pub(crate) fn events_readiness_fd(&self) -> BorrowedFd<'_> {
        self.events_domain.as_fd()
    }

    /// Borrow the DISCOVERY map descriptor for readiness waits, beside
    /// EVENTS: a filling discovery ring wakes the idle loop to stage it.
    pub(crate) fn discovery_readiness_fd(&self) -> BorrowedFd<'_> {
        self.discovery_domain.as_fd()
    }

    /// Staged DISCOVERY items currently held in the session FIFO.
    pub(crate) fn staged_discovery_len(&self) -> usize {
        self.discovery_staged.len()
    }

    /// The DISCOVERY ring-drain state for the exit-order ring proof.
    /// Read-only: it never creates a reader. `None` without a consumer
    /// (never drained in this session); staged items, pushed without a
    /// ring read, still report inside `Some`.
    #[allow(dead_code)] // The ring-proof mint calls from C4.
    pub(crate) fn discovery_ring_state(&self) -> Option<DiscoveryRingState> {
        let staged = self.discovery_staged.len();
        self.discovery_consumer
            .as_ref()
            .map(|drain| DiscoveryRingState {
                consumed: drain.consumed(),
                drained_at: drain.drained_at(),
                staged,
            })
    }

    /// Userspace consumed totals per ring: what each retained drain took
    /// off its ring. `None` per ring without a drain (never drained in
    /// this session): unknown, never zero. Read-only: it never creates a
    /// reader, so a second consumer can never desynchronize the cursor.
    pub(crate) fn ring_consumed(&self) -> crate::ring_accounting::RingConsumed {
        crate::ring_accounting::RingConsumed {
            discovery: self
                .discovery_consumer
                .as_ref()
                .map(|drain| drain.consumed()),
            events: self
                .events_consumer
                .as_ref()
                .map(|drain| drain.ring_exited()),
        }
    }

    /// Live ring positions per ring (`producer`, `consumer` byte offsets)
    /// from the retained drains. `None` per ring without a drain. Like
    /// [`Self::ring_consumed`] this never creates a reader.
    pub(crate) fn ring_positions(&self) -> crate::ring_accounting::RingPositions {
        crate::ring_accounting::RingPositions {
            discovery: self.discovery_consumer.as_ref().map(|drain| {
                let positions = events::discovery_drain_positions(drain);
                (positions.producer as u64, positions.consumer as u64)
            }),
            events: self.events_consumer.as_ref().map(|drain| {
                let positions = events::event_drain_positions(drain);
                (positions.producer as u64, positions.consumer as u64)
            }),
        }
    }

    /// The retained EVENTS decoder's terminal malformed-record total:
    /// what the single retained drain counted undecodable. `None`
    /// without a drain (never drained in this session): unknown,
    /// never zero. Read-only: like [`Self::ring_consumed`] this never
    /// creates a reader. A saturated total (`u64::MAX`) is unprovable:
    /// the true count is at least that large.
    pub(crate) fn events_decoder_malformed(&self) -> Option<u64> {
        self.events_consumer.as_ref().map(|drain| drain.malformed())
    }

    /// The idle-wait descriptors against the shared discovery allowance:
    /// EVENTS always, and DISCOVERY while the staged FIFO plus what the
    /// Engine still holds leaves room. Stopping the poll while the Engine
    /// drains its backlog keeps the loop from spin-waking on a ring whose
    /// records cannot be staged yet.
    pub(crate) fn readiness_fds_with_held(&self, engine_held: usize) -> Vec<BorrowedFd<'_>> {
        let mut fds = vec![self.events_readiness_fd()];
        if DiscoveryStage::poll_discovery(self.discovery_staged.len(), engine_held) {
            fds.push(self.discovery_readiness_fd());
        }
        fds
    }

    /// Moves up to `quantum` DISCOVERY items off the kernel ring into the
    /// session's FIFO without applying any (RB-2), without letting staged
    /// plus `engine_held` exceed the shared 4,096-item allowance. The cap
    /// is enforced structurally by the FIFO; the outcome reports whether
    /// the allowance stopped the move.
    pub(crate) fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<DiscoveryStageOutcome> {
        self.ensure_discovery_consumer()?;
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        let shared_cap = DiscoveryStage::CAPACITY.saturating_sub(engine_held);
        Ok(self
            .discovery_staged
            .stage(quantum, shared_cap, || consumer.dequeue()))
    }

    /// Every staged item, in ring order, leaving the FIFO empty.
    pub(crate) fn take_staged_discovery(&mut self) -> Vec<events::DiscoveryItem> {
        self.discovery_staged.take()
    }

    /// Stage a malformed discovery marker at the head of the staged
    /// FIFO, so the live linked fault twin can fault the pump on a
    /// running capture: the next dequeue observes the marker first,
    /// the pump marks its sticky discovery status and refuses, and
    /// the capture keeps running. Test-only; production markers
    /// arrive only from the ring consumer.
    #[cfg(test)]
    pub(crate) fn stage_malformed_discovery_for_test(&mut self) {
        self.discovery_staged
            .items
            .push_front(events::DiscoveryItem::Malformed);
    }

    pub(crate) fn discovery_dequeue(&mut self) -> Result<Option<events::DiscoveryItem>> {
        if let Some(item) = self.discovery_staged.pop() {
            return Ok(Some(item));
        }
        self.ensure_discovery_consumer()?;
        Ok(self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?
            .dequeue())
    }

    pub(super) fn ensure_events_consumer(&mut self) -> Result<()> {
        if self.events_consumer.is_none() {
            let transport = object_transport_rows_with(
                self.policy,
                self.object_decode.as_ref().map(|table| &table.rows),
                || freeze_object_decode_table(&self.ebpf).map(|table| table.rows),
            )?;
            let consumer = events::OwnedDrain::for_session_with_transport(
                &self.ebpf,
                &self.events_domain,
                transport,
            )?;
            self.events_consumer = Some(consumer);
            self.wire_trace_consumers()
                .map_err(|reason| anyhow!("private trace proof: {reason:?}"))?;
        }
        Ok(())
    }

    pub(super) fn ensure_discovery_consumer(&mut self) -> Result<()> {
        let created = ensure_pid_discovery_consumer_with(
            &mut self.discovery_consumer,
            self.pid_lifecycle.as_ref(),
            || events::OwnedDiscoveryDrain::for_session(&self.ebpf, &self.discovery_domain),
        )?;
        if created {
            self.wire_trace_consumers()
                .map_err(|reason| anyhow!("private trace proof: {reason:?}"))
                .inspect_err(|_| {
                    if let Some(tap) = &self.pid_lifecycle {
                        tap.observe_failure();
                    }
                })?;
        }
        Ok(())
    }

    /// Polls the stop gate for quiescence for up to `budget`, servicing
    /// the EVENTS/DISCOVERY drains between polls. The caller requests the
    /// stop first (immediately, before the stop marker); `None` for
    /// `service_events` skips the EVENTS consumer entirely (`--mode
    /// metrics` never drains that ring). Field-split borrows keep the
    /// gate shared while the service closures drain through the two
    /// retained consumers.
    pub(crate) fn quiesce_terminal(
        &mut self,
        budget: std::time::Duration,
        mut service_events: Option<impl FnMut(&mut events::OwnedDrain)>,
        mut service_discovery: impl FnMut(&mut events::OwnedDiscoveryDrain),
        now: impl FnMut() -> std::time::Instant,
    ) -> Result<crate::run::StopState> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "quiescence cannot invalidate an active collected retirement registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "quiescence cannot invalidate while a collected group deferral owns removals"
        );
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        if service_events.is_some() {
            self.ensure_events_consumer()?;
        }
        self.ensure_discovery_consumer()?;
        let gate = &self.stop_gate;
        let mut events = self.events_consumer.as_mut();
        let discovery = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        let state = crate::run::quiesce_with(
            gate,
            budget,
            || {
                if let Some(service) = service_events.as_mut() {
                    service(
                        events
                            .as_deref_mut()
                            .expect("EVENTS service without an EVENTS consumer"),
                    );
                }
                service_discovery(&mut *discovery);
            },
            now,
        );
        if matches!(state, crate::run::StopState::Quiesced { .. }) {
            object_stop::scrub_after_quiescence(&mut self.ebpf, gate)
                .context("scrubbing object START after terminal quiescence")?;
        }
        Ok(state)
    }

    /// The EVENTS ring's current positions, for reading the Q stop
    /// position after quiescence is proven.
    pub(crate) fn event_drain_positions(
        &mut self,
    ) -> Result<aya::maps::ring_buf::RingBufPositions> {
        self.ensure_events_consumer()?;
        Ok(events::event_drain_positions(
            self.events_consumer
                .as_ref()
                .context("retained EVENTS consumer vanished after creation")?,
        ))
    }

    /// The DISCOVERY ring's current positions, for reading the Q stop
    /// position after quiescence is proven.
    pub(crate) fn discovery_positions(&mut self) -> Result<aya::maps::ring_buf::RingBufPositions> {
        self.ensure_discovery_consumer()?;
        Ok(events::discovery_drain_positions(
            self.discovery_consumer
                .as_ref()
                .context("retained DISCOVERY consumer vanished after creation")?,
        ))
    }

    /// One DISCOVERY quantum bounded by the Q `stop` position: the
    /// collected records, the malformed count, and the
    /// `(post_q_record, backlog)` contract of the bounded drains.
    pub(crate) fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<p11scope_ebpf_common::DiscoveryRecord>, u64, bool, bool)> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "legacy discovery drain cannot invalidate an active collected retirement registry"
        );
        anyhow::ensure!(
            self.deferred_group_slots.is_empty(),
            "legacy discovery drain cannot invalidate while a collected group deferral owns removals"
        );
        invalidate_pid_session(&mut self.pid_pairs, self.pid_lifecycle.as_ref());
        self.ensure_discovery_consumer()?;
        let consumer = self
            .discovery_consumer
            .as_mut()
            .context("retained DISCOVERY consumer vanished after creation")?;
        collect_staged_discovery_to_position(&mut self.discovery_staged, consumer, stop, quantum)
    }

    /// Admits a diagnostic probe: refused only under a global quarantine.
    pub(super) fn admit_diagnostic(&self) -> Result<()> {
        attachment_admission_for(
            &self.detach_quarantine,
            &self.quarantine_reasons,
            &ProposedAttachment::Diagnostic,
        )
    }

    /// Task 3 Stage A instance tracking state (hooks, watched files).
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_tracking(&self) -> &InstanceTracking {
        &self.instance
    }

    /// Readers over the continuity maps.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_maps(&self) -> InstanceMaps<'_> {
        InstanceMaps { ebpf: &self.ebpf }
    }

    /// The continuity hooks' run/miss statistics.
    #[allow(dead_code)] // Task 6 native seam (DR-T3A-1); privileged gates today.
    pub(crate) fn instance_hook_stats(&self) -> Result<Vec<(&'static str, HookStats)>> {
        self.instance.hook_stats(&self.ebpf)
    }

    pub(crate) fn lifecycle_tracking_unavailable(&self) -> Option<&str> {
        self.lifecycle_tracking_unavailable.as_deref()
    }

    pub(crate) fn process_creation_tracking_unavailable(&self) -> Option<&str> {
        self.process_creation_tracking_unavailable.as_deref()
    }

    /// Shed the transient startup grant once attach is complete; see
    /// [`drop_post_setup_capabilities_for`]. Callers invoke this after
    /// their session starts, before the capture loop. `owned` is true
    /// for `run` (the observer owns the child): owned sessions never
    /// shed (controller ruling 2026-11-08, F1). A shed session's stored
    /// return-probe approval is re-keyed to the post-shed context with
    /// it, so the next attach reuses the approval without forking a
    /// second self-probe.
    pub(crate) fn drop_post_setup_capabilities(&mut self, owned: bool) -> std::io::Result<()> {
        drop_post_setup_capabilities_for(
            self.backend,
            self.dynamic_multi,
            owned,
            self.cleanup_worker.as_ref(),
            &mut self.return_probe_admission,
        )
    }
}
