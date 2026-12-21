//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CounterSnapshot {
    pub(crate) ring_loss: u64,
    pub(crate) export_state_failures: u64,
    pub(crate) export_bounded_read_failures: u64,
    pub(crate) loader_hits: u64,
    pub(crate) loader_state_read_failures: u64,
    pub(crate) abi_refusals: u64,
}

impl CounterSnapshot {
    pub(crate) fn replace_with(&mut self, next: Self) -> bool {
        let nondecreasing = next.ring_loss >= self.ring_loss
            && next.export_state_failures >= self.export_state_failures
            && next.export_bounded_read_failures >= self.export_bounded_read_failures
            && next.loader_hits >= self.loader_hits
            && next.loader_state_read_failures >= self.loader_state_read_failures
            && next.abi_refusals >= self.abi_refusals;
        if nondecreasing {
            *self = next;
        }
        nondecreasing
    }
}

pub(super) fn counter_snapshot_with(
    mut read: impl FnMut(u32) -> Result<u64>,
    abi_refusals: u64,
) -> Result<CounterSnapshot> {
    Ok(CounterSnapshot {
        ring_loss: read(DISCOVERY_COUNTER_RING_LOSS)?,
        export_state_failures: read(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES)?,
        export_bounded_read_failures: read(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES)?,
        loader_hits: read(DISCOVERY_COUNTER_LOADER_HITS)?,
        loader_state_read_failures: read(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES)?,
        abi_refusals,
    })
}

/// Per-ring submitted totals from the `PRODUCED` map: the kernel half of
/// the ring cross-check. A separate snapshot from [`CounterSnapshot`],
/// whose failure-evidence cells keep their all-zero-healthy checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProducedSnapshot {
    pub(crate) discovery: u64,
    pub(crate) events: u64,
}

impl ProducedSnapshot {
    pub(crate) fn replace_with(&mut self, next: Self) -> bool {
        let nondecreasing = next.discovery >= self.discovery && next.events >= self.events;
        if nondecreasing {
            *self = next;
        }
        nondecreasing
    }
}

pub(super) fn produced_snapshot_with(
    mut read: impl FnMut(u32) -> Result<u64>,
) -> Result<ProducedSnapshot> {
    Ok(ProducedSnapshot {
        discovery: read(PRODUCED_DISCOVERY)?,
        events: read(PRODUCED_EVENTS)?,
    })
}

/// One receipt readback range `start..start + len`: the table must be
/// the canonical size, the policy allowlisted, and every entry read
/// must equal the canonical descriptor. One `read` per entry, each
/// started only while `open` holds: the entries compared, fewer than
/// `len` when `open` closed first (a partial prefix, not a refusal).
pub(super) fn semantic_receipt_readback_range(
    policy: CapturePolicy,
    table_len: usize,
    start: u32,
    len: u32,
    mut open: impl FnMut() -> bool,
    mut read: impl FnMut(
        u32,
    ) -> std::result::Result<
        SlotSemantics,
        crate::semantic_capture::CurrentReceiptRefusal,
    >,
) -> std::result::Result<u32, crate::semantic_capture::CurrentReceiptRefusal> {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    let canonical = &*crate::kinds::DESCRIPTORS;
    if policy != CapturePolicy::Allowlisted || table_len != canonical.len() {
        return Err(Refusal::Attachment);
    }
    let end = start.checked_add(len).ok_or(Refusal::Attachment)?;
    if end as usize > canonical.len() {
        return Err(Refusal::Attachment);
    }
    for index in start..end {
        if !open() {
            return Ok(index - start);
        }
        if read(index)? != canonical[index as usize] {
            return Err(Refusal::Attachment);
        }
    }
    Ok(len)
}

pub(super) fn semantic_receipt_query_refusal(
    error: image_query::ImageQueryRefusal,
) -> crate::semantic_capture::CurrentReceiptRefusal {
    use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
    match error {
        image_query::ImageQueryRefusal::Unknown | image_query::ImageQueryRefusal::Unstable => {
            Refusal::Epoch
        }
        image_query::ImageQueryRefusal::Deadline => Refusal::Deadline,
        image_query::ImageQueryRefusal::Custody => Refusal::Custody,
        _ => Refusal::Audit,
    }
}

/// An object table frozen against one attested receipt: the published rows,
/// the consumed receipt and per-required-slot eligibility plus retained ABI.
/// Inactive in slice A: no production path builds this yet.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C admit markers from this.
pub(crate) struct FrozenObjectTable<S> {
    pub(super) descriptors: FrozenObjectDescriptors<S>,
    pub(super) attached: AttachedSemanticSet,
    pub(super) slots: BTreeMap<u32, (ObjectSlotEligibility, ElfAbi)>,
}

#[cfg_attr(not(test), allow(dead_code))] // Slice B/C admit markers from this.
impl<S> FrozenObjectTable<S> {
    /// Revalidate the receipt against fresh facts, then serve the stored
    /// eligibility: the frozen cookie plus retained ABI, or the recorded
    /// refusal. Slots outside the frozen binding refuse.
    pub(super) fn eligible_slot_with(
        &self,
        slot: u32,
        readback: SemanticAttachmentReadback<'_>,
        watched: impl Fn(PinnedObjectId) -> Option<crate::discovery::identity::RetainedInventoryTarget>,
    ) -> ObjectResult<(u32, ElfAbi)> {
        use crate::inventory_semantics::AttachmentSite as Site;
        use crate::inventory_semantics::SemanticRefusal;
        // Freeze time (slice B/C): no production path builds this
        // yet; when one revalidates a live session it must thread the
        // session's switched set instead of this empty seal-time set.
        self.attached.validate_with(
            readback.domain,
            readback.policy,
            readback.descriptors,
            readback.retained,
            readback.owned_sides,
            watched,
            &BTreeSet::new(),
        )?;
        match self.slots.get(&slot) {
            Some((ObjectSlotEligibility::Eligible { descriptor_index }, abi)) => {
                Ok((*descriptor_index, *abi))
            }
            Some((ObjectSlotEligibility::Refused { reason, .. }, _)) => Err(*reason),
            None => Err(SemanticRefusal::Attachment(Site::FrozenSlot)),
        }
    }

    /// The attested receipt this table is frozen against.
    pub(crate) fn semantic_set(&self) -> &AttachedSemanticSet {
        &self.attached
    }
}

pub(super) fn standard_async_catalog() -> Result<BTreeMap<FunctionNameKey, u32>> {
    let fields = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS);
    let mut catalog = BTreeMap::new();
    for (id, field) in fields.enumerate() {
        if field.name.len() > FUNCTION_NAME_MAX_BYTES {
            bail!("standard function name is too long: {}", field.name);
        }
        let mut snapshot = [0u8; FUNCTION_NAME_MAX_BYTES + 1];
        snapshot[..field.name.len()].copy_from_slice(field.name.as_bytes());
        let key = FunctionNameKey::from_bytes(&snapshot[..=field.name.len()])
            .with_context(|| format!("invalid standard function name {}", field.name))?;
        if let Some(previous) = catalog.insert(key, id as u32) {
            bail!(
                "duplicate standard function name {} at ids {previous} and {id}",
                field.name
            );
        }
    }
    Ok(catalog)
}

/// Exact bytes of one frozen object descriptor row for map publication.
/// `ObjectDescriptorWire` is 16 bytes of plain data with no padding; the
/// encoding spells every field so a layout drift fails loudly here rather
/// than in the kernel.
pub(super) fn object_descriptor_row_bytes(row: &ObjectDescriptorWire) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&row.function.to_le_bytes());
    bytes[4..6].copy_from_slice(&row.input_args);
    bytes[6..8].copy_from_slice(&row.result_args);
    bytes[8..12].copy_from_slice(&row.template_args);
    bytes[12] = row.find_capacity_arg;
    bytes[13] = row.find_count_arg;
    bytes[14] = row.action;
    bytes[15] = row.guard;
    bytes
}

/// Publish the subordinate-custody maps before links: every canonical
/// object descriptor row with exact readback, the zero template verified
/// clean, and the side table capacity tied to START (no cap increase).
/// Freezing stays with the standard freeze machinery through
/// BASE_POLICY_MAPS.
pub(super) fn publish_object_custody_maps(ebpf: &mut Ebpf) -> Result<()> {
    let expected = publish_object_descriptors();
    let mut table: Array<_, [u8; 16]> = Array::try_from(
        ebpf.map_mut("OBJECT_DESCRIPTORS")
            .context("OBJECT_DESCRIPTORS map")?,
    )?;
    for (index, row) in expected.iter().enumerate() {
        table
            .set(index as u32, object_descriptor_row_bytes(row), 0)
            .with_context(|| format!("publishing OBJECT_DESCRIPTORS row {index}"))?;
    }
    for (index, row) in expected.iter().enumerate() {
        let actual: [u8; 16] = table
            .get(&(index as u32), 0)
            .with_context(|| format!("reading OBJECT_DESCRIPTORS row {index}"))?;
        if actual != object_descriptor_row_bytes(row) {
            bail!("OBJECT_DESCRIPTORS exact readback differs at row {index}");
        }
    }
    let zero: Array<_, [u8; 432]> =
        Array::try_from(ebpf.map("OBJECT_ZERO").context("OBJECT_ZERO map")?)?;
    let template: [u8; 432] = zero.get(&0, 0).context("reading OBJECT_ZERO row 0")?;
    if template != [0u8; 432] {
        bail!("OBJECT_ZERO row 0 is not clean");
    }
    let start_max = {
        let map = ebpf.map("START").context("START map")?;
        let Map::HashMap(data) = map else {
            bail!("unexpected START map variant");
        };
        read_map_metadata("START", data)?.max_entries
    };
    let map = ebpf.map("OBJECT_START").context("OBJECT_START map")?;
    let Map::HashMap(data) = map else {
        bail!("unexpected OBJECT_START map variant");
    };
    validate_map_metadata(
        "OBJECT_START",
        data,
        map_metadata(MapType::Hash, 16, 432, start_max, 0),
    )?;
    Ok(())
}

pub(super) fn publish_descriptors<S>(
    state: &mut S,
    mut set: impl FnMut(&mut S, u32, SlotSemantics) -> Result<()>,
    readback: impl FnOnce(&mut S) -> Result<Vec<SlotSemantics>>,
) -> Result<()> {
    let expected = crate::kinds::DESCRIPTORS.to_vec();
    for (index, value) in expected.iter().copied().enumerate() {
        set(state, index as u32, value)?;
    }
    let actual = readback(state)?;
    if actual != expected {
        bail!("DESCRIPTORS exact readback differs from the fixed inventory");
    }
    Ok(())
}

pub(super) type ObjectRows = [ObjectDescriptorWire; MAX_DESCRIPTORS as usize];

pub(super) type ObjectResult<T> =
    std::result::Result<T, crate::inventory_semantics::SemanticRefusal>;

/// Verified frozen object descriptor rows. Ordinary consumers may validate the
/// producer's full record before discarding its tail; only start_attested places
/// a table in Session::object_decode for the semantic admission lane.
pub(crate) struct ObjectDecodeTable {
    pub(super) rows: Arc<ObjectRows>,
}

impl ObjectDecodeTable {
    pub(crate) fn rows(&self) -> &ObjectRows {
        &self.rows
    }
}

/// Select wire decoding independently of attested semantic eligibility. A
/// producer-enabled ordinary session requires its own verified map readback;
/// an attested session can share its already verified immutable rows.
pub(crate) fn object_transport_rows_with(
    policy: CapturePolicy,
    attested: Option<&Arc<ObjectRows>>,
    readback: impl FnOnce() -> Result<Arc<ObjectRows>>,
) -> Result<Option<Arc<ObjectRows>>> {
    match policy {
        CapturePolicy::Allowlisted => match attested {
            Some(rows) => Ok(Some(Arc::clone(rows))),
            None => readback().map(Some),
        },
        CapturePolicy::AggregateOnly
        | CapturePolicy::UnsafeUnvalidatedMetadata
        | CapturePolicy::Counter(_) => Ok(None),
    }
}

/// Verify the frozen transport rows: read back every live
/// OBJECT_DESCRIPTORS row and require the exact canonical table the
/// loader published and froze. Any absence or disagreement refuses the
/// session rather than decoding tails against wrong rows. This verification
/// does not itself attest an attachment or authorize semantic admission.
pub(super) fn freeze_object_decode_table(ebpf: &Ebpf) -> Result<ObjectDecodeTable> {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let expected = publish_object_descriptors();
    let table: Array<_, [u8; 16]> = Array::try_from(
        ebpf.map("OBJECT_DESCRIPTORS")
            .context("OBJECT_DESCRIPTORS map")?,
    )?;
    for (index, row) in expected.iter().enumerate() {
        let actual: [u8; 16] = table
            .get(&(index as u32), 0)
            .with_context(|| format!("reading OBJECT_DESCRIPTORS row {index}"))?;
        if actual != object_descriptor_row_bytes(row) {
            bail!("OBJECT_DESCRIPTORS transport readback differs at row {index}");
        }
    }
    Ok(ObjectDecodeTable {
        rows: Arc::new(expected),
    })
}

/// Exact inputs for one attested-receipt validation, bundled so the object
/// freeze and later eligibility checks revalidate against the same facts.
/// Inactive in slice A.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
pub(super) struct SemanticAttachmentReadback<'a> {
    pub(super) domain: capture::NativeDomainId,
    pub(super) policy: CapturePolicy,
    pub(super) descriptors: Result<Vec<SlotSemantics>>,
    pub(super) retained: &'a BTreeMap<u32, RetainedStaticTarget>,
    pub(super) owned_sides: &'a BTreeSet<StaticEndpoint>,
}

/// Object rows published, read back and frozen on one state for one domain.
/// Inactive in slice A: no production map exists yet.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
pub(super) struct FrozenObjectDescriptors<S> {
    pub(super) state: S,
    pub(super) domain: capture::NativeDomainId,
    pub(super) rows: ObjectRows,
}

/// Publish the canonical 105 rows in order, require an exact readback,
/// freeze the same resource, then require an exact post-freeze readback.
/// Any I/O failure or inexact table refuses; only a proven table freezes.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
pub(super) fn publish_and_freeze_object_descriptors_with<S>(
    state: S,
    domain: capture::NativeDomainId,
    mut set: impl FnMut(&mut S, u32, ObjectDescriptorWire) -> Result<()>,
    mut readback: impl FnMut(&mut S) -> Result<Vec<ObjectDescriptorWire>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> ObjectResult<FrozenObjectDescriptors<S>> {
    use crate::inventory_semantics::SemanticRefusal;
    let expected = publish_object_descriptors();
    let mut state = state;
    for (index, row) in expected.iter().copied().enumerate() {
        set(&mut state, index as u32, row).map_err(|_| SemanticRefusal::Descriptor)?;
    }
    let actual = readback(&mut state).map_err(|_| SemanticRefusal::Descriptor)?;
    if actual.as_slice() != expected.as_slice() {
        return Err(SemanticRefusal::Descriptor);
    }
    freeze(&mut state).map_err(|_| SemanticRefusal::Descriptor)?;
    let recheck = readback(&mut state).map_err(|_| SemanticRefusal::Descriptor)?;
    if recheck.as_slice() != expected.as_slice() {
        return Err(SemanticRefusal::Descriptor);
    }
    Ok(FrozenObjectDescriptors {
        state,
        domain,
        rows: expected,
    })
}

pub(super) fn publish_async_catalog(ebpf: &mut Ebpf) -> Result<()> {
    let expected = standard_async_catalog()?;
    let mut functions: HashMap<_, FunctionNameKey, u32> = HashMap::try_from(
        ebpf.map_mut("ASYNC_FUNCTIONS")
            .context("ASYNC_FUNCTIONS map")?,
    )?;
    for (&key, &id) in &expected {
        functions.insert(key, id, 0)?;
    }
    let functions: HashMap<_, FunctionNameKey, u32> =
        HashMap::try_from(ebpf.map("ASYNC_FUNCTIONS").context("ASYNC_FUNCTIONS map")?)?;
    let actual = functions.iter().collect::<Result<BTreeMap<_, _>, _>>()?;
    if actual != expected {
        bail!("ASYNC_FUNCTIONS exact readback differs from the standard catalog");
    }
    Ok(())
}

pub(super) fn publish_attribute_catalog(ebpf: &mut Ebpf, enabled: bool) -> Result<()> {
    let Some(_) = ebpf.map("ATTR_BOOL_BITS") else {
        if enabled {
            bail!("ATTR_BOOL_BITS is missing from the diagnostic eBPF object");
        }
        return Ok(());
    };
    let expected = if enabled {
        p11scope_ebpf_common::attr_bool::TYPES_AND_BITS
            .into_iter()
            .map(|(attribute, bit)| (attribute, 1u32 << bit))
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };
    let mut bits: HashMap<_, u32, u32> = HashMap::try_from(
        ebpf.map_mut("ATTR_BOOL_BITS")
            .context("ATTR_BOOL_BITS map")?,
    )?;
    for (&attribute, &mask) in &expected {
        bits.insert(attribute, mask, 0)?;
    }
    let bits: HashMap<_, u32, u32> =
        HashMap::try_from(ebpf.map("ATTR_BOOL_BITS").context("ATTR_BOOL_BITS map")?)?;
    let actual = bits.iter().collect::<Result<BTreeMap<_, _>, _>>()?;
    if actual != expected {
        bail!("ATTR_BOOL_BITS exact readback differs from the selected policy");
    }
    Ok(())
}

/// Whether freezing this map must wait until the programs are loaded.
///
/// The verifier constant-folds a constant-offset read from a map that is both
/// `BPF_F_RDONLY_PROG` and frozen, and `array_map_direct_value_addr()` opens
/// with `if (map->max_entries != 1) return -ENOTSUPP;`. That internal errno
/// leaves the kernel unchanged, so `BPF_PROG_LOAD` fails with a bare
/// `os error 524` and a verifier log that simply stops at the offending load.
/// Every kernel takes that path -- the check is unchanged from 5.5 through 7.0,
/// and the defect reproduced on 6.8, 6.17 and 7.0 alike, so this is not a
/// version-gated workaround. Freezing after the load avoids it, and
/// every freeze still precedes attachment, so no probe can observe mutable
/// policy. `TAIL_CALLS` and `PAIR_CALLS` are deferred for their own reason:
/// they are populated with program fds that do not exist until the programs
/// load.
pub(super) fn defers_freeze_until_loaded(name: &str, meta: &ExactMapMetadata) -> bool {
    name == TAIL_POLICY_MAP
        || name == PAIR_POLICY_MAP
        || (matches!(meta.map_type, MapType::Array)
            && meta.flags & BPF_F_RDONLY_PROG != 0
            && meta.max_entries != 1)
}

pub(super) fn freeze_published_maps(ebpf: &Ebpf) -> Result<()> {
    for (name, meta) in BASE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) {
            continue;
        }
        let map = ebpf.map(name).with_context(|| format!("{name} map"))?;
        if name == STACK_GUARD_MAP {
            require_empty_stack_guard(map)?;
        }
        freeze_map(name, map)?;
    }
    for (name, meta) in FEATURE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) {
            continue;
        }
        if let Some(map) = ebpf.map(name) {
            freeze_map(name, map)?;
        }
    }
    Ok(())
}

/// STACK_GUARD only exists to be referenced: its one slot must stay empty so
/// the endpoint programs' opt-out tail call can never jump.
pub(crate) fn require_empty_stack_guard(map: &Map) -> Result<()> {
    match program_array_id(STACK_GUARD_MAP, map, 0)? {
        None => Ok(()),
        Some(id) => bail!("{STACK_GUARD_MAP} must stay empty but slot 0 holds program {id}"),
    }
}

/// PAIR_CALLS under a safe policy is never populated: its one slot must read
/// back empty before the freeze, so the never-attached pair continuation
/// cannot be armed later.
pub(super) fn require_empty_pair_calls(map: &Map) -> Result<()> {
    match program_array_id(PAIR_POLICY_MAP, map, PAIR_CALLS_SECOND_SLOT)? {
        None => Ok(()),
        Some(id) => {
            bail!(
                "{PAIR_POLICY_MAP} must stay empty under a safe policy but slot holds program {id}"
            )
        }
    }
}

/// DISCOVERY items moved out of the kernel ring but not yet applied (RB-2).
/// Discovery is *applied* on frames and pause cycles, but the ring is
/// emptied into this FIFO on every capture tick and between startup phases,
/// so a slow frame or a long startup no longer overflows it. Every consumer
/// dequeues through the session, which serves this FIFO first: ring order
/// is preserved and no item is ever dropped here. Staging stops at the
/// shared allowance; beyond it records wait in the kernel ring, where
/// overflow is counted by the producer as ring loss.
#[derive(Default)]
pub(crate) struct DiscoveryStage {
    pub(super) items: std::collections::VecDeque<events::DiscoveryItem>,
}

/// What one staging call moved: how many items entered the FIFO, and
/// whether staging stopped at the shared allowance with the quantum
/// unspent (the ring still holds whatever it holds; only the next drain
/// settles the FIFO and frees the allowance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiscoveryStageOutcome {
    pub(crate) staged: usize,
    pub(crate) capacity_blocked: bool,
}

/// The DISCOVERY ring-drain snapshot for the exit-order ring proof:
/// items taken off the ring so far (`consumed`, malformed included),
/// the `consumed` value at the last read that observed the ring truly
/// empty (`drained_at`, `None` until the first such read), and items
/// waiting in the session's staged FIFO. The three are read together:
/// the proof compares `drained_at` against `consumed` and requires
/// zero staged. Read-only: obtaining it never creates a reader, and a
/// session without a consumer reports `None` instead of this struct.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiscoveryRingState {
    pub(crate) consumed: u64,
    pub(crate) drained_at: Option<u64>,
    pub(crate) staged: usize,
}

impl DiscoveryStage {
    /// About 3.7 MiB of 920-byte records, more than one full shared-scope
    /// ring.
    pub(crate) const CAPACITY: usize = 4096;

    /// Moves up to `quantum` items from `next` into the FIFO without
    /// letting the FIFO exceed `shared_cap` — the shared 4,096-item
    /// allowance minus whatever the Engine already holds, computed by the
    /// caller. The cap is enforced here, structurally: no caller quantum
    /// can stage past it, and the outcome reports whether the allowance
    /// (rather than the quantum or an empty ring) stopped the move.
    pub(crate) fn stage(
        &mut self,
        quantum: usize,
        shared_cap: usize,
        mut next: impl FnMut() -> Option<events::DiscoveryItem>,
    ) -> DiscoveryStageOutcome {
        let mut staged = 0;
        while staged < quantum && self.items.len() < shared_cap.min(Self::CAPACITY) {
            let Some(item) = next() else {
                return DiscoveryStageOutcome {
                    staged,
                    capacity_blocked: false,
                };
            };
            self.items.push_back(item);
            staged += 1;
        }
        let capacity_blocked =
            staged < quantum && self.items.len() >= shared_cap.min(Self::CAPACITY);
        DiscoveryStageOutcome {
            staged,
            capacity_blocked,
        }
    }

    /// Whether the idle wait polls DISCOVERY beside EVENTS: only while
    /// the staged FIFO plus what the Engine still holds leaves room under
    /// the shared allowance. A snapshot per call: staging past the call
    /// flips the next decision, never the returned set.
    pub(crate) fn poll_discovery(staged_len: usize, engine_held: usize) -> bool {
        staged_len.saturating_add(engine_held) < Self::CAPACITY
    }

    pub(crate) fn pop(&mut self) -> Option<events::DiscoveryItem> {
        self.items.pop_front()
    }

    pub(crate) fn take(&mut self) -> Vec<events::DiscoveryItem> {
        self.items.drain(..).collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }
}

/// Both lazy Session routes create and wire the one retained consumer here.
pub(crate) fn ensure_pid_discovery_consumer_with<S: events::RecordSource>(
    consumer: &mut Option<events::DiscoveryDrain<S>>,
    tap: Option<&PidLifecycleTap>,
    create: impl FnOnce() -> Result<events::DiscoveryDrain<S>>,
) -> Result<bool> {
    let created = consumer.is_none();
    if created {
        let mut drain = create().inspect_err(|_| {
            if let Some(tap) = tap {
                tap.observe_failure();
            }
        })?;
        if let Some(tap) = tap {
            drain
                .attach_pid_lifecycle_tap(tap.clone())
                .map_err(|reason| anyhow!("PID lifecycle consumer: {reason:?}"))?;
        }
        *consumer = Some(drain);
    } else if let Some(tap) = tap {
        consumer
            .as_mut()
            .expect("checked consumer")
            .attach_pid_lifecycle_tap(tap.clone())
            .map_err(|reason| anyhow!("PID lifecycle consumer: {reason:?}"))?;
    }
    Ok(created)
}

pub(super) fn invalidate_pid_session(
    pairs: &mut pid_continuity::PairBook,
    tap: Option<&PidLifecycleTap>,
) {
    pairs.invalidate_all();
    if let Some(tap) = tap {
        tap.invalidate_terminal();
    }
}

/// The terminal collection's staged branch must refuse continuity before its
/// early return, just as the raw bounded poll does before touching the ring.
pub(crate) fn collect_staged_discovery_to_position<S: events::BoundedRecordSource>(
    staged: &mut DiscoveryStage,
    consumer: &mut events::DiscoveryDrain<S>,
    stop: usize,
    quantum: usize,
) -> Result<(Vec<p11scope_ebpf_common::DiscoveryRecord>, u64, bool, bool)> {
    consumer.invalidate_pid_lifecycle_terminal();
    let mut records = Vec::new();
    let mut malformed = 0u64;
    let mut left = quantum;
    while left > 0 {
        let Some(item) = staged.pop() else {
            break;
        };
        match item {
            events::DiscoveryItem::Record(record) => records.push(record),
            events::DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
        }
        left -= 1;
    }
    if left == 0 {
        return Ok((records, malformed, false, true));
    }
    let (post_q_record, backlog) =
        events::poll_discovery_to_position(consumer, stop, Some(left), |item| {
            match item {
                events::DiscoveryItem::Record(record) => records.push(record),
                events::DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
            }
            std::ops::ControlFlow::Continue(())
        })?;
    Ok((records, malformed, post_q_record, backlog))
}

pub(super) fn publish_tail_calls_with<S>(
    state: &mut S,
    worker_id: u32,
    mut write: impl FnMut(&mut S, u32) -> Result<()>,
    mut read: impl FnMut(&mut S, u32) -> Result<Option<u32>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> Result<()> {
    write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;
    let actual_worker = read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;
    if actual_worker != Some(worker_id) {
        bail!(
            "TAIL_CALLS worker exact readback id {actual_worker:?} differs from loaded program {worker_id}"
        );
    }
    let actual_retired = read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;
    if actual_retired.is_some() {
        bail!(
            "TAIL_CALLS retired template-second slot reads back {actual_retired:?}, must stay empty"
        );
    }
    freeze(state)
}

pub(super) fn publish_pair_calls_with<S>(
    state: &mut S,
    second_id: u32,
    mut write: impl FnMut(&mut S, u32) -> Result<()>,
    mut read: impl FnMut(&mut S, u32) -> Result<Option<u32>>,
    freeze: impl FnOnce(&mut S) -> Result<()>,
) -> Result<()> {
    write(state, PAIR_CALLS_SECOND_SLOT)?;
    let actual_second = read(state, PAIR_CALLS_SECOND_SLOT)?;
    if actual_second != Some(second_id) {
        bail!(
            "PAIR_CALLS template-second exact readback id {actual_second:?} differs from loaded program {second_id}"
        );
    }
    freeze(state)
}

pub(super) fn publish_and_freeze_tail_calls(ebpf: &mut Ebpf, enabled: bool) -> Result<()> {
    let (worker_fd, worker_id) = {
        let worker: &UProbe = ebpf
            .program("interface_list_worker")
            .context("program interface_list_worker missing from object")?
            .try_into()?;
        (worker.fd()?.try_clone()?, worker.info()?.id())
    };
    publish_tail_calls_with(
        ebpf,
        worker_id,
        |ebpf, slot| {
            let mut tails: ProgramArray<_> =
                ProgramArray::try_from(ebpf.map_mut(TAIL_POLICY_MAP).context("TAIL_CALLS map")?)?;
            tails.set(slot, &worker_fd, 0)?;
            Ok(())
        },
        |ebpf, slot| {
            let map = ebpf.map(TAIL_POLICY_MAP).context("TAIL_CALLS map")?;
            program_array_id(TAIL_POLICY_MAP, map, slot)
        },
        |ebpf| {
            let map = ebpf.map(TAIL_POLICY_MAP).context("TAIL_CALLS map")?;
            freeze_map(TAIL_POLICY_MAP, map)
        },
    )?;
    if !enabled {
        // The unsafe object under a safe policy still carries PAIR_CALLS:
        // prove it empty and freeze it so the never-attached pair
        // continuation cannot be armed later. Default and Inventory objects
        // have no such map (validate_policy_maps proved it absent).
        if let Some(map) = ebpf.map(PAIR_POLICY_MAP) {
            require_empty_pair_calls(map)?;
            freeze_map(PAIR_POLICY_MAP, map)?;
        }
        return Ok(());
    }
    let (second_fd, second_id) = {
        let second: &UProbe = ebpf
            .program("p11_entry_template_second")
            .context("program p11_entry_template_second missing from object")?
            .try_into()?;
        (second.fd()?.try_clone()?, second.info()?.id())
    };
    publish_pair_calls_with(
        ebpf,
        second_id,
        |ebpf, slot| {
            let mut pairs: ProgramArray<_> =
                ProgramArray::try_from(ebpf.map_mut(PAIR_POLICY_MAP).context("PAIR_CALLS map")?)?;
            pairs.set(slot, &second_fd, 0)?;
            Ok(())
        },
        |ebpf, slot| {
            let map = ebpf.map(PAIR_POLICY_MAP).context("PAIR_CALLS map")?;
            program_array_id(PAIR_POLICY_MAP, map, slot)
        },
        |ebpf| {
            let map = ebpf.map(PAIR_POLICY_MAP).context("PAIR_CALLS map")?;
            freeze_map(PAIR_POLICY_MAP, map)
        },
    )
}

impl Session {
    #[allow(dead_code)] // Staged for the Session-bound complete counter reader.
    pub(crate) const fn counter_collection_generation(&self) -> NonZeroU64 {
        self.counter_collection_generation
    }

    pub(super) fn semantic_descriptors(&self) -> Result<Vec<SlotSemantics>> {
        let descriptors: Array<_, SlotSemantics> =
            Array::try_from(self.ebpf.map("DESCRIPTORS").context("DESCRIPTORS map")?)?;
        descriptors
            .iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(anyhow::Error::from)
    }

    /// Cumulative EVENTS ring reserve failures (EVIDENCE_RING_LOSS,
    /// all CPUs): records the kernel dropped because the ring was
    /// full. The inventory lane polls this every commit; rises are
    /// disclosed, never silent.
    pub(crate) fn events_ring_loss(&self) -> Result<u64> {
        let evidence: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("EVIDENCE").context("EVIDENCE map")?)?;
        Ok(evidence
            .get(&EVIDENCE_RING_LOSS, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    }

    /// One length-stash counter (all CPUs): a single native map
    /// lookup. The machine charges and deadline-checks each lookup
    /// separately; the plain path reads both back to back.
    pub(super) fn length_stash_counter(&self, index: &u32) -> Result<u64> {
        let evidence: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("EVIDENCE").context("EVIDENCE map")?)?;
        Ok(evidence
            .get(index, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add))
    }

    /// Cumulative `EVIDENCE_START` insert failures (all CPUs): the
    /// stash map was full, so the call runs without retention.
    pub(crate) fn length_stash_insert_failures(&self) -> Result<u64> {
        self.length_stash_counter(&EVIDENCE_LENGTH_INSERT_FAILURES)
    }

    /// Cumulative stash mismatches (all CPUs): the return's START
    /// stamp disagreed with the retained row; deleted and counted,
    /// never a guessed length.
    pub(crate) fn length_stash_mismatches(&self) -> Result<u64> {
        self.length_stash_counter(&EVIDENCE_LENGTH_STASH_MISMATCHES)
    }

    /// Cumulative length-stash losses (all CPUs): `EVIDENCE_START`
    /// insert failures (the stash map was full, so the call runs
    /// without retention) and stash mismatches (the return's START
    /// stamp disagreed with the retained row; deleted and counted,
    /// never a guessed length). The inventory lane polls these
    /// beside the ring loss; rises are disclosed, never silent.
    pub(crate) fn length_stash_loss(&self) -> Result<(u64, u64)> {
        Ok((
            self.length_stash_insert_failures()?,
            self.length_stash_mismatches()?,
        ))
    }

    /// The live fault/sticky generation cells (INSTANCE_GEN fault,
    /// sticky), for the stuck-transaction diagnostic only: sticky
    /// names a host-wide fork-marking failure, fault counts BPF plus
    /// userspace raises. Test-visible; production behavior never
    /// reads it.
    #[cfg(test)]
    pub(crate) fn instance_fault_cells_for_test(&self) -> Result<(u64, u64)> {
        let maps = self.instance_maps();
        Ok((maps.fault()?, maps.sticky()?))
    }

    pub(crate) fn counter_snapshot(&self) -> Result<CounterSnapshot> {
        let counters: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("COUNTERS").context("COUNTERS map")?)?;
        let read = |index| -> Result<u64> {
            Ok(counters
                .get(&index, 0)?
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        };
        let evidence: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("EVIDENCE").context("EVIDENCE map")?)?;
        let abi_refusals = evidence
            .get(&EVIDENCE_ABI_REFUSALS, 0)?
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add);
        counter_snapshot_with(read, abi_refusals)
    }

    /// Per-ring submitted totals from the `PRODUCED` map: the kernel
    /// half of the ring cross-check. Read beside [`Self::counter_snapshot`];
    /// a missing or malformed map errors like every other control read.
    pub(crate) fn produced_snapshot(&self) -> Result<ProducedSnapshot> {
        let produced: PerCpuArray<_, u64> =
            PerCpuArray::try_from(self.ebpf.map("PRODUCED").context("PRODUCED map")?)?;
        produced_snapshot_with(|index| {
            Ok(produced
                .get(&index, 0)?
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add))
        })
    }

    /// One gate-1 `Array` cell, when this build carries the gate and the
    /// loaded object carries the map. A gate-0 session binds nothing; a
    /// malformed map errors like every other control read.
    pub(super) fn gate_cell<T: aya::Pod>(&self, name: &str) -> Result<Option<T>> {
        if !LOADER_GATE_BUILD {
            return Ok(None);
        }
        let Some(map) = self.ebpf.map(name) else {
            return Ok(None);
        };
        let cell: Array<_, T> = Array::try_from(map).with_context(|| format!("{name} gate map"))?;
        Ok(Some(
            cell.get(&0, 0)
                .with_context(|| format!("{name} gate cell"))?,
        ))
    }

    /// The loader-gate control cell for the snapshot read path. Unpublished
    /// (zero) cells read back as real zero bytes; the snapshot mapping
    /// refuses them honestly.
    pub(crate) fn loader_gate_control(&self) -> Result<Option<LoaderGateControl>> {
        self.gate_cell("LOADER_GATE_CTL")
    }

    /// The published bank-select word for the snapshot read path.
    pub(crate) fn image_bank_select(&self) -> Result<Option<ImageBankSelect>> {
        self.gate_cell("IMAGE_BANK_SELECT")
    }

    /// The bank-B control cell for the snapshot read path. Unpublished
    /// until bank-B preparation lands.
    pub(crate) fn bank_b_control(&self) -> Result<Option<ImageIdentityControl>> {
        self.gate_cell("COOKIE_CTL_B")
    }

    /// The gate rows map for the native acknowledgement: the acknowledgement
    /// wiring arms per-row reuse through it. Borrowed from the session;
    /// `None` wherever the gate is not built in.
    #[allow(dead_code)] // staged: the acknowledgement wiring is the first caller
    pub(crate) fn loader_gate_rows(&self) -> Option<&Map> {
        if !LOADER_GATE_BUILD {
            return None;
        }
        self.ebpf.map("LOADER_GATE")
    }

    pub(crate) fn physical_gap_summary(&self) -> PhysicalGapSummary {
        global_retirement::merge_summaries(
            self.pid_pairs.gap_summary(),
            self.global_retirements.summary(),
        )
    }

    /// Snapshot the PID-scope exec witness for K0 selected detail:
    /// the broad tap's lifecycle facts, `None` when this session
    /// watches no single original, `Err` when the witness failed.
    /// Read-only; the DISCOVERY drains keep feeding the tap.
    pub(crate) fn pid_lifecycle_facts(
        &self,
    ) -> Result<Option<LifecycleFacts>, PidContinuityRefusal> {
        self.pid_lifecycle
            .as_ref()
            .map(|tap| tap.facts())
            .transpose()
    }

    /// Attach points that failed — reported as an evidence gap, never
    /// silently treated as zero calls.
    pub fn attach_failures(&self) -> &[(u32, String)] {
        &self.attach_failures
    }

    /// Slots the latest `attach_targets` call left unfinished by fd
    /// exhaustion: the engine withholds these for a next-tick retry.
    pub(crate) fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        self.attach_exhausted.clone()
    }

    /// Detach failures remain available after the terminal best-effort drain.
    pub fn detach_failures(&self) -> &[String] {
        &self.detach_failures
    }

    /// Exact metadata retained by the current owned static attachment, never
    /// reconstructed from a pathname or caller-supplied offset.
    pub(crate) fn instance_endpoint(&self, slot: u32) -> Option<crate::semantic_capture::Endpoint> {
        let target = self.retained_static.get(&slot)?;
        let watched = self.instance.watched(target.slot.object)?;
        Some(crate::semantic_capture::Endpoint {
            object: target.slot.object,
            file_slot: watched.file_slot,
            offset: target.slot.file_offset,
        })
    }

    /// Retained current attachment and exact descriptor readback, obtained
    /// by the Session itself. No caller-supplied positive attachment facts.
    pub(crate) fn semantic_receipt_target(
        &self,
        slot: u32,
    ) -> std::result::Result<
        crate::discovery::identity::RetainedInventoryTarget,
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let len = self.semantic_receipt_readback_len();
        if self.semantic_receipt_readback_stride(0, len, None)? != len {
            return Err(Refusal::Attachment);
        }
        let mut walk = crate::semantic_capture::SidesWalk::default();
        if self.semantic_receipt_sides_stride(slot, &mut walk, usize::MAX)
            != crate::semantic_capture::SidesStep::Found
        {
            return Err(Refusal::Attachment);
        }
        self.semantic_receipt_target_tail(slot)
    }

    /// Descriptor entries one complete receipt readback compares.
    pub(crate) fn semantic_receipt_readback_len(&self) -> u32 {
        p11scope_ebpf_common::MAX_DESCRIPTORS
    }

    /// One stride of the receipt's DESCRIPTORS readback: one map lookup
    /// per entry in `start..start + len`, each compared with the
    /// canonical table and none started at or after `deadline`. The
    /// entries compared; a complete readback is the strides over
    /// `0..semantic_receipt_readback_len()`.
    pub(crate) fn semantic_receipt_readback_stride(
        &self,
        start: u32,
        len: u32,
        deadline: Option<std::time::Instant>,
    ) -> std::result::Result<u32, crate::semantic_capture::CurrentReceiptRefusal> {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let map = self.ebpf.map("DESCRIPTORS").ok_or(Refusal::Attachment)?;
        let descriptors: Array<_, SlotSemantics> =
            Array::try_from(map).map_err(|_| Refusal::Attachment)?;
        semantic_receipt_readback_range(
            self.policy,
            descriptors.len() as usize,
            start,
            len,
            || deadline.is_none_or(|d| image_query::deadline_open_at(std::time::Instant::now(), d)),
            |index| descriptors.get(&index, 0).map_err(|_| Refusal::Attachment),
        )
    }

    /// One stride of the receipt's static-side walk for `slot`: visits
    /// at most `units` links and member slots from `walk`, noting the
    /// entry and return sides found. `Found` once both are seen,
    /// `Missing` when the registry ends first, `More` when the stride
    /// ran out. The position means something only under the
    /// [`Self::attachment_revision`] it was taken under.
    pub(crate) fn semantic_receipt_sides_stride(
        &self,
        slot: u32,
        walk: &mut crate::semantic_capture::SidesWalk,
        units: usize,
    ) -> crate::semantic_capture::SidesStep {
        static_sides_stride_from(&self.links, slot, walk, units)
    }

    /// The receipt's final retained-target check after a complete
    /// readback and side walk: the retained static entry, its watched
    /// object and one file-identity check.
    pub(crate) fn semantic_receipt_target_tail(
        &self,
        slot: u32,
    ) -> std::result::Result<
        crate::discovery::identity::RetainedInventoryTarget,
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let retained = self.retained_static.get(&slot).ok_or(Refusal::Attachment)?;
        if retained.slot.index != slot {
            return Err(Refusal::Attachment);
        }
        let watched = self
            .instance
            .watched(retained.slot.object)
            .ok_or(Refusal::Attachment)?;
        let target = watched.retained_target();
        if target.check_unchanged() != Ok(true) {
            return Err(Refusal::Attachment);
        }
        Ok(target)
    }

    /// Read current identity and complete epochs under the original custody;
    /// these are I/O results, not a constructor for registration authority.
    pub(crate) fn semantic_receipt_state(
        &mut self,
        pin: &crate::process::PidPin,
        image: p11scope_ebpf_common::ImageIdentity,
        endpoint: crate::semantic_capture::Endpoint,
        slot: u32,
        deadline: std::time::Instant,
    ) -> std::result::Result<
        (
            p11scope_ebpf_common::ImageIdentity,
            image_query::CompleteEpochs,
            crate::discovery::identity::RetainedInventoryTarget,
        ),
        crate::semantic_capture::CurrentReceiptRefusal,
    > {
        use crate::semantic_capture::CurrentReceiptRefusal as Refusal;
        let budget = || {
            if image_query::deadline_open_at(std::time::Instant::now(), deadline) {
                Ok(())
            } else {
                Err(Refusal::Deadline)
            }
        };
        budget()?;
        if self.instance_endpoint(slot) != Some(endpoint) {
            return Err(Refusal::Attachment);
        }
        let target = self.semantic_receipt_target(slot)?;
        let window = image_query::receipt_window(capture::ReadWindow::new(16_384, deadline))?;
        // before-query raised discarded: it predates both epoch reads
        // below, and is reflected in the fault cell they seal.
        let before = self
            .query_images(&[pin], window)
            .map_err(semantic_receipt_query_refusal)?;
        let before_image = image_query::receipt_before_image(&before, image.task_cookie)?;
        budget()?;
        let pidfd = image_query::receipt_pidfd(pin.pidfd())?;
        let first = image_query::receipt_epoch_read(
            self.instance_maps()
                .complete_epochs(pidfd, endpoint.file_slot),
        )?;
        budget()?;
        let second = image_query::receipt_epoch_read(
            self.instance_maps()
                .complete_epochs(pidfd, endpoint.file_slot),
        )?;
        let (after_image, after_raised) = image_query::receipt_after_image(
            self.query_images_raised(&[pin], window)
                .map_err(semantic_receipt_query_refusal)?,
            image.task_cookie,
        )
        .map_err(|_| Refusal::Epoch)?;
        budget()?;
        let current_target = self.semantic_receipt_target(slot)?;
        if self.instance_endpoint(slot) != Some(endpoint)
            || !Arc::ptr_eq(
                &target.retirement_lease(),
                &current_target.retirement_lease(),
            )
            || target.check_unchanged() != Ok(true)
        {
            return Err(Refusal::Attachment);
        }
        if image_query::receipt_is_stale(&first, &second, before_image, after_image, after_raised) {
            return Err(Refusal::Epoch);
        }
        Ok((after_image, second, current_target))
    }

    /// Approved mechanism ids the `MECH_SHAPE` publication could not fit;
    /// the official-first subset published instead (ruling JK-22a). Zero
    /// unless the approval union exceeded the map.
    pub(crate) fn unpublished_mechanisms(&self) -> u64 {
        self.unpublished_mechanisms
    }
}
