//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/snapshot.rs

use super::*;
use crate::attach::bpf_sys::BPF_F_RDONLY_PROG;
use crate::bpf_maps::map_key;
use crate::bpf_maps::{Shape, Variant};

/// An object table frozen against one attested receipt: the published rows,
/// the consumed receipt and per-required-slot eligibility plus retained ABI.
/// Inactive in slice A: no production path builds this yet.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C admit markers from this.
pub(crate) struct FrozenObjectTable<S> {
    pub(in crate::attach) descriptors: FrozenObjectDescriptors<S>,
    pub(in crate::attach) attached: AttachedSemanticSet,
    pub(in crate::attach) slots: BTreeMap<u32, (ObjectSlotEligibility, ElfAbi)>,
}

#[cfg_attr(not(test), allow(dead_code))] // Slice B/C admit markers from this.
impl<S> FrozenObjectTable<S> {
    /// Revalidate the receipt against fresh facts, then serve the stored
    /// eligibility: the frozen cookie plus retained ABI, or the recorded
    /// refusal. Slots outside the frozen binding refuse.
    pub(in crate::attach) fn eligible_slot_with(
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

pub(in crate::attach) fn standard_async_catalog() -> Result<BTreeMap<FunctionNameKey, u32>> {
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
pub(in crate::attach) fn object_descriptor_row_bytes(row: &ObjectDescriptorWire) -> [u8; 16] {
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
pub(in crate::attach) fn publish_object_custody_maps(ebpf: &mut Ebpf) -> Result<()> {
    let expected = publish_object_descriptors();
    let mut table: Array<_, [u8; 16]> = Array::try_from(
        ebpf.map_mut(map_key!("OBJECT_DESCRIPTORS"))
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
    let zero: Array<_, [u8; 432]> = Array::try_from(
        ebpf.map(map_key!("OBJECT_ZERO"))
            .context("OBJECT_ZERO map")?,
    )?;
    let template: [u8; 432] = zero.get(&0, 0).context("reading OBJECT_ZERO row 0")?;
    if template != [0u8; 432] {
        bail!("OBJECT_ZERO row 0 is not clean");
    }
    let map = Shape::from(crate::bpf_maps::call_starts::start::map(ebpf).context("START map")?);
    if map.variant() != Variant::HashMap {
        bail!("unexpected START map variant");
    }
    let start_max = map.metadata("START")?.max_entries;
    let map = crate::bpf_maps::call_starts::object_start::map(ebpf).context("OBJECT_START map")?;
    let map = Shape::from(map);
    if map.variant() != Variant::HashMap {
        bail!("unexpected OBJECT_START map variant");
    }
    validate_shape(
        "OBJECT_START",
        map,
        map_metadata(MapType::Hash, 16, 432, start_max, 0),
    )?;
    Ok(())
}

pub(in crate::attach) fn publish_descriptors<S>(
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

pub(in crate::attach) type ObjectRows = [ObjectDescriptorWire; MAX_DESCRIPTORS as usize];

pub(in crate::attach) type ObjectResult<T> =
    std::result::Result<T, crate::inventory_semantics::SemanticRefusal>;

/// Verified frozen object descriptor rows. Ordinary consumers may validate the
/// producer's full record before discarding its tail; only start_attested places
/// a table in Session::object_decode for the semantic admission lane.
pub(crate) struct ObjectDecodeTable {
    pub(in crate::attach) rows: Arc<ObjectRows>,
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
pub(in crate::attach) fn freeze_object_decode_table(ebpf: &Ebpf) -> Result<ObjectDecodeTable> {
    use p11scope_ebpf_common::object_wire::publish_object_descriptors;
    let expected = publish_object_descriptors();
    let table: Array<_, [u8; 16]> = Array::try_from(
        ebpf.map(map_key!("OBJECT_DESCRIPTORS"))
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
pub(in crate::attach) struct SemanticAttachmentReadback<'a> {
    pub(in crate::attach) domain: capture::NativeDomainId,
    pub(in crate::attach) policy: CapturePolicy,
    pub(in crate::attach) descriptors: Result<Vec<SlotSemantics>>,
    pub(in crate::attach) retained: &'a BTreeMap<u32, RetainedStaticTarget>,
    pub(in crate::attach) owned_sides: &'a BTreeSet<StaticEndpoint>,
}

/// Object rows published, read back and frozen on one state for one domain.
/// Inactive in slice A: no production map exists yet.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
pub(in crate::attach) struct FrozenObjectDescriptors<S> {
    pub(in crate::attach) state: S,
    pub(in crate::attach) domain: capture::NativeDomainId,
    pub(in crate::attach) rows: ObjectRows,
}

/// Publish the canonical 105 rows in order, require an exact readback,
/// freeze the same resource, then require an exact post-freeze readback.
/// Any I/O failure or inexact table refuses; only a proven table freezes.
#[cfg_attr(not(test), allow(dead_code))] // Slice B/C call the freeze path.
pub(in crate::attach) fn publish_and_freeze_object_descriptors_with<S>(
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

pub(in crate::attach) fn publish_async_catalog(ebpf: &mut Ebpf) -> Result<()> {
    let expected = standard_async_catalog()?;
    let mut functions: HashMap<_, FunctionNameKey, u32> = HashMap::try_from(
        ebpf.map_mut(map_key!("ASYNC_FUNCTIONS"))
            .context("ASYNC_FUNCTIONS map")?,
    )?;
    for (&key, &id) in &expected {
        functions.insert(key, id, 0)?;
    }
    let functions: HashMap<_, FunctionNameKey, u32> = HashMap::try_from(
        ebpf.map(map_key!("ASYNC_FUNCTIONS"))
            .context("ASYNC_FUNCTIONS map")?,
    )?;
    let actual = functions.iter().collect::<Result<BTreeMap<_, _>, _>>()?;
    if actual != expected {
        bail!("ASYNC_FUNCTIONS exact readback differs from the standard catalog");
    }
    Ok(())
}

pub(in crate::attach) fn publish_attribute_catalog(ebpf: &mut Ebpf, enabled: bool) -> Result<()> {
    let Some(_) = ebpf.map(map_key!("ATTR_BOOL_BITS")) else {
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
        ebpf.map_mut(map_key!("ATTR_BOOL_BITS"))
            .context("ATTR_BOOL_BITS map")?,
    )?;
    for (&attribute, &mask) in &expected {
        bits.insert(attribute, mask, 0)?;
    }
    let bits: HashMap<_, u32, u32> = HashMap::try_from(
        ebpf.map(map_key!("ATTR_BOOL_BITS"))
            .context("ATTR_BOOL_BITS map")?,
    )?;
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
pub(in crate::attach) fn defers_freeze_until_loaded(name: &str, meta: &ExactMapMetadata) -> bool {
    name == TAIL_POLICY_MAP
        || name == PAIR_POLICY_MAP
        || (matches!(meta.map_type, MapType::Array)
            && meta.flags & BPF_F_RDONLY_PROG != 0
            && meta.max_entries != 1)
}

pub(in crate::attach) fn freeze_published_maps(ebpf: &Ebpf) -> Result<()> {
    for (name, meta) in BASE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) {
            continue;
        }
        let map = ebpf.shape(name).with_context(|| format!("{name} map"))?;
        if name == STACK_GUARD_MAP {
            require_empty_stack_guard(ebpf)?;
        }
        freeze_map(name, map)?;
    }
    for (name, meta) in FEATURE_POLICY_MAPS {
        if defers_freeze_until_loaded(name, &meta) {
            continue;
        }
        if let Some(map) = ebpf.shape(name) {
            freeze_map(name, map)?;
        }
    }
    Ok(())
}
