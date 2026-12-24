//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Reachable under `inventory --key-operations`: the opt-in lane threads a
//! real `JournalSpec` through the attested Session start; all other factories
//! pass `None` and stay ordinary. Remaining staged row: R4 deferred custody in
//! the internal staged-registry plan.
//! Production journal-object selection, load contract and class fill.
//!
//! The production journal object is a Detailed object whose entry/return
//! roots are replaced by the journal pair (`p11_entry_journal` /
//! `p11_return_journal`) plus the four journal maps. FULL, wide and P0
//! builds carry it by default (`P11SCOPE_JOURNAL=0`, SMALL and unsafe
//! builds omit it); only `inventory --key-operations` loads it. The
//! wide journal object carries the wide Detailed geometry (2,112
//! slots), matching the host's Detailed planning. It carries both
//! marker writers (READY exec birth and DIRTY gap), active only after
//! closure in an opted-in session. The private proof ELF is never selected
//! or embedded here. `journal_linked` is derived from the actually loaded
//! programs: only a session whose loaded object carries both journal roots
//! seals and drains linked.

use super::instance::{COPY_VMA_RET_PROGRAM, EXEC_RELEASE_MMAP_PROGRAM, INSTANCE_PROGRAMS};
use super::selected_detailed::PROGRAMS as SELECTED_DETAILED_PROGRAMS;
use super::{
    DEFAULT_PROGRAMS, EmbeddedFlavor, ExactMapMetadata, map_metadata, validate_policy_map,
};
use crate::attach::bpf_sys::BPF_F_RDONLY_PROG;
use crate::bpf_maps::Ebpf;
use crate::semantics_objects::journal::{EndpointClass, endpoint_class};
use anyhow::{Context as _, Result, anyhow, bail};
use aya::maps::MapType;
use p11scope_ebpf_common::MAX_DESCRIPTORS;
use std::collections::BTreeSet;

/// The journal entry/return pair replacing the ordinary roots.
pub(crate) const PROGRAMS: [&str; 2] = ["p11_entry_journal", "p11_return_journal"];

/// The journal length pair (v0.8.0 keymeta Task 2, spec §8.6): the same
/// journal BEGIN/END protocol as [`PROGRAMS`], plus the length adapters
/// and the 648 END+length form. Loaded and linked only with
/// `--key-sizes`; the P0 journal flavor omits them.
pub(crate) const LENGTH_PROGRAMS: [&str; 2] =
    ["p11_entry_journal_length", "p11_return_journal_length"];

/// The ordinary roots a journal object must not carry.
const ORDINARY_PAIR: [&str; 2] = ["p11_entry", "p11_return"];

/// Exact metadata of the four journal maps. Shapes match the link-contract
/// pins; `JOURNAL_CLASSES` is userspace-filled before its deferred freeze.
const JOURNAL_MAPS: [(&str, ExactMapMetadata); 4] = [
    (
        "JOURNAL_START",
        map_metadata(MapType::Hash, 16, 24, 16_384, 0),
    ),
    ("JOURNAL_CTL", map_metadata(MapType::Array, 4, 24, 1, 0)),
    (
        crate::bpf_maps::instance::journal_marker::LABEL,
        map_metadata(MapType::Array, 4, 16, 1, 0),
    ),
    (
        "JOURNAL_CLASSES",
        map_metadata(MapType::Array, 4, 4, MAX_DESCRIPTORS, BPF_F_RDONLY_PROG),
    ),
];

/// Whether one canonical descriptor names a length endpoint: a nonzero
/// in-range descriptor with an S-cell or V-scalar position, or a relay
/// outer (`length_endpoint_kind`). Count-only zero, out-of-range,
/// unlisted and info descriptors take the base pair.
pub(crate) fn is_length_endpoint(descriptor: u32) -> bool {
    if descriptor == 0 || descriptor >= MAX_DESCRIPTORS {
        return false;
    }
    p11scope_ebpf_common::evidence_table::length_endpoint_kind(descriptor).is_some()
}

/// Whether one slot links the length pair: its canonical descriptor
/// names a length endpoint AND every name at the slot agrees on the
/// canonical row's length shape. A conflicting or indeterminate
/// shape keeps the base pair with length unavailable; a
/// descriptor/names skew keeps the base pair fail-closed.
pub(crate) fn slot_takes_length_pair(descriptor: u32, names: &[String]) -> bool {
    if !is_length_endpoint(descriptor) {
        return false;
    }
    let Some(agreed) = crate::kinds::length_agreement(names) else {
        return false;
    };
    crate::kinds::length_shape_for_ordinal(descriptor - 1) == Some(agreed)
}

/// The journal entry program for one slot: the length entry only
/// when the slot takes the length pair (canonical descriptor plus
/// name agreement) with the flag on, else the base entry. Info
/// endpoints, count-only zero and out-of-range descriptors always
/// take the base entry (the info pair lives in the inventory
/// object).
pub(crate) fn journal_entry_program_for_names(
    descriptor: u32,
    names: &[String],
    key_sizes: bool,
) -> &'static str {
    if key_sizes && slot_takes_length_pair(descriptor, names) {
        LENGTH_PROGRAMS[0]
    } else {
        PROGRAMS[0]
    }
}

/// The journal return program for one entry program: length returns
/// serve length entries, base returns serve base entries. Entry and
/// return always pair; anything else is refused by
/// [`validate_journal_group_pair`], never mixed.
pub(crate) fn journal_return_program(entry_program: &str) -> &'static str {
    if entry_program == LENGTH_PROGRAMS[0] {
        LENGTH_PROGRAMS[1]
    } else {
        PROGRAMS[1]
    }
}

/// Refuse a mixed journal group pair loudly: entry and return always
/// pair, and a mixed plan would strand the stash (a planner bug).
pub(crate) fn validate_journal_group_pair(entry_program: &str, return_program: &str) -> Result<()> {
    let paired = (entry_program == PROGRAMS[0] && return_program == PROGRAMS[1])
        || (entry_program == LENGTH_PROGRAMS[0] && return_program == LENGTH_PROGRAMS[1]);
    if paired {
        Ok(())
    } else {
        bail!(
            "mixed journal group pair: entry {entry_program} with return {return_program} \
             (entry and return always pair; a mixed plan would strand the length stash)"
        )
    }
}

/// The `EVIDENCE_START` reservation for the flag: the full 16384-row
/// stash with the flag on, exactly one row with the flag off (the
/// loader overrides `max_entries` to 1, so the off-state reservation
/// is one row).
pub(crate) const fn evidence_start_entries(key_sizes: bool) -> u32 {
    if key_sizes { 16_384 } else { 1 }
}

/// Exact metadata of the `EVIDENCE_START` stash map for the flag:
/// Hash of 16-byte keys to 32-byte rows, with the flag-dependent
/// reservation above. The ELF always carries 16384 (journal builds
/// never take small-state-maps); the loader overrides to 1 with the
/// flag off.
fn evidence_start_map_metadata(key_sizes: bool) -> ExactMapMetadata {
    map_metadata(MapType::Hash, 16, 32, evidence_start_entries(key_sizes), 0)
}

/// Production journal capture request. The Session start chain resolves one
/// through [`JournalSpec::prepare`] before anything loads.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalSpec {
    /// Whether `--key-sizes` length capture rides this session: the
    /// length programs load and link at length endpoints, and the
    /// stash reserves fully. Object selection is flag-independent
    /// (one journal object); the flag selects programs, maps and
    /// routing at load/attach time.
    pub(crate) key_sizes: bool,
}

impl JournalSpec {
    /// Resolve the embedded production object. Builds that omit it refuse
    /// with the finite build reason before any load, parse or fill.
    /// Object selection is flag-independent (one journal object); the
    /// flag rides the preparation to load/attach time.
    pub(crate) fn prepare(&self) -> Result<JournalPreparation<'static>> {
        check_journal_build(
            env!("P11SCOPE_JOURNAL_ENABLED"),
            env!("P11SCOPE_JOURNAL_OUTPUTS"),
        )
        .map_err(anyhow::Error::msg)?;
        Ok(JournalPreparation {
            object: journal_object(),
            key_sizes: self.key_sizes,
        })
    }
}

/// Resolved production journal object bytes for one Session preparation.
#[derive(Debug)]
pub(crate) struct JournalPreparation<'a> {
    pub(crate) object: &'a [u8],
    /// Whether `--key-sizes` length capture rides this preparation.
    pub(crate) key_sizes: bool,
}

/// The embedded production journal object. Omitted builds carry an empty
/// static and refuse through [`check_journal_build`] before any use.
pub(crate) fn journal_object() -> &'static [u8] {
    crate::EBPF_JOURNAL_OBJECT
}

/// Deterministic build gate, checked before any journal parse or load:
/// builds that omit the production object refuse every preparation with
/// `journal-pair-unavailable-in-build`. Reads only the emitted pair.
pub(crate) fn check_journal_build(enabled: &str, outputs: &str) -> Result<(), String> {
    if enabled != "1" {
        return Err(
            "journal-pair-unavailable-in-build: this build omits the production journal object"
                .into(),
        );
    }
    if outputs.is_empty() {
        return Err(
            "journal-pair-unavailable-in-build: production journal outputs were not emitted".into(),
        );
    }
    Ok(())
}

/// Flavor of the production journal object, from its bytes: parse, then
/// [`journal_flavor_from_parsed`]. Unparseable bytes refuse with the pair
/// named. The journal object never carries stub or unsafe-decoder markers.
pub(crate) fn checked_journal_flavor(object: &[u8]) -> Result<EmbeddedFlavor> {
    let parsed = aya_obj::Object::parse(object).map_err(|error| {
        anyhow!(
            "cannot determine journal BPF object flavor: {error:#} (stale or mismatched embedded object; rebuild p11scope from a clean target directory)"
        )
    })?;
    journal_flavor_from_parsed(&parsed)
}

/// The parsed-object mapping: the journal pair must be present and named
/// when missing, the ordinary pair must be absent, and the journal maps
/// must carry their exact shapes (the four base maps plus the
/// `EVIDENCE_START` stash at its ELF reservation). The length pair is
/// flavor-dependent (FULL carries it, P0 omits it) and is checked at
/// load, not here: the load plan requests it only with the flag, and
/// the loaded inventory accepts exactly one frozen shape.
pub(crate) fn journal_flavor_from_parsed(parsed: &aya_obj::Object) -> Result<EmbeddedFlavor> {
    let missing: Vec<&str> = PROGRAMS
        .iter()
        .copied()
        .filter(|name| !parsed.programs.contains_key(*name))
        .collect();
    if !missing.is_empty() {
        bail!(
            "journal BPF object flavor mismatch: missing journal roots {} (expected the production journal pair)",
            missing.join(", ")
        );
    }
    let present: Vec<&str> = ORDINARY_PAIR
        .iter()
        .copied()
        .filter(|name| parsed.programs.contains_key(*name))
        .collect();
    if !present.is_empty() {
        bail!(
            "journal BPF object flavor mismatch: ordinary roots {} present in a journal object (stale or mismatched embedded object)",
            present.join(", ")
        );
    }
    for (name, expected) in JOURNAL_MAPS {
        check_journal_map_shape(parsed, name, &expected)?;
    }
    // The ELF always carries the full stash reservation (journal builds
    // never take small-state-maps); the loader overrides to one row
    // with the flag off.
    check_journal_map_shape(parsed, "EVIDENCE_START", &evidence_start_map_metadata(true))?;
    Ok(EmbeddedFlavor {
        stubbed: false,
        unsafe_present: false,
    })
}

/// One exact map-shape check behind [`journal_flavor_from_parsed`].
fn check_journal_map_shape(
    parsed: &aya_obj::Object,
    name: &str,
    expected: &ExactMapMetadata,
) -> Result<()> {
    let Some(map) = parsed.maps.get(name) else {
        bail!("journal BPF object map mismatch: {name} missing from the production journal object");
    };
    let actual = (
        map.map_type(),
        map.key_size(),
        map.value_size(),
        map.max_entries(),
        map.map_flags(),
    );
    let expected = metadata_tuple(expected);
    if actual != expected {
        bail!(
            "journal BPF object map mismatch: {name} metadata {actual:?} differs from exact expected {expected:?}"
        );
    }
    Ok(())
}

/// Raw shape tuple behind [`JOURNAL_MAPS`], so the parsed-bytes rule and the
/// loaded-map validation share one shape source.
fn metadata_tuple(meta: &ExactMapMetadata) -> (u32, u32, u32, u32, u32) {
    let map_type = match meta.map_type {
        MapType::Array => 2,
        MapType::Hash => 1,
        other => unreachable!("journal map metadata uses unexpected map type {other:?}"),
    };
    (
        map_type,
        meta.key_size,
        meta.value_size,
        meta.max_entries,
        meta.flags,
    )
}

/// Programs a journal object loads: ordinary Detailed with the entry/return
/// pair swapped for the journal pair. The journal build refuses unsafe
/// decoders, so there is no unsafe variant.
pub(crate) fn journal_expected_programs() -> BTreeSet<&'static str> {
    DEFAULT_PROGRAMS
        .into_iter()
        .filter(|name| !ORDINARY_PAIR.contains(name))
        .chain(PROGRAMS)
        .collect()
}

/// Programs a journal session verifies and loads (spec §8.6): the base
/// set, plus the length pair only with `--key-sizes`. Aya verifies each
/// program at its own load, so with the flag off the length code is
/// never even verified. The P0 journal flavor omits the length
/// programs; requesting them there fails loudly at load.
pub(crate) fn journal_load_programs(key_sizes: bool) -> BTreeSet<&'static str> {
    let mut programs = journal_expected_programs();
    if key_sizes {
        programs.extend(LENGTH_PROGRAMS);
    }
    programs
}

/// The two frozen journal inventory shapes: the base set (P0 object)
/// and the base set plus the length pair (FULL object). A partial
/// length pair (one root present) matches neither.
pub(crate) fn journal_inventory_shapes() -> (BTreeSet<&'static str>, BTreeSet<&'static str>) {
    let mut base = journal_expected_programs();
    base.extend(INSTANCE_PROGRAMS.iter().map(|(program, _)| *program));
    base.insert(COPY_VMA_RET_PROGRAM);
    base.insert(EXEC_RELEASE_MMAP_PROGRAM);
    base.insert("p11_image_query");
    base.extend(SELECTED_DETAILED_PROGRAMS);
    let mut full = base.clone();
    full.extend(LENGTH_PROGRAMS);
    (base, full)
}

/// Exact program inventory of a loaded journal object: the swapped pair plus
/// every retained ordinary program. Mirrors the Detailed inventory contract.
/// Accepts exactly one of the two frozen shapes from
/// [`journal_inventory_shapes`].
pub(crate) fn validate_journal_inventory(ebpf: &Ebpf) -> Result<()> {
    let (base, full) = journal_inventory_shapes();
    let actual: BTreeSet<_> = ebpf.programs().map(|(name, _)| name).collect();
    if actual != base && actual != full {
        bail!("eBPF program inventory {actual:?} differs from {base:?} and {full:?}");
    }
    Ok(())
}

/// Exact metadata of the journal maps in a loaded object: the four base
/// maps plus the `EVIDENCE_START` stash with its flag-dependent
/// reservation (full with the flag on, one row with it off).
pub(crate) fn validate_journal_maps(ebpf: &Ebpf, key_sizes: bool) -> Result<()> {
    for (name, expected) in JOURNAL_MAPS {
        validate_policy_map(ebpf, name, expected)?;
    }
    validate_policy_map(
        ebpf,
        "EVIDENCE_START",
        evidence_start_map_metadata(key_sizes),
    )?;
    Ok(())
}

/// Read the journal object's marker control row back as zero and
/// freeze it before any link, matching the Detailed path: a spent or
/// latched row, a missing row, or an unreadable row refuses the
/// session instead of starting. The journal object always carries
/// the map, so presence is required unconditionally.
pub(crate) fn prepare_journal_marker_control(ebpf: &Ebpf) -> Result<()> {
    const NAME: &str = crate::bpf_maps::instance::journal_marker::LABEL;
    let map = crate::bpf_maps::instance::journal_marker::map(ebpf);
    let Some(map) = map else {
        return journal_marker_control_verdict(false, None);
    };
    let shape = super::policy_shape(NAME, map)?;
    super::validate_shape(
        NAME,
        shape,
        super::map_metadata(MapType::Array, 4, 16, 1, 0),
    )?;
    let control: aya::maps::Array<
        &aya::maps::MapData,
        p11scope_ebpf_common::JournalAdmissionControl,
    > = aya::maps::Array::try_from(map)?;
    let readback = control
        .get(&0, 0)
        .with_context(|| format!("reading {NAME} control row"))?;
    journal_marker_control_verdict(true, Some(readback))?;
    super::freeze_map(NAME, map)
}

/// Pure control-row verdict behind [`prepare_journal_marker_control`]:
/// the journal session requires the map, and an enabled map needs
/// zero readback before freezing.
fn journal_marker_control_verdict(
    present: bool,
    readback: Option<p11scope_ebpf_common::JournalAdmissionControl>,
) -> Result<()> {
    if !present {
        bail!("JOURNAL_MARKER_CTL missing from the journal object (stale build)");
    }
    match readback {
        Some(control) if control.spent == 0 && control.failed == 0 => Ok(()),
        Some(control) => bail!(
            "JOURNAL_MARKER_CTL moved before links: spent={} failed={}",
            control.spent,
            control.failed
        ),
        None => bail!("JOURNAL_MARKER_CTL has no readback row"),
    }
}

/// Production `JOURNAL_CLASSES` value for one descriptor: the configured
/// class from the frozen userspace classifier. Zero is unconfigured
/// (descriptor 0, out of range, or classifier-unknown) and stays a gap;
/// 1/2/3 are proved-irrelevant/tracked/negative-only. The BPF root maps
/// 1/2/3 to native 0/1/2 and treats every other value as a gap.
pub(crate) fn journal_class_for_descriptor(descriptor: u32) -> u32 {
    if descriptor == 0 || descriptor >= MAX_DESCRIPTORS {
        return 0;
    }
    match endpoint_class(descriptor - 1) {
        Some(EndpointClass::ProvedIrrelevant) => 1,
        Some(EndpointClass::ModeledAffecting) => 2,
        Some(EndpointClass::NegativeOnlyAffecting) => 3,
        None => 0,
    }
}

/// Fill all 105 `JOURNAL_CLASSES` slots from the frozen classifier and
/// refuse on any readback drift. Mirrors `publish_descriptors`.
pub(crate) fn publish_journal_classes<S>(
    state: &mut S,
    mut set: impl FnMut(&mut S, u32, u32) -> Result<()>,
    readback: impl FnOnce(&mut S) -> Result<Vec<u32>>,
) -> Result<()> {
    let expected: Vec<u32> = (0..MAX_DESCRIPTORS)
        .map(journal_class_for_descriptor)
        .collect();
    for (index, value) in expected.iter().copied().enumerate() {
        set(state, index as u32, value)?;
    }
    let actual = readback(state)?;
    if actual != expected {
        bail!("JOURNAL_CLASSES exact readback differs from the frozen classifier");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
