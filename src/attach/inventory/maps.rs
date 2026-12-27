//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory.rs

use super::*;
use crate::bpf_maps::{Shape, Variant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InventoryMapKind {
    Array,
    Hash,
    CgroupArray,
    ProgramArray,
    PerCpuArray,
    RingBuf,
    Unsupported,
}

/// The DISCOVERY size this build's Inventory objects compiled with: the
/// shared 8 MiB constant, or 4 KiB when `P11SCOPE_SMALL_DISCOVERY_RING=1`
/// built them (the host dependency never carries that feature, so the
/// small size is mirrored here from the build script's cfg). Both the
/// exact-map validator and the lifecycle high-water share pin it.
#[cfg(not(p11scope_small_discovery_ring))]
pub(crate) const EXPECTED_INVENTORY_DISCOVERY_BYTES: u32 = INVENTORY_DISCOVERY_BYTES;

#[cfg(p11scope_small_discovery_ring)]
pub(crate) const EXPECTED_INVENTORY_DISCOVERY_BYTES: u32 = 4_096;

/// Keymeta Task 7 (spec §17.4): the expected INFO ring bytes (64
/// KiB, both flavors, every build).
#[cfg_attr(
    all(not(test), feature = "stub-object-attributes"),
    expect(dead_code, reason = "the P0 build has no info lane")
)]
pub(crate) const EXPECTED_INVENTORY_INFO_BYTES: u32 = INVENTORY_INFO_BYTES;

pub(super) fn inventory_maps(
    capacity: NonZeroU32,
) -> BTreeMap<&'static str, (InventoryMapKind, ExactMapMetadata)> {
    use InventoryMapKind as K;
    #[cfg_attr(
        feature = "stub-object-attributes",
        allow(unused_mut, reason = "the P0 build adds no maps")
    )]
    let mut rows = vec![
        (
            "CONFIG",
            K::Array,
            map_metadata(MapType::Array, 4, 8, 2, BPF_F_RDONLY_PROG),
        ),
        (
            "PID_FILTER",
            K::Hash,
            map_metadata(MapType::Hash, 4, 8, 1024, BPF_F_RDONLY_PROG),
        ),
        (
            "CGROUP_FILTER",
            K::CgroupArray,
            map_metadata(MapType::CgroupArray, 4, 4, 1, 0),
        ),
        (
            "TAIL_CALLS",
            K::ProgramArray,
            map_metadata(MapType::ProgramArray, 4, 4, 2, 0),
        ),
        // The usage entries' kernel-stack opt-out; never populated, frozen
        // empty before any load (they load for uprobe-multi under multi).
        (
            "STACK_GUARD",
            K::ProgramArray,
            map_metadata(MapType::ProgramArray, 4, 4, 1, 0),
        ),
        (
            "EVIDENCE",
            K::PerCpuArray,
            map_metadata(
                MapType::PerCpuArray,
                4,
                8,
                p11scope_ebpf_common::EVIDENCE_CELLS,
                0,
            ),
        ),
        (
            "COUNTERS",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, 5, 0),
        ),
        // Per-ring submitted records: the kernel half of the ring
        // cross-check. Tracks ebpf-common PRODUCED_CELLS.
        (
            "PRODUCED",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, PRODUCED_CELLS, 0),
        ),
        (
            "DISCOVERY",
            K::RingBuf,
            map_metadata(
                MapType::RingBuf,
                0,
                0,
                EXPECTED_INVENTORY_DISCOVERY_BYTES,
                0,
            ),
        ),
        (
            "DISCOVERY_STATE",
            K::Hash,
            map_metadata(MapType::Hash, 24, 24, 64, 0),
        ),
        (
            "THREAD_OWNER",
            K::Unsupported,
            map_metadata(MapType::TaskStorage, 4, 544, 0, 1),
        ),
        (
            "OWNER_CTL",
            K::Array,
            map_metadata(MapType::Array, 4, 56, 1, 0),
        ),
        (
            "USAGE",
            K::Array,
            map_metadata(MapType::Array, 4, 8, capacity.get(), 0),
        ),
        (
            "USAGE_CONFIG",
            K::Array,
            map_metadata(MapType::Array, 4, 8, 1, BPF_F_RDONLY_PROG),
        ),
        (
            "USAGE_EVIDENCE",
            K::PerCpuArray,
            map_metadata(MapType::PerCpuArray, 4, 8, 3, 0),
        ),
    ];
    // Keymeta Task 7 (spec §17.4): the FULL manifest gains the
    // INFO rows; the P0 manifest keeps the pre-info set.
    #[cfg(not(feature = "stub-object-attributes"))]
    rows.extend(info_manifest::info_manifest_rows(capacity));
    rows.into_iter()
        .map(|(name, kind, meta)| (name, (kind, meta)))
        .collect()
}

pub(super) fn validate_inventory_maps(
    actual: &BTreeMap<String, (InventoryMapKind, ExactMapMetadata)>,
    capacity: NonZeroU32,
) -> Result<()> {
    let expected = inventory_maps(capacity);
    if !actual
        .keys()
        .map(String::as_str)
        .eq(expected.keys().copied())
    {
        bail!(
            "Inventory map names {:?} differ from {:?}",
            actual.keys(),
            expected.keys()
        );
    }
    for (name, (kind, metadata)) in expected {
        let (actual_kind, actual_metadata) = actual[name];
        if actual_kind != kind {
            bail!("Inventory {name} map variant {actual_kind:?} differs from {kind:?}");
        }
        compare_map_metadata(name, actual_metadata, metadata)?;
    }
    Ok(())
}

/// Keymeta Task 7 `INFO_KIND` cell IO (spec §17.4, fix9 R1): the
/// endpoint→kind publication with the kind in the low byte.
pub(in crate::attach) trait InfoKindIo {
    fn read_kind(&mut self, endpoint: u32) -> Result<u64>;
    fn write_kind(&mut self, endpoint: u32, value: u64) -> Result<()>;
}

/// Publish one endpoint's info kind: the cell must read zero
/// (usage-only so far), the kind writes once with the kind in the
/// low byte, and the read-back must agree. Re-publication, a
/// nonzero cell, kind zero and a readback mismatch all refuse.
/// Follows the `ENDPOINT_OBJECT` precedent exactly, except that the
/// map is never frozen: endpoints are admitted during capture
/// extends, after preparation loaded the programs.
pub(in crate::attach) fn publish_info_kind_with<I: InfoKindIo>(
    io: &mut I,
    endpoint: u32,
    kind: u8,
) -> Result<()> {
    if kind == 0 {
        bail!("info kind 0 is usage-only and never publishes");
    }
    let old = io.read_kind(endpoint)?;
    if old != 0 {
        bail!(
            "info endpoint {endpoint} already publishes kind {}",
            old as u8
        );
    }
    let value = u64::from(kind);
    io.write_kind(endpoint, value)?;
    if io.read_kind(endpoint)? != value {
        bail!("info endpoint {endpoint} kind readback differs");
    }
    Ok(())
}

/// One revoke cell's next native substep: the paced loop carries
/// this across extends, so a quantum that ends mid-cell resumes at
/// the pending map operation instead of redoing finished work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::attach) enum RevokeSubstep {
    /// Read the cell (a zero cell completes the revoke at once).
    ReadInitial,
    /// Write the observed-nonzero cell back to zero.
    WriteZero,
    /// Read the zeroed cell back.
    ReadBack,
}

/// What one paced revoke step did with its cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::attach) enum RevokeStepOutcome {
    /// The cell reads zero (revoked, or already zero): done.
    Done,
    /// The extend deadline passed before the next map operation:
    /// the cell keeps its state and the next extend resumes at
    /// `next` without redoing finished operations.
    Yielded { next: RevokeSubstep },
}

/// Revoke one endpoint's info kind within one extend's window
/// (spec §17.4, INV-2): after a later pass proved the endpoint's
/// names aliased, the cell writes back to zero with a read-back,
/// barring new stashes there. Already-zero cells (never published,
/// or revoked before) complete with one read, so revocation is
/// idempotent; the attach set never re-publishes a revoked
/// endpoint, so it is irreversible. No native map operation starts
/// at or past `deadline` — the step yields at the pending substep
/// instead, and the next extend resumes there without redoing
/// finished operations.
pub(in crate::attach) fn revoke_info_kind_step<
    I: InfoKindIo,
    F: FnMut() -> std::time::Instant + ?Sized,
>(
    io: &mut I,
    endpoint: u32,
    resume: RevokeSubstep,
    deadline: std::time::Instant,
    now: &mut F,
) -> Result<RevokeStepOutcome> {
    let mut next = resume;
    loop {
        if now() >= deadline {
            return Ok(RevokeStepOutcome::Yielded { next });
        }
        match next {
            RevokeSubstep::ReadInitial => {
                if io.read_kind(endpoint)? == 0 {
                    return Ok(RevokeStepOutcome::Done);
                }
                next = RevokeSubstep::WriteZero;
            }
            RevokeSubstep::WriteZero => {
                io.write_kind(endpoint, 0)?;
                next = RevokeSubstep::ReadBack;
            }
            RevokeSubstep::ReadBack => {
                if io.read_kind(endpoint)? != 0 {
                    bail!("info endpoint {endpoint} kind revocation readback differs");
                }
                return Ok(RevokeStepOutcome::Done);
            }
        }
    }
}

pub(super) fn freeze_inventory_map(name: &str, map: Shape<'_>) -> Result<()> {
    if name != "THREAD_OWNER" {
        return freeze_map(name, map);
    }
    if map.variant() != Variant::Unsupported {
        bail!("Inventory refuses unexpected THREAD_OWNER map variant");
    }
    validate_inventory_owner_freeze_metadata(map.metadata(name)?)?;
    map.freeze(name)
}

pub(super) fn validate_inventory_owner_freeze_metadata(actual: ExactMapMetadata) -> Result<()> {
    let (_, expected) = inventory_maps(NonZeroU32::MIN)["THREAD_OWNER"];
    compare_map_metadata("THREAD_OWNER", actual, expected)
}

pub(super) fn inventory_shape<'a>(
    name: &str,
    map: impl Into<Shape<'a>>,
) -> Result<(InventoryMapKind, Shape<'a>)> {
    use InventoryMapKind as K;
    let map = map.into();
    let kind = match map.variant() {
        Variant::Array => K::Array,
        Variant::HashMap => K::Hash,
        Variant::CgroupArray => K::CgroupArray,
        Variant::ProgramArray => K::ProgramArray,
        Variant::PerCpuArray => K::PerCpuArray,
        Variant::RingBuf => K::RingBuf,
        Variant::Unsupported if matches!(name, "THREAD_OWNER" | "TASK_COOKIE") => K::Unsupported,
        _ => bail!("Inventory refuses {name} map variant {map:?}"),
    };
    Ok((kind, map))
}

/// The kind and sizes of every map of the loaded object.
pub(super) fn runtime_inventory_maps(
    ebpf: &Ebpf,
) -> Result<BTreeMap<String, (InventoryMapKind, ExactMapMetadata)>> {
    ebpf.shapes()
        .map(|(name, map)| {
            let (kind, map) = inventory_shape(name, map)?;
            Ok((name.to_string(), (kind, map.metadata(name)?)))
        })
        .collect()
}

pub(super) fn validate_runtime_inventory_maps(ebpf: &Ebpf, capacity: NonZeroU32) -> Result<()> {
    validate_inventory_maps(&runtime_inventory_maps(ebpf)?, capacity)
}
