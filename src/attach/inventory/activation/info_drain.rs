//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/activation.rs

use super::*;
use crate::bpf_maps::counters::{cell_total, saturating_total};
use crate::bpf_maps::map_key;

/// Keymeta Task 7 (spec §17.4): one INFO ring dequeue — a raw
/// 176-byte record, or a malformed frame.
pub(in crate::attach::inventory) enum InfoItem {
    Record([u8; 176]),
    Malformed,
}

/// Keymeta Task 7 (spec §17.4): the session's single retained
/// consumer for the private INFO ring. It owns a duplicate
/// descriptor and its mappings (no self-borrow of the prepared
/// object); every dequeued frame counts as consumed, malformed ones
/// included.
pub(in crate::attach::inventory) struct OwnedInfoDrain {
    pub(super) ring: aya::maps::RingBuf<aya::maps::MapData>,
    pub(super) consumed: u64,
}

/// Test-only: run `run` with the INFO ring open faulted.
#[cfg(test)]
#[cfg_attr(
    feature = "stub-object-attributes",
    expect(dead_code, reason = "the P0 build has no info lane")
)]
pub(in crate::attach::inventory) fn with_info_open_fault<R>(
    reason: &str,
    run: impl FnOnce() -> R,
) -> R {
    struct Restore(Option<String>);
    impl Drop for Restore {
        fn drop(&mut self) {
            INFO_OPEN_FAULT.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore =
        Restore(INFO_OPEN_FAULT.with(|slot| slot.borrow_mut().replace(reason.to_string())));
    run()
}

/// Test-only: take the armed ring-open fault, if any.
#[cfg(test)]
#[cfg_attr(
    feature = "stub-object-attributes",
    expect(dead_code, reason = "the P0 build has no info lane")
)]
pub(super) fn take_info_open_fault() -> Option<String> {
    INFO_OPEN_FAULT.with(|slot| slot.borrow_mut().take())
}

impl OwnedInfoDrain {
    #[cfg_attr(
        feature = "stub-object-attributes",
        expect(dead_code, reason = "the P0 build has no info lane")
    )]
    pub(in crate::attach::inventory) fn for_session(ebpf: &Ebpf) -> Result<Self> {
        // Test-only open fault (see `with_info_open_fault`):
        // fails before any descriptor or mapping work.
        #[cfg(test)]
        if let Some(reason) = take_info_open_fault() {
            anyhow::bail!("injected INFO open failure: {reason}");
        }
        let aya::maps::Map::RingBuf(data) = ebpf.map(map_key!("INFO")).context("INFO map")? else {
            anyhow::bail!("INFO is not a ring buffer");
        };
        let id = u64::from(data.info()?.id());
        use std::os::fd::AsFd as _;
        let owned = data
            .fd()
            .as_fd()
            .try_clone_to_owned()
            .context("duplicating INFO descriptor")?;
        #[allow(clippy::disallowed_methods)] // The one reader of INFO.
        let data = aya::maps::MapData::from_fd(owned).context("reopening INFO map")?;
        anyhow::ensure!(
            u64::from(data.info()?.id()) == id,
            "INFO map does not match retained allocation"
        );
        let ring = aya::maps::RingBuf::try_from(aya::maps::Map::from_map_data(data)?)?;
        Ok(Self { ring, consumed: 0 })
    }

    pub(in crate::attach::inventory) fn dequeue(&mut self) -> Result<Option<InfoItem>> {
        let Some(record) = self.ring.next() else {
            return Ok(None);
        };
        self.consumed = self.consumed.saturating_add(1);
        let bytes: &[u8] = &record[..];
        if bytes.len() != 176 {
            return Ok(Some(InfoItem::Malformed));
        }
        let mut fixed = [0u8; 176];
        fixed.copy_from_slice(bytes);
        Ok(Some(InfoItem::Record(fixed)))
    }
}

/// Keymeta Task 7 (spec §17.4): submitted INFO records from the
/// `PRODUCED` map — the kernel half of the INFO cross-check.
pub(in crate::attach::inventory) fn read_info_produced(ebpf: &Ebpf) -> Result<u64> {
    let map: PerCpuArray<_, u64> = PerCpuArray::try_from(
        crate::bpf_maps::counters::produced::map(ebpf).context("PRODUCED map")?,
    )?;
    Ok(cell_total(&map, p11scope_ebpf_common::PRODUCED_INFO)?)
}

/// Keymeta Task 7 (spec §17.4): one bounded `INFO_EVIDENCE`
/// group read — all six cells, or the yield when the window
/// expired mid-group (the caller keeps its previous full sample
/// and stages incomplete, never a partial group).
pub(in crate::attach::inventory) enum InfoEvidenceRead {
    Done(Result<[u64; 6], String>),
    Yielded,
}

/// Keymeta Task 7 (spec §17.4): the six `INFO_EVIDENCE` cells —
/// insert failures, unmatched returns, nested overwrites, stash
/// mismatches, INFO ring losses and abandoned in-flight calls —
/// summed over CPUs. No cell
/// lookup starts at or past the quantum deadline: a mid-group
/// expiry yields with no partial sample. FULL objects only; P0
/// carries no such map and never
/// calls this (the caller gates on the INFO reader).
pub(in crate::attach::inventory) fn read_info_evidence(
    ebpf: &Ebpf,
    deadline: Instant,
    now: &mut dyn FnMut() -> Instant,
) -> InfoEvidenceRead {
    if now() >= deadline {
        return InfoEvidenceRead::Yielded;
    }
    let named = match ebpf
        .map(map_key!("INFO_EVIDENCE"))
        .context("INFO_EVIDENCE map")
    {
        Ok(map) => map,
        Err(error) => return InfoEvidenceRead::Done(Err(format!("{error:#}"))),
    };
    let map: PerCpuArray<_, u64> = match PerCpuArray::try_from(named) {
        Ok(map) => map,
        Err(error) => return InfoEvidenceRead::Done(Err(format!("{error:#}"))),
    };
    read_evidence_cells(deadline, now, |index| {
        map.get(&index, 0)
            .map(|values| values.to_vec())
            .map_err(|error| format!("{error:#}"))
    })
}

/// The six-cell evidence loop over one cell reader, which gives a cell's
/// value on each processor: no cell starts
/// at or past the deadline, and a failed cell ends the group with
/// its cause (later cells never start, like the `?` before it).
pub(super) fn read_evidence_cells(
    deadline: Instant,
    now: &mut dyn FnMut() -> Instant,
    mut read_cell: impl FnMut(u32) -> Result<Vec<u64>, String>,
) -> InfoEvidenceRead {
    use p11scope_ebpf_common::{
        INFO_EVIDENCE_ABANDONED_CALLS, INFO_EVIDENCE_INSERT_FAILURES,
        INFO_EVIDENCE_NESTED_OVERWRITES, INFO_EVIDENCE_RING_LOSS, INFO_EVIDENCE_STASH_MISMATCHES,
        INFO_EVIDENCE_UNMATCHED_RETURNS,
    };
    let mut cells = [0u64; 6];
    for (cell, index) in cells.iter_mut().zip([
        INFO_EVIDENCE_INSERT_FAILURES,
        INFO_EVIDENCE_UNMATCHED_RETURNS,
        INFO_EVIDENCE_NESTED_OVERWRITES,
        INFO_EVIDENCE_STASH_MISMATCHES,
        INFO_EVIDENCE_RING_LOSS,
        INFO_EVIDENCE_ABANDONED_CALLS,
    ]) {
        if now() >= deadline {
            return InfoEvidenceRead::Yielded;
        }
        match read_cell(index) {
            Ok(values) => *cell = saturating_total(values),
            Err(error) => return InfoEvidenceRead::Done(Err(error)),
        }
    }
    InfoEvidenceRead::Done(Ok(cells))
}

#[derive(Default, Debug)]
pub(in crate::attach::inventory) struct InventoryRingService {
    pub(in crate::attach::inventory) dispatched: usize,
    pub(in crate::attach::inventory) record_bound_reached: bool,
    pub(in crate::attach::inventory) deadline_reached: bool,
}

pub(in crate::attach::inventory) struct InventoryRingFailure<R> {
    pub(in crate::attach::inventory) record: Option<Box<R>>,
    pub(in crate::attach::inventory) error: anyhow::Error,
    pub(in crate::attach::inventory) dispatched: usize,
}

impl<R> fmt::Debug for InventoryRingFailure<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryRingFailure")
            .field("has_record", &self.record.is_some())
            .field("error", &self.error)
            .field("dispatched", &self.dispatched)
            .finish()
    }
}

pub(in crate::attach::inventory) type InventoryDiscoveryService = InventoryRingService;
pub(in crate::attach::inventory) type InventoryDispatchFailure =
    InventoryRingFailure<DiscoveryRecord>;
pub(in crate::attach::inventory) type InventoryInfoService = InventoryRingService;
pub(in crate::attach::inventory) type InventoryInfoDispatchFailure =
    InventoryRingFailure<[u8; 176]>;

/// One bounded quantum of a ring: a positive record bound, a deadline, no
/// read-ahead, and exact consumed-but-undelivered evidence on dispatch
/// failure. `ring` names the ring in the refusal of a zero bound.
fn service_inventory_ring<R: Copy>(
    ring: &str,
    max_records: usize,
    deadline: Instant,
    mut dequeue: impl FnMut() -> Result<Option<R>>,
    mut dispatch: impl FnMut(R) -> Result<()>,
) -> std::result::Result<InventoryRingService, InventoryRingFailure<R>> {
    if max_records == 0 {
        return Err(InventoryRingFailure {
            record: None,
            error: anyhow::anyhow!("Inventory {ring} service requires a positive record bound"),
            dispatched: 0,
        });
    }
    let mut service = InventoryRingService::default();
    while service.dispatched < max_records {
        if crate::clock::now() >= deadline {
            service.deadline_reached = true;
            return Ok(service);
        }
        let record = match dequeue() {
            Ok(Some(record)) => record,
            Ok(None) => return Ok(service),
            Err(error) => {
                return Err(InventoryRingFailure {
                    record: None,
                    error,
                    dispatched: service.dispatched,
                });
            }
        };
        if let Err(error) = dispatch(record) {
            // Return exact consumed-but-undelivered evidence to the caller.
            // Never read ahead, silently discard, or queue records internally.
            return Err(InventoryRingFailure {
                record: Some(Box::new(record)),
                error,
                dispatched: service.dispatched,
            });
        }
        service.dispatched += 1;
    }
    service.record_bound_reached = true;
    Ok(service)
}

pub(in crate::attach::inventory) fn service_inventory_discovery_with(
    max_records: usize,
    deadline: Instant,
    dequeue: impl FnMut() -> Result<Option<DiscoveryRecord>>,
    dispatch: impl FnMut(DiscoveryRecord) -> Result<()>,
) -> std::result::Result<InventoryDiscoveryService, InventoryDispatchFailure> {
    service_inventory_ring("discovery", max_records, deadline, dequeue, dispatch)
}

/// Keymeta Task 7 (spec §17.4): drain the INFO ring alongside
/// DISCOVERY with the same bounded quantum. A malformed frame bails
/// with no record, like DISCOVERY.
pub(in crate::attach::inventory) fn service_inventory_info_with(
    max_records: usize,
    deadline: Instant,
    mut dequeue: impl FnMut() -> Result<Option<InfoItem>>,
    dispatch: impl FnMut([u8; 176]) -> Result<()>,
) -> std::result::Result<InventoryInfoService, InventoryInfoDispatchFailure> {
    let dequeue = move || match dequeue()? {
        Some(InfoItem::Record(record)) => Ok(Some(record)),
        Some(InfoItem::Malformed) => Err(anyhow::anyhow!("malformed Inventory INFO record")),
        None => Ok(None),
    };
    service_inventory_ring("INFO", max_records, deadline, dequeue, dispatch)
}

/// Open the retained INFO consumer for one activation: only when
/// `--provider-info` rides the preparation and its programs all
/// loaded. A ring that refuses to open degrades the INFO lane
/// alone under the named cause; the usage activation continues.
pub(super) fn open_info_drain(state: &mut InventoryState) {
    #[cfg(not(feature = "stub-object-attributes"))]
    if state.prepared.provider_info && state.info_gap.is_none() {
        match OwnedInfoDrain::for_session(&state.prepared.ebpf) {
            Ok(drain) => state.info = Some(drain),
            Err(error) => {
                state.info_gap = Some(format!("provider-info ring failed to open: {error:#}"));
            }
        }
    }
    #[cfg(feature = "stub-object-attributes")]
    let _ = state;
}
