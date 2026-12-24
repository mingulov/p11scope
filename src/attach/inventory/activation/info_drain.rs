//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/activation.rs

use super::*;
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
pub(super) fn take_info_open_fault() -> Option<String> {
    INFO_OPEN_FAULT.with(|slot| slot.borrow_mut().take())
}

impl OwnedInfoDrain {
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

    pub(in crate::attach::inventory) fn consumed(&self) -> u64 {
        self.consumed
    }
}

/// Keymeta Task 7 (spec §17.4): submitted INFO records from the
/// `PRODUCED` map — the kernel half of the INFO cross-check.
pub(in crate::attach::inventory) fn read_info_produced(ebpf: &Ebpf) -> Result<u64> {
    let map: PerCpuArray<_, u64> = PerCpuArray::try_from(
        crate::bpf_maps::counters::produced::map(ebpf).context("PRODUCED map")?,
    )?;
    Ok(map
        .get(&p11scope_ebpf_common::PRODUCED_INFO, 0)?
        .iter()
        .sum())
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
            .map(|values| values.iter().sum())
            .map_err(|error| format!("{error:#}"))
    })
}

/// The six-cell evidence loop over one cell reader: no cell starts
/// at or past the deadline, and a failed cell ends the group with
/// its cause (later cells never start, like the `?` before it).
pub(super) fn read_evidence_cells(
    deadline: Instant,
    now: &mut dyn FnMut() -> Instant,
    mut read_cell: impl FnMut(u32) -> Result<u64, String>,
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
            Ok(value) => *cell = value,
            Err(error) => return InfoEvidenceRead::Done(Err(error)),
        }
    }
    InfoEvidenceRead::Done(Ok(cells))
}

#[derive(Default, Debug)]
pub(in crate::attach::inventory) struct InventoryDiscoveryService {
    pub(in crate::attach::inventory) dispatched: usize,
    pub(in crate::attach::inventory) record_bound_reached: bool,
    pub(in crate::attach::inventory) deadline_reached: bool,
}

pub(in crate::attach::inventory) struct InventoryDispatchFailure {
    pub(in crate::attach::inventory) record: Option<Box<DiscoveryRecord>>,
    pub(in crate::attach::inventory) error: anyhow::Error,
    pub(in crate::attach::inventory) dispatched: usize,
}

impl fmt::Debug for InventoryDispatchFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryDispatchFailure")
            .field("has_record", &self.record.is_some())
            .field("error", &self.error)
            .field("dispatched", &self.dispatched)
            .finish()
    }
}

pub(in crate::attach::inventory) fn service_inventory_discovery_with(
    max_records: usize,
    deadline: Instant,
    mut dequeue: impl FnMut() -> Result<Option<DiscoveryRecord>>,
    mut dispatch: impl FnMut(DiscoveryRecord) -> Result<()>,
) -> std::result::Result<InventoryDiscoveryService, InventoryDispatchFailure> {
    if max_records == 0 {
        return Err(InventoryDispatchFailure {
            record: None,
            error: anyhow::anyhow!("Inventory discovery service requires a positive record bound"),
            dispatched: 0,
        });
    }
    let mut service = InventoryDiscoveryService::default();
    while service.dispatched < max_records {
        if crate::clock::now() >= deadline {
            service.deadline_reached = true;
            return Ok(service);
        }
        let record = match dequeue() {
            Ok(Some(record)) => record,
            Ok(None) => return Ok(service),
            Err(error) => {
                return Err(InventoryDispatchFailure {
                    record: None,
                    error,
                    dispatched: service.dispatched,
                });
            }
        };
        if let Err(error) = dispatch(record) {
            // Return exact consumed-but-undelivered evidence to the caller.
            // Never read ahead, silently discard, or queue records internally.
            return Err(InventoryDispatchFailure {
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

#[derive(Default, Debug)]
pub(in crate::attach::inventory) struct InventoryInfoService {
    pub(in crate::attach::inventory) dispatched: usize,
    pub(in crate::attach::inventory) record_bound_reached: bool,
    pub(in crate::attach::inventory) deadline_reached: bool,
}

pub(in crate::attach::inventory) struct InventoryInfoDispatchFailure {
    pub(in crate::attach::inventory) record: Option<Box<[u8; 176]>>,
    pub(in crate::attach::inventory) error: anyhow::Error,
    pub(in crate::attach::inventory) dispatched: usize,
}

impl fmt::Debug for InventoryInfoDispatchFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryInfoDispatchFailure")
            .field("has_record", &self.record.is_some())
            .field("error", &self.error)
            .field("dispatched", &self.dispatched)
            .finish()
    }
}

/// Keymeta Task 7 (spec §17.4): drain the INFO ring alongside
/// DISCOVERY with the same bounded quantum shape — a positive
/// record bound, a deadline, no read-ahead, and exact
/// consumed-but-undelivered evidence on dispatch failure. A
/// malformed frame bails with no record, like DISCOVERY.
pub(in crate::attach::inventory) fn service_inventory_info_with(
    max_records: usize,
    deadline: Instant,
    mut dequeue: impl FnMut() -> Result<Option<InfoItem>>,
    mut dispatch: impl FnMut([u8; 176]) -> Result<()>,
) -> std::result::Result<InventoryInfoService, InventoryInfoDispatchFailure> {
    if max_records == 0 {
        return Err(InventoryInfoDispatchFailure {
            record: None,
            error: anyhow::anyhow!("Inventory INFO service requires a positive record bound"),
            dispatched: 0,
        });
    }
    let mut service = InventoryInfoService::default();
    while service.dispatched < max_records {
        if crate::clock::now() >= deadline {
            service.deadline_reached = true;
            return Ok(service);
        }
        let record = match dequeue() {
            Ok(Some(InfoItem::Record(record))) => record,
            Ok(Some(InfoItem::Malformed)) => {
                return Err(InventoryInfoDispatchFailure {
                    record: None,
                    error: anyhow::anyhow!("malformed Inventory INFO record"),
                    dispatched: service.dispatched,
                });
            }
            Ok(None) => return Ok(service),
            Err(error) => {
                return Err(InventoryInfoDispatchFailure {
                    record: None,
                    error,
                    dispatched: service.dispatched,
                });
            }
        };
        if let Err(error) = dispatch(record) {
            // Return exact consumed-but-undelivered evidence to the caller.
            // Never read ahead, silently discard, or queue records internally.
            return Err(InventoryInfoDispatchFailure {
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
