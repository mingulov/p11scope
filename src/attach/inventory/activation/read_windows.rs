//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/activation.rs

use super::*;

pub(in crate::attach::inventory) struct InventoryReadWindow {
    pub(super) max_cells: usize,
    pub(super) deadline: Instant,
}

impl InventoryReadWindow {
    pub(in crate::attach::inventory) fn new(max_cells: usize, deadline: Instant) -> Result<Self> {
        if max_cells == 0 {
            bail!("Inventory read window must permit a positive number of cells");
        }
        Ok(Self {
            max_cells,
            deadline,
        })
    }
}

pub(super) struct InventoryUsageHistory {
    pub(super) allocated: Vec<u32>,
    pub(super) cursor: usize,
    pub(super) positive: BTreeSet<u32>,
    pub(super) integrity_failures: u64,
    pub(super) read_failures: u64,
}

impl InventoryUsageHistory {
    pub(super) fn new(allocated: Vec<u32>) -> Self {
        Self {
            allocated,
            cursor: 0,
            positive: BTreeSet::new(),
            integrity_failures: 0,
            read_failures: 0,
        }
    }

    pub(super) fn is_positive(&self, id: u32) -> bool {
        self.positive.contains(&id)
    }

    pub(super) fn read_with(
        &mut self,
        window: InventoryReadWindow,
        mut read: impl FnMut(u32) -> Result<u64>,
    ) -> InventoryUsageRead {
        let mut snapshot = InventoryUsageRead::default();
        for _ in 0..window.max_cells.min(self.allocated.len()) {
            if Instant::now() >= window.deadline {
                snapshot.deadline_reached = true;
                break;
            }
            let id = self.allocated[self.cursor];
            self.cursor = (self.cursor + 1) % self.allocated.len();
            snapshot.cells_read += 1;
            match read(id) {
                Ok(0) => {}
                Ok(1) => {
                    if self.positive.insert(id) {
                        snapshot.newly_positive.push(id);
                    }
                }
                Ok(_) => {
                    snapshot.integrity_failures.push(id);
                    self.integrity_failures = self.integrity_failures.saturating_add(1);
                }
                Err(error) => {
                    snapshot
                        .read_failures
                        .push(format!("Inventory USAGE[{id}]: {error:#}"));
                    self.read_failures = self.read_failures.saturating_add(1);
                }
            }
        }
        snapshot.positive_count = self.positive.len();
        snapshot
    }
}

#[derive(Debug, Default)]
pub(super) struct InventoryUsageRead {
    pub(super) newly_positive: Vec<u32>,
    pub(super) cells_read: usize,
    pub(super) positive_count: usize,
    pub(super) integrity_failures: Vec<u32>,
    pub(super) read_failures: Vec<String>,
    pub(super) deadline_reached: bool,
}

/// One owned kernel link descriptor: an Aya fd link (a Singles entry or a
/// lifecycle root) or a raw uprobe-multi link (one attach group's leaf).
/// Closing either is dropping it.
pub(in crate::attach::inventory) enum InventoryFd {
    Aya(FdLink),
    Multi(OwnedFd),
}

impl InventoryFd {
    /// The Aya link, for link-info inspection (Singles and roots).
    pub(in crate::attach::inventory) fn as_aya(&self) -> Option<&FdLink> {
        match self {
            InventoryFd::Aya(link) => Some(link),
            InventoryFd::Multi(_) => None,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub(in crate::attach::inventory) struct InventoryHealthSnapshot {
    pub(in crate::attach::inventory) discovery_counters: Option<[u64; 5]>,
    pub(in crate::attach::inventory) evidence: Option<[u64; 9]>,
    pub(in crate::attach::inventory) usage_evidence: Option<[u64; 3]>,
    pub(in crate::attach::inventory) owner: Option<ThreadOwnerControl>,
    pub(in crate::attach::inventory) caller_evidence: Option<[u64; 4]>,
    pub(in crate::attach::inventory) caller_control:
        Option<p11scope_ebpf_common::ImageIdentityControl>,
    pub(in crate::attach::inventory) failures: Vec<String>,
}

#[derive(Debug)]
pub(super) struct InventoryUsageSnapshot {
    pub(super) usage: InventoryUsageRead,
    pub(super) health: InventoryHealthSnapshot,
    pub(super) pin_error: Option<String>,
    pub(super) provider_changed: bool,
    pub(super) malformed_discovery: u64,
    pub(super) usage_integrity_failures: u64,
    pub(super) usage_read_failures: u64,
    pub(super) health_read_failures: u64,
    pub(super) pin_check_failures: u64,
    pub(super) retirement_fallback: retirement::RetirementFallbackSnapshot,
    /// An explicit retirement flag, never a final-zero or callback settlement proof.
    pub(super) terminal_unsettled: bool,
}

pub(super) fn read_inventory_health(ebpf: &Ebpf, deadline: Instant) -> InventoryHealthSnapshot {
    read_inventory_health_flavor(ebpf, deadline, InventoryFlavor::Global)
}

pub(super) fn read_inventory_health_flavor(
    ebpf: &Ebpf,
    deadline: Instant,
    flavor: InventoryFlavor,
) -> InventoryHealthSnapshot {
    fn per_cpu<const N: usize>(ebpf: &Ebpf, name: &str, deadline: Instant) -> Result<[u64; N]> {
        let map: PerCpuArray<_, u64> =
            PerCpuArray::try_from(ebpf.map(name).with_context(|| format!("{name} map"))?)?;
        let mut values = [0; N];
        for (index, value) in values.iter_mut().enumerate() {
            ensure!(
                Instant::now() < deadline,
                "Inventory health deadline before {name}[{index}]"
            );
            *value = map
                .get(&(index as u32), 0)?
                .iter()
                .try_fold(0u64, |sum, value| sum.checked_add(*value))
                .with_context(|| format!("{name}[{index}] per-CPU sum overflow"))?;
        }
        Ok(values)
    }
    fn keep<T>(value: Result<T>, failures: &mut Vec<String>) -> Option<T> {
        match value {
            Ok(value) => Some(value),
            Err(error) => {
                failures.push(format!("{error:#}"));
                None
            }
        }
    }
    let mut health = InventoryHealthSnapshot::default();
    health.discovery_counters = keep(per_cpu(ebpf, "COUNTERS", deadline), &mut health.failures);
    health.evidence = keep(per_cpu(ebpf, "EVIDENCE", deadline), &mut health.failures);
    health.usage_evidence = keep(
        per_cpu(ebpf, "USAGE_EVIDENCE", deadline),
        &mut health.failures,
    );
    health.owner = keep(
        (|| -> Result<ThreadOwnerControl> {
            ensure!(
                Instant::now() < deadline,
                "Inventory health deadline before OWNER_CTL"
            );
            let map: Array<_, ThreadOwnerControl> = Array::try_from(
                crate::bpf_maps::identity_controls::thread_owner::map(ebpf)
                    .context("OWNER_CTL map")?,
            )?;
            Ok(map.get(&0, 0)?)
        })(),
        &mut health.failures,
    );
    if matches!(flavor, InventoryFlavor::Callers(_)) {
        let mut caller_io = ebpf;
        let caller = callers::read_caller_health_with(&mut caller_io, deadline);
        health.caller_evidence = caller.evidence;
        health.caller_control = caller.control;
        health.failures.extend(caller.failures);
    }
    health
}
