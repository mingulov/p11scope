//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/activation.rs

use super::*;
use crate::bpf_maps::map_key;

#[cfg(test)]
pub(in crate::attach::inventory) struct InventoryReadWindow {
    pub(super) max_cells: usize,
    pub(super) deadline: Instant,
}

#[cfg(test)]
impl InventoryReadWindow {
    #[cfg(test)]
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

#[cfg_attr(not(test), expect(dead_code, reason = "only the tests read it"))]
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

    #[cfg(test)]
    pub(super) fn is_positive(&self, id: u32) -> bool {
        self.positive.contains(&id)
    }

    #[cfg(test)]
    pub(super) fn read_with(
        &mut self,
        window: InventoryReadWindow,
        mut read: impl FnMut(u32) -> Result<u64>,
    ) -> InventoryUsageRead {
        let mut snapshot = InventoryUsageRead::default();
        for _ in 0..window.max_cells.min(self.allocated.len()) {
            if crate::clock::now() >= window.deadline {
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

#[cfg(test)]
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
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests read it"))]
    Aya(FdLink),
    #[expect(dead_code, reason = "held: dropping it detaches the link")]
    Multi(OwnedFd),
}

impl InventoryFd {
    /// The Aya link, for link-info inspection (Singles and roots).
    #[cfg(test)]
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

#[cfg(test)]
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

#[cfg(test)]
pub(super) fn read_inventory_health(ebpf: &Ebpf, deadline: Instant) -> InventoryHealthSnapshot {
    read_inventory_health_flavor(ebpf, deadline, InventoryFlavor::Global)
}

pub(super) fn read_inventory_health_flavor(
    ebpf: &Ebpf,
    deadline: Instant,
    flavor: InventoryFlavor,
) -> InventoryHealthSnapshot {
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
    health.discovery_counters = keep(
        crate::bpf_maps::counters::discovery::health_sums(ebpf, deadline),
        &mut health.failures,
    );
    health.evidence = keep(
        crate::bpf_maps::counters::evidence::health_sums(ebpf, deadline),
        &mut health.failures,
    );
    health.usage_evidence = keep(
        crate::bpf_maps::counters::per_cpu_sums(ebpf, map_key!("USAGE_EVIDENCE"), deadline),
        &mut health.failures,
    );
    health.owner = keep(
        (|| -> Result<ThreadOwnerControl> {
            ensure!(
                crate::clock::now() < deadline,
                "Inventory health deadline before OWNER_CTL"
            );
            crate::bpf_maps::identity_controls::thread_owner::control(ebpf)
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
