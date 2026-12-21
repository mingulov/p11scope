//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// One dense-versus-sparse storage comparison row.
pub struct StorageRow {
    pub cpus: u32,
    pub residency: &'static str,
    pub dense_bytes: u64,
    pub sparse_bytes: u64,
    pub sparse_bound_bytes: u64,
    pub sparse_bounded_non_evicting: bool,
}

/// Right-sized dense versus bounded non-evicting sparse storage model (E11).
///
/// Dense STATS is a per-CPU array: its footprint scales with slots times CPUs
/// regardless of residency. Sparse storage pays per resident entry under a
/// fixed bound and never evicts: over-budget inserts fail with explicit
/// evidence instead of silently dropping a resident entry. Byte counts are a
/// static sizing model from the ABI struct sizes, not live kernel measurements.
pub struct StorageModel;

impl StorageModel {
    /// Sparse residency reference points: idle, E10-style sparse activity
    /// (peak active endpoints below 68), and full budget occupancy.
    pub(super) const RESIDENCIES: &[(&'static str, u64)] =
        &[("idle", 0), ("sparse", 68), ("full", u64::MAX)];

    pub(super) fn compare_for(slots: u64) -> Vec<StorageRow> {
        let mut rows = Vec::new();
        for cpus in [2u32, 12, 64] {
            for (residency, entries) in Self::RESIDENCIES {
                let entries = if *entries == u64::MAX {
                    slots
                } else {
                    *entries
                };
                let dense_bytes =
                    slots * size_of::<p11scope_ebpf_common::SlotStats>() as u64 * u64::from(cpus);
                let entry_bytes = size_of::<p11scope_ebpf_common::SlotStats>() as u64
                    + Self::SPARSE_ENTRY_OVERHEAD;
                rows.push(StorageRow {
                    cpus,
                    residency,
                    dense_bytes,
                    sparse_bytes: entries * entry_bytes,
                    sparse_bound_bytes: slots * entry_bytes,
                    sparse_bounded_non_evicting: true,
                });
            }
        }
        rows
    }

    /// Per-entry sparse overhead model: map key plus hash bookkeeping.
    pub(super) const SPARSE_ENTRY_OVERHEAD: u64 = 64;

    /// Storage comparison at the production slot budget.
    pub fn compare() -> Vec<StorageRow> {
        Self::compare_for(u64::from(MAX_SLOTS))
    }

    /// Storage comparison at the experimental candidate budget.
    pub fn compare_experimental() -> Vec<StorageRow> {
        Self::compare_for(u64::from(EXPERIMENTAL_SLOT_CANDIDATE))
    }

    /// RV keeps its own key budget, independent of the slot budget.
    pub fn rv_key_budget() -> u64 {
        u64::from(RV_ENTRIES)
    }
}

/// Concurrent first-touch initialization/relookup ledger (E11).
///
/// Exactly one racing caller initializes an absent key; every other caller
/// re-resolves the initialized value. Allocation failure is counted
/// explicitly and never silent. Storage is non-evicting, so a resolved key
/// can never fail relookup for lack of room.
pub struct FirstTouchLedger {
    pub(super) cap: usize,
    pub(super) inner: Mutex<HashSet<u64>>,
    pub(super) initializations: AtomicU64,
    pub(super) relookups: AtomicU64,
    pub(super) insert_failures: AtomicU64,
    pub(super) relookup_failures: AtomicU64,
}

/// Point-in-time first-touch accounting.
pub struct FirstTouchSnapshot {
    pub initializations: u64,
    pub relookups: u64,
    pub insert_failures: u64,
    pub relookup_failures: u64,
}

/// Explicit first-touch allocation refusal.
#[derive(Debug)]
pub struct FirstTouchExhausted {
    pub key: u64,
    pub cap: usize,
}

impl std::fmt::Display for FirstTouchExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (key, cap) = (self.key, self.cap);
        write!(
            f,
            "first-touch budget exhausted: key {key} refused at cap {cap}"
        )
    }
}

impl std::error::Error for FirstTouchExhausted {}

impl FirstTouchLedger {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            inner: Mutex::new(HashSet::new()),
            initializations: AtomicU64::new(0),
            relookups: AtomicU64::new(0),
            insert_failures: AtomicU64::new(0),
            relookup_failures: AtomicU64::new(0),
        }
    }

    /// Initialize an absent key or re-resolve a present one. `Ok(true)` is a
    /// first-touch initialization, `Ok(false)` a relookup.
    pub fn first_touch_or_relookup(&self, key: u64) -> Result<bool, FirstTouchExhausted> {
        let mut guard = self.inner.lock().expect("first-touch ledger lock");
        if guard.contains(&key) {
            self.relookups.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        if guard.len() >= self.cap {
            self.insert_failures.fetch_add(1, Ordering::Relaxed);
            return Err(FirstTouchExhausted { key, cap: self.cap });
        }
        guard.insert(key);
        self.initializations.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    pub fn snapshot(&self) -> FirstTouchSnapshot {
        FirstTouchSnapshot {
            initializations: self.initializations.load(Ordering::Relaxed),
            relookups: self.relookups.load(Ordering::Relaxed),
            insert_failures: self.insert_failures.load(Ordering::Relaxed),
            relookup_failures: self.relookup_failures.load(Ordering::Relaxed),
        }
    }
}

/// Slot/token identity policy decision (E10/E12/E20).
///
/// Delayed returns, pending async work and late events can reference a
/// retired slot after its owner is gone. Recycling that slot or a runtime
/// view id into new evidence would misattribute old completions to a new
/// owner, so reclamation epochs are rejected: history is append-only and
/// retired ids stay tombstoned for the capture lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclamationPolicy {
    AppendOnly,
}

pub fn reclamation_policy() -> ReclamationPolicy {
    ReclamationPolicy::AppendOnly
}

/// Append-only historical slot identity allocator.
///
/// Ids increase monotonically and are never reused: [`allocate`](Self::allocate)
/// hands out the next ticket, [`retire`](Self::retire) tombstones it, and
/// [`resolve`](Self::resolve) maps old evidence to the tombstone rather than
/// to whatever a recycled id would now mean.
pub struct SlotIdentityAllocator {
    pub(super) max_id: u32,
    pub(super) next: u32,
    pub(super) retired: BTreeSet<u32>,
}

/// What old evidence sees when it names a slot id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotIdentity {
    Active,
    Retired,
    /// The ticket was consumed but storage creation failed, so no live
    /// identity ever existed for it. Distinct from [`SlotIdentity::Active`]:
    /// callers must not treat it as live, and [`TicketAllocator::retire`]
    /// leaves it untouched (nothing to tombstone).
    ConsumedWithoutIdentity,
    Unknown,
}

impl SlotIdentity {
    pub fn is_retired(self) -> bool {
        matches!(self, Self::Retired)
    }
}

/// Lifetime identity exhaustion. Always names the resource.
#[derive(Debug, PartialEq, Eq)]
pub enum SlotIdentityError {
    Exhausted { wanted: u32, budget: u32 },
}

impl std::fmt::Display for SlotIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exhausted { wanted, budget } => write!(
                f,
                "slots/lifetime budget exhausted: ticket {wanted} exceeds max id {budget}"
            ),
        }
    }
}

impl std::error::Error for SlotIdentityError {}

impl SlotIdentityAllocator {
    pub fn new(lifetime_max_id: u32) -> Self {
        Self {
            max_id: lifetime_max_id,
            next: 0,
            retired: BTreeSet::new(),
        }
    }

    pub fn allocate(&mut self) -> Result<u32, SlotIdentityError> {
        if self.next > self.max_id {
            return Err(SlotIdentityError::Exhausted {
                wanted: self.next,
                budget: self.max_id,
            });
        }
        let id = self.next;
        self.next += 1;
        Ok(id)
    }

    pub fn retire(&mut self, id: u32) {
        if id < self.next {
            self.retired.insert(id);
        }
    }

    pub fn resolve(&self, id: u32) -> SlotIdentity {
        if id >= self.next {
            SlotIdentity::Unknown
        } else if self.retired.contains(&id) {
            SlotIdentity::Retired
        } else {
            SlotIdentity::Active
        }
    }
}

/// Separated attach, program-load and teardown cost (E05/E11).
///
/// `links` counts one entry-plus-return link pair per admitted endpoint.
/// Sharing map values across endpoints never removes link cost: every
/// endpoint still attaches and detaches its own probes.
pub struct AttachCost {
    pub links: u64,
    pub program_loads: u64,
    pub teardown_steps: u64,
    pub map_value_sharing_removes_link_cost: bool,
}

impl AttachCost {
    pub fn for_endpoints(endpoints: u64) -> Self {
        Self {
            links: endpoints,
            program_loads: u64::from(endpoints > 0) * 2,
            teardown_steps: endpoints * 2,
            map_value_sharing_removes_link_cost: false,
        }
    }
}

/// Published admission envelope. Broader admission stays unqualified.
pub fn admission_envelope() -> String {
    format!(
        "stats_slots={MAX_SLOTS} start_inflight={START_ENTRIES} rv_keys={RV_ENTRIES} \
         descriptors={MAX_DESCRIPTORS} broader_admission=unqualified",
    )
}
