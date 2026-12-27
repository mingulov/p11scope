//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Fixed resource bookkeeping. IDs and roles grant no semantic authority.
//!
//! The caller prepays this table's one allocation before construction. Each
//! physical membership moves its own charge into the table before insertion;
//! removing one role never releases a surviving sibling's storage charge.

use std::mem::size_of;

mod index;
mod insert;
mod merge;
mod queries;
mod release_roles;
mod release_single;

const ROLES: usize = 5;

/// Intrusive-index capacity (conservative cutoff 13,106 indexed,
/// 13,107 linear, controller-approved): tables at or below this stay
/// indexed, including the production 4,096-slot staging table. The
/// encoding itself could cover 13,107 (max code 65,534 below the
/// 65,535 sentinel); the cutoff stays one slot conservative. Only
/// capacities past it keep the linear scans; no table today is one.
/// This bound sizes no memory: the slot layout, bucket count and
/// prepaid allocation are unchanged.
const MAX_INDEXED: usize = (u16::MAX as usize - 1) / ROLES;
/// Chain buckets per index (the key and id indexes share the shape).
/// At most five memberships per slot hash here; at staging capacity
/// the average key chain stays near twenty entries.
const INDEX_BUCKETS: usize = 1_024;
/// Empty chain head/link: outside the node-code range.
const INDEX_NONE: u16 = u16::MAX;
/// Empty occupied-list head/link: outside every slot index. The
/// occupied list spans unindexed tables too, so its links are `u32`
/// (the `u16` node codes stop at `MAX_INDEXED`).
const OCC_NONE: u32 = u32::MAX;
/// Link planes inside each slot: key chains and id chains.
const KEY_LINKS: usize = 0;
const ID_LINKS: usize = 1;

/// Chain-node code: `slot * ROLES + lane`. Slots below `MAX_INDEXED`
/// keep every code below `INDEX_NONE` (13,106 slots × 5 lanes).
fn node_code(slot: usize, lane: usize) -> u16 {
    debug_assert!(slot < MAX_INDEXED && lane < ROLES);
    (slot * ROLES + lane) as u16
}

fn node_slot(code: u16) -> usize {
    usize::from(code) / ROLES
}

fn node_lane(code: u16) -> usize {
    usize::from(code) % ROLES
}

/// Occupied-list link for `slot`: every allocatable table fits the
/// `u32` link range (a wider table is unallocatable).
fn occ_link(slot: usize) -> u32 {
    debug_assert!(slot < OCC_NONE as usize);
    slot as u32
}

/// Deterministic Fx-style hash for the intrusive index. The seed and
/// finalizer are fixed, so chain shapes are stable across runs and the
/// lookup bound is a stable property, not luck. The finalizer avalanches
/// the low bits: bucket selection uses `hash % INDEX_BUCKETS`, and
/// production keys are sequential tickets, ordinals and reservation IDs,
/// which the bare Fx rounds cluster into 32 buckets; the finalizer
/// spreads 4,096 sequential entries over ~1,000 buckets instead.
fn index_hash(parts: &[u64]) -> u64 {
    const SEED: u64 = 0x51_7c_c1_b7_27_22_0a_95;
    let mut hash = SEED;
    for part in parts {
        hash = hash.wrapping_add(*part);
        hash = hash.rotate_left(5).wrapping_mul(SEED);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    hash ^= hash >> 33;
    hash
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Raw,
    H8Open,
    Model,
    H9Staged,
    Association,
}

impl Role {
    fn index(self) -> usize {
        self as usize
    }

    #[cfg(test)]
    const ALL: [Role; ROLES] = [
        Role::Raw,
        Role::H8Open,
        Role::Model,
        Role::H9Staged,
        Role::Association,
    ];

    #[cfg(test)]
    fn at(lane: usize) -> Role {
        Self::ALL[lane]
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct RoleKey {
    pub(super) namespace: u64,
    pub(super) value: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ReservationId(u64);

impl std::fmt::Debug for ReservationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReservationId(<private>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    Full,
    Replay,
    Foreign,
}

struct Membership<C> {
    key: RoleKey,
    bytes: usize,
    charge: C,
}

struct Operation<C> {
    // At most one provisional reservation per role can later merge here.
    // Keeping these aliases makes an already owned provenance token stable.
    aliases: [Option<ReservationId>; ROLES],
    roles: [Option<Membership<C>>; ROLES],
}

/// One table slot: the operation plus its intrusive-index links. The
/// links live in the prepaid slot allocation (not in the table
/// struct), so the index adds no stack pressure however the table is
/// held: construction chains already nest ~2 MB deep in debug builds.
struct TableSlot<C> {
    operation: Option<Operation<C>>,
    /// Chain links per (link plane, lane): meaningful while the slot
    /// is occupied (key plane per role lane, id plane per alias lane).
    next: [[u16; ROLES]; 2],
    /// Free-list link: meaningful only while the slot is vacant.
    free_next: u16,
    /// Occupied-list links: meaningful only while the slot holds an
    /// operation (exactly the complement of the free list). The void
    /// sweep walks these, so vacant capacity costs it no visits.
    occ_prev: u32,
    occ_next: u32,
}

impl<C> TableSlot<C> {
    fn vacant() -> Self {
        Self {
            operation: None,
            next: [[INDEX_NONE; ROLES]; 2],
            free_next: INDEX_NONE,
            occ_prev: OCC_NONE,
            occ_next: OCC_NONE,
        }
    }
}

/// Resumable cursor for the budgeted role sweep (`release_role_step`).
/// Occupied slots advance in list order (`None` resumes at the head);
/// chain unlinks resume from their predecessor or retained splice
/// position when a credit's leaf budget runs out. The table stays
/// lookup-consistent across yields (a removed membership reads absent,
/// a dangling alias node is skipped), but the caller must not insert,
/// merge or transfer until the sweep completes.
pub(super) struct ReleaseRoleCursor {
    next_occ: Option<u32>,
    pending_key: Option<PendingKeyUnlink>,
    pending_alias_slot: Option<usize>,
    pending_alias_lane: usize,
    pending_alias_unlink: Option<PendingUnlink>,
    pending_alias_ids: [Option<ReservationId>; ROLES],
}

struct PendingUnlink {
    plane: usize,
    bucket: usize,
    node: u16,
    prev: u16,
    /// True when the splice position is found but its
    /// target-successor load still owns one leaf unit: the next step
    /// reads the successor and completes the splice.
    splice_ready: bool,
}

/// One charged slot snapshot: the retained key for the visited role
/// (if any), occupancy, other-role vacancy, aliases, and the
/// occupied-list neighbors (retained for the sweep's advance and
/// vacancy unlink, never re-read).
struct SlotSnapshot {
    key: Option<RoleKey>,
    occupied: bool,
    other_vacant: bool,
    aliases: [Option<ReservationId>; ROLES],
    occ_prev: u32,
    occ_next: u32,
}

/// One swept membership's key unlink with its visit snapshot: the
/// slot, whether it vacates once this membership leaves, its aliases
/// for the alias-unlink queue, and its occupied-list neighbors for
/// the vacancy unlink. Retained (never re-read) across yields.
struct PendingKeyUnlink {
    unlink: PendingUnlink,
    slot: usize,
    other_vacant: bool,
    aliases: [Option<ReservationId>; ROLES],
    occ_prev: u32,
    occ_next: u32,
}

impl ReleaseRoleCursor {
    pub(super) fn new() -> Self {
        Self {
            next_occ: None,
            pending_key: None,
            pending_alias_slot: None,
            pending_alias_lane: 0,
            pending_alias_unlink: None,
            pending_alias_ids: [None; ROLES],
        }
    }
}

/// Pre-debit leaf budget: every budgeted leaf charges BEFORE its
/// read through [`LeafBudget::try_charge`]. When exhausted, the read
/// MUST NOT execute (the caller yields without loading). Shared
/// across reservation head/next/inspect reads, sweep slot visits,
/// staged-disposal feed visits/heads, edge invalidation pops and
/// association ledger chain reads, so no path can underdebit by
/// post-counting. At most one leaf per unit.
#[derive(Debug)]
pub(crate) struct LeafBudget {
    remaining: usize,
    spent: usize,
}

impl LeafBudget {
    pub(crate) fn new(budget: usize) -> Self {
        Self {
            remaining: budget,
            spent: 0,
        }
    }

    /// Charge one leaf before its read. Returns false WITHOUT
    /// charging when exhausted: the caller must yield without
    /// performing the read.
    pub(crate) fn try_charge(&mut self) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        self.spent += 1;
        true
    }

    /// Charge `n` leaves at once before a bounded atomic region
    /// (e.g., a non-retiring head's edge + key-use + mint walks, whose
    /// worst case is proven below the credit). Returns false WITHOUT
    /// charging anything when fewer than `n` remain: the caller must
    /// yield without starting the region (retry with a fresh credit).
    /// Overcharges when the region uses fewer than `n` reads
    /// (`reads <= spent` still holds); the property test pins the
    /// worst case so the bound never silently goes stale.
    pub(crate) fn try_charge_n(&mut self, n: usize) -> bool {
        if self.remaining < n {
            return false;
        }
        self.remaining -= n;
        self.spent += n;
        true
    }

    pub(crate) fn spent(&self) -> usize {
        self.spent
    }

    pub(crate) fn remaining(&self) -> usize {
        self.remaining
    }
}

/// Resumable cursor for one budgeted mint-preflight walk: proves a
/// fresh key absent (miss) or finds it taken (hit) one leaf per unit
/// through the shared pre-debit gate (bucket-head load, candidate
/// inspection, next-link load, linear slot visit). Read-only: the
/// caller inserts after a miss. The caller must not insert, merge or
/// transfer until the walk completes (a hit restarts with a fresh
/// key, since fresh tickets cannot collide without interleave).
pub(super) struct MintWalkCursor {
    role: Role,
    key: RoleKey,
    state: MintWalkState,
}

#[derive(Debug, Clone, Copy)]
enum MintWalkState {
    FindingHead { bucket: usize },
    FindingInspect { bucket: usize, current: u16 },
    FindingNext { bucket: usize, current: u16 },
    FindingLinear { next_slot: usize },
    Miss,
    Hit,
}

/// Budgeted free-slot pop outcome: `Yield` (no credit: retry with
/// fresh credit, nothing popped), `Full` (no vacant slot: refuse),
/// or the popped slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FreePopOutcome {
    Yield,
    Full,
    Slot(usize),
}

/// Resumable cursor for one budgeted membership release: the
/// stranded-staged disposal walks a held head's chain without
/// exceeding its credit. Each chain-dependent read (bucket-head
/// load, candidate inspection, next-link/successor load) costs one
/// leaf unit via the shared pre-debit gate; the table stays
/// lookup-consistent across yields (a removed membership reads
/// absent) and the caller must not insert, merge or transfer until
/// the release completes.
pub(super) struct SingleReleaseCursor<C> {
    role: Role,
    key: RoleKey,
    state: SingleReleaseState<C>,
}

enum SingleReleaseState<C> {
    FindingHead {
        bucket: usize,
    },
    FindingInspect {
        bucket: usize,
        current: u16,
        prev: u16,
    },
    FindingNext {
        bucket: usize,
        current: u16,
        prev: u16,
    },
    FindingLinear {
        next_slot: usize,
    },
    UnlinkingKey {
        slot: usize,
        prev: u16,
        bucket: usize,
        node: u16,
        result: Option<(usize, C)>,
        other_vacant: bool,
        aliases: [Option<ReservationId>; ROLES],
        occ_prev: u32,
        occ_next: u32,
    },
    UnlinkingAliases {
        slot: usize,
        aliases: [Option<ReservationId>; ROLES],
        lane: usize,
        pending: Option<PendingUnlink>,
        result: Option<(usize, C)>,
    },
    Done,
}

pub(super) struct ReservationTable<C> {
    slots: Vec<TableSlot<C>>,
    next: u64,
    live: usize,
    bytes: usize,
    populations: [usize; ROLES],
    /// Intrusive lookup index: hash-chain heads over the slot array.
    /// Heads stay inline (4 KiB); the links live inside the slots, so
    /// the table keeps its exact single prepaid allocation and adds
    /// negligible stack pressure. Chain nodes are (slot, lane) codes;
    /// every membership and alias is linked exactly while present.
    /// Tables past `MAX_INDEXED` (codes past the `u16` link range)
    /// ignore the index and keep the linear scans.
    key_heads: [u16; INDEX_BUCKETS],
    id_heads: [u16; INDEX_BUCKETS],
    /// Intrusive free list head: per-slot links live in the slots. A
    /// slot is listed exactly while vacant.
    free_head: u16,
    /// Intrusive occupied-list head and tail: per-slot links live in
    /// the slots. A slot is listed exactly while it holds an operation
    /// (every table, indexed or not), in insertion order; the void
    /// sweep walks this list instead of the slot array, so vacant
    /// capacity costs it no visits.
    occ_head: u32,
    occ_tail: u32,
    /// Test-only lookup cost counter: slot visits across
    /// `key_slot`, `id_slot` and free-slot searches.
    #[cfg(test)]
    test_slot_visits: std::cell::Cell<usize>,
    /// Test-only unified leaf counter: every budgeted leaf read
    /// (head, inspect, next/successor, sweep/scan slot visit) across
    /// `release_single_step` and `release_role_step`. Incremented
    /// inside the single pre-debit gate alongside the debit, so the
    /// reported `spent` must equal this count on every step and no
    /// budgeted read can bypass it without bypassing the gate (which
    /// the accessor-only test forbids).
    #[cfg(test)]
    test_leaf_reads: std::cell::Cell<usize>,
    /// Test-only sync-walk counter: head/inspect/next/link reads of
    /// the synchronous lookup paths (`key_slot`, `id_slot`, free
    /// search/pop), counted with budgeted-split semantics (1 head +
    /// 1 inspect + 1 next-link per node). Read only by the
    /// round-5 mint twins: the budgeted disposal must never walk
    /// synchronously, so its per-poll count is zero after the fix.
    #[cfg(test)]
    test_preflight_reads: std::cell::Cell<usize>,
}

#[cfg(test)]
mod tests;
