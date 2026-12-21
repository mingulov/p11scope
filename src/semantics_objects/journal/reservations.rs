//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixed resource bookkeeping. IDs and roles grant no semantic authority.
//!
//! The caller prepays this table's one allocation before construction. Each
//! physical membership moves its own charge into the table before insertion;
//! removing one role never releases a surviving sibling's storage charge.

use std::mem::size_of;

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

    const ALL: [Role; ROLES] = [
        Role::Raw,
        Role::H8Open,
        Role::Model,
        Role::H9Staged,
        Role::Association,
    ];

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

impl<C> ReservationTable<C> {
    pub(super) fn allocation_bytes(capacity: usize) -> Option<usize> {
        capacity.checked_mul(size_of::<TableSlot<C>>())
    }

    pub(super) fn try_new(capacity: usize) -> Result<Self, std::collections::TryReserveError> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(capacity)?;
        slots.resize_with(capacity, TableSlot::vacant);
        // The free chain pops slot 0 first, matching the linear
        // first-vacant order on a fresh table.
        let mut free_head = INDEX_NONE;
        if capacity <= MAX_INDEXED {
            let mut prev = INDEX_NONE;
            for (at, slot) in slots.iter_mut().enumerate().rev() {
                slot.free_next = prev;
                prev = at as u16;
            }
            free_head = prev;
        }
        Ok(Self {
            slots,
            next: 0,
            live: 0,
            bytes: 0,
            populations: [0; ROLES],
            key_heads: [INDEX_NONE; INDEX_BUCKETS],
            id_heads: [INDEX_NONE; INDEX_BUCKETS],
            free_head,
            occ_head: OCC_NONE,
            occ_tail: OCC_NONE,
            #[cfg(test)]
            test_slot_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            test_leaf_reads: std::cell::Cell::new(0),
            #[cfg(test)]
            test_preflight_reads: std::cell::Cell::new(0),
        })
    }

    /// Whether the intrusive index covers this table.
    fn indexed(&self) -> bool {
        self.slots.len() <= MAX_INDEXED
    }

    fn key_bucket(role: Role, key: RoleKey) -> usize {
        index_hash(&[role.index() as u64, key.namespace, key.value]) as usize % INDEX_BUCKETS
    }

    fn id_bucket(id: ReservationId) -> usize {
        index_hash(&[id.0]) as usize % INDEX_BUCKETS
    }

    /// The single budgeted-read gate for reservation leaves: charge
    /// first via `budget`, then load. Returns `None` WITHOUT loading
    /// when the credit is exhausted. Every budgeted head, inspect,
    /// next/successor and slot-visit read goes through these three
    /// methods (one gate, shared across key/ID planes and lookup /
    /// unlink / sweep paths); direct indexing in budgeted paths is
    /// forbidden (see the accessor-only test). Writes (splices,
    /// takes, free-list links) cost nothing: they perform no
    /// chain-dependent read.
    fn budgeted_head(&self, plane: usize, bucket: usize, budget: &mut LeafBudget) -> Option<u16> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        let heads = if plane == KEY_LINKS {
            &self.key_heads
        } else {
            &self.id_heads
        };
        Some(heads[bucket])
    }

    /// Budgeted next-link / successor load through the single gate.
    fn budgeted_next(
        &self,
        slot: usize,
        plane: usize,
        lane: usize,
        budget: &mut LeafBudget,
    ) -> Option<u16> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(self.slots[slot].next[plane][lane])
    }

    /// Budgeted occupied-list head load through the single gate: the
    /// first occupied slot, if any. Billed like an index-head load.
    fn budgeted_occ_head(&self, budget: &mut LeafBudget) -> Option<u32> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(self.occ_head)
    }

    /// Budgeted candidate inspection through the single gate: whether
    /// the node at (`slot`, `lane`) owns `role`/`key`.
    fn budgeted_match(
        &self,
        slot: usize,
        lane: usize,
        role: Role,
        key: RoleKey,
        budget: &mut LeafBudget,
    ) -> Option<bool> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(
            lane == role.index()
                && self.slots[slot]
                    .operation
                    .as_ref()
                    .is_some_and(|op| op.roles[lane].as_ref().is_some_and(|m| m.key == key)),
        )
    }

    /// Budgeted sweep/scan slot visit through the single gate: the
    /// retained key for `role` at `at`, if any.
    fn budgeted_slot_key(
        &self,
        at: usize,
        role: Role,
        budget: &mut LeafBudget,
    ) -> Option<Option<RoleKey>> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        Some(
            self.slots[at]
                .operation
                .as_ref()
                .and_then(|op| op.roles[role.index()].as_ref())
                .map(|member| member.key),
        )
    }

    /// Budgeted sweep/scan slot snapshot through the single gate: one
    /// charged slot access (1 leaf), including the occupied-list
    /// neighbors. The caller retains the snapshot across yields, so
    /// later vacancy, alias and advance decisions never re-read the
    /// slot.
    fn budgeted_slot_snapshot(
        &self,
        at: usize,
        role: Role,
        budget: &mut LeafBudget,
    ) -> Option<SlotSnapshot> {
        if !budget.try_charge() {
            return None;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        let operation = self.slots[at].operation.as_ref();
        Some(SlotSnapshot {
            key: operation
                .and_then(|op| op.roles[role.index()].as_ref())
                .map(|member| member.key),
            occupied: operation.is_some(),
            other_vacant: operation.is_none_or(|op| {
                op.roles
                    .iter()
                    .enumerate()
                    .all(|(lane, member)| lane == role.index() || member.is_none())
            }),
            aliases: operation.map_or([None; ROLES], |op| op.aliases),
            occ_prev: self.slots[at].occ_prev,
            occ_next: self.slots[at].occ_next,
        })
    }

    /// Push a node onto its bucket chain. State is taken explicitly
    /// so maintenance sites can sequence their own borrows.
    fn chain_link(
        heads: &mut [u16; INDEX_BUCKETS],
        slots: &mut [TableSlot<C>],
        plane: usize,
        bucket: usize,
        node: u16,
    ) {
        slots[node_slot(node)].next[plane][node_lane(node)] = heads[bucket];
        heads[bucket] = node;
    }

    /// Drop a node from its bucket chain. The node must be linked:
    /// every present membership and alias is linked exactly once.
    fn chain_unlink(
        heads: &mut [u16; INDEX_BUCKETS],
        slots: &mut [TableSlot<C>],
        plane: usize,
        bucket: usize,
        node: u16,
    ) {
        if heads[bucket] == node {
            heads[bucket] = slots[node_slot(node)].next[plane][node_lane(node)];
            return;
        }
        let mut prev = heads[bucket];
        loop {
            assert_ne!(prev, INDEX_NONE, "indexed node linked");
            let next = slots[node_slot(prev)].next[plane][node_lane(prev)];
            if next == node {
                slots[node_slot(prev)].next[plane][node_lane(prev)] =
                    slots[node_slot(node)].next[plane][node_lane(node)];
                return;
            }
            prev = next;
        }
    }

    /// Resumable chain unlink through the single pre-debit gate
    /// (`INDEX_NONE` in `prev` starts at the head, `splice_ready`
    /// completes a retained splice). Drives at most the remaining
    /// `budget` leaves this call (head, predecessor and
    /// target-successor loads, one unit each, never beyond
    /// exhaustion: a refused charge yields WITHOUT loading). Returns
    /// whether the splice completed. When the budget ends at the
    /// discovered splice position, the unlink yields with
    /// `splice_ready` set and the chain unchanged, so the next
    /// step's successor load is exact.
    fn chain_unlink_step(&mut self, pending: &mut PendingUnlink, budget: &mut LeafBudget) -> bool {
        if pending.splice_ready {
            let target_slot = node_slot(pending.node);
            let target_lane = node_lane(pending.node);
            let plane = pending.plane;
            let Some(successor) = self.budgeted_next(target_slot, plane, target_lane, budget)
            else {
                return false;
            };
            if pending.prev == INDEX_NONE {
                let heads = if plane == KEY_LINKS {
                    &mut self.key_heads
                } else {
                    &mut self.id_heads
                };
                heads[pending.bucket] = successor;
            } else {
                let prev_slot = node_slot(pending.prev);
                let prev_lane = node_lane(pending.prev);
                self.slots[prev_slot].next[plane][prev_lane] = successor;
            }
            pending.splice_ready = false;
            return true;
        }
        if pending.prev == INDEX_NONE {
            let plane = pending.plane;
            let bucket = pending.bucket;
            let Some(head) = self.budgeted_head(plane, bucket, budget) else {
                return false;
            };
            if head == pending.node {
                let target_slot = node_slot(pending.node);
                let target_lane = node_lane(pending.node);
                let Some(successor) = self.budgeted_next(target_slot, plane, target_lane, budget)
                else {
                    pending.splice_ready = true;
                    return false;
                };
                let heads = if plane == KEY_LINKS {
                    &mut self.key_heads
                } else {
                    &mut self.id_heads
                };
                heads[bucket] = successor;
                return true;
            }
            pending.prev = head;
            assert_ne!(pending.prev, INDEX_NONE, "indexed node linked");
            if budget.remaining() == 0 {
                return false;
            }
        }
        loop {
            let prev_slot = node_slot(pending.prev);
            let prev_lane = node_lane(pending.prev);
            let plane = pending.plane;
            let Some(next) = self.budgeted_next(prev_slot, plane, prev_lane, budget) else {
                return false;
            };
            if next == pending.node {
                let node_slot = node_slot(pending.node);
                let node_lane = node_lane(pending.node);
                let Some(successor) = self.budgeted_next(node_slot, plane, node_lane, budget)
                else {
                    pending.splice_ready = true;
                    return false;
                };
                self.slots[prev_slot].next[plane][prev_lane] = successor;
                return true;
            }
            pending.prev = next;
            assert_ne!(pending.prev, INDEX_NONE, "indexed node linked");
            if budget.remaining() == 0 {
                return false;
            }
        }
    }

    /// Append a fresh operation to the occupied list, keeping
    /// insertion order. State is taken explicitly so maintenance sites
    /// can sequence their own borrows.
    fn occ_push(head: &mut u32, tail: &mut u32, slots: &mut [TableSlot<C>], at: usize) {
        debug_assert!(
            slots[at].occ_prev == OCC_NONE && slots[at].occ_next == OCC_NONE,
            "a fresh operation links exactly once"
        );
        let node = occ_link(at);
        slots[at].occ_prev = *tail;
        if *tail != OCC_NONE {
            slots[*tail as usize].occ_next = node;
        } else {
            *head = node;
        }
        *tail = node;
    }

    /// Drop a vacated slot from the occupied list with its retained
    /// neighbors (no reads: the caller snapshotted them at the charged
    /// visit). Writes only, like splices.
    fn occ_unlink_known(
        head: &mut u32,
        tail: &mut u32,
        slots: &mut [TableSlot<C>],
        at: usize,
        prev: u32,
        next: u32,
    ) {
        if prev == OCC_NONE {
            *head = next;
        } else {
            slots[prev as usize].occ_next = next;
        }
        if next == OCC_NONE {
            *tail = prev;
        } else {
            slots[next as usize].occ_prev = prev;
        }
        slots[at].occ_prev = OCC_NONE;
        slots[at].occ_next = OCC_NONE;
    }

    /// Drop a vacated slot from the occupied list (synchronous paths,
    /// which read links unbilled like the synchronous chain unlink).
    fn occ_unlink(head: &mut u32, tail: &mut u32, slots: &mut [TableSlot<C>], at: usize) {
        let prev = slots[at].occ_prev;
        let next = slots[at].occ_next;
        debug_assert!(
            (prev == OCC_NONE) == (*head == occ_link(at)),
            "the head agrees with the unlinked slot"
        );
        debug_assert!(
            (next == OCC_NONE) == (*tail == occ_link(at)),
            "the tail agrees with the unlinked slot"
        );
        Self::occ_unlink_known(head, tail, slots, at, prev, next);
    }

    /// Pop the first vacant slot from the intrusive free list.
    fn free_pop(head: &mut u16, slots: &mut [TableSlot<C>]) -> Option<usize> {
        let at = *head;
        if at == INDEX_NONE {
            return None;
        }
        *head = slots[at as usize].free_next;
        slots[at as usize].free_next = INDEX_NONE;
        Some(at as usize)
    }

    /// Return a vacated slot to the intrusive free list.
    fn free_push(head: &mut u16, slots: &mut [TableSlot<C>], at: usize) {
        slots[at].free_next = *head;
        *head = at as u16;
    }

    /// Restore one popped slot to the intrusive free list after a
    /// refused commit: the pop's head advance is undone exactly (no
    /// yield or table mutation may run between the pop and this
    /// call, so the head is unchanged and the push restores it). A
    /// write only: no chain-dependent read, no gate charge.
    pub(super) fn free_restore(&mut self, at: usize) {
        debug_assert!(
            self.slots[at].operation.is_none(),
            "only a popped vacancy restores"
        );
        // Unindexed tables scanned (no list pop), so nothing restores.
        if !self.indexed() {
            return;
        }
        Self::free_push(&mut self.free_head, &mut self.slots, at);
    }

    pub(super) fn census(&self) -> usize {
        self.live
    }
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }
    pub(super) fn population(&self, role: Role) -> usize {
        self.populations[role.index()]
    }

    /// Test-only sum of one role's retained member bytes.
    #[cfg(test)]
    pub(super) fn role_bytes_for_test(&self, role: Role) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| {
                slot.operation.as_ref()?.roles[role.index()]
                    .as_ref()
                    .map(|member| member.bytes)
            })
            .sum()
    }

    /// Test-only read of the lookup cost counter.
    #[cfg(test)]
    pub(super) fn test_slot_visits_for_test(&self) -> usize {
        self.test_slot_visits.get()
    }

    /// Test-only reset of the lookup cost counter.
    #[cfg(test)]
    pub(super) fn reset_test_slot_visits_for_test(&self) {
        self.test_slot_visits.set(0);
    }

    /// Test-only read of the unified budgeted-leaf counter.
    #[cfg(test)]
    pub(super) fn test_leaf_reads_for_test(&self) -> usize {
        self.test_leaf_reads.get()
    }

    /// Test-only reset of the unified budgeted-leaf counter.
    #[cfg(test)]
    pub(super) fn reset_test_leaf_reads_for_test(&self) {
        self.test_leaf_reads.set(0);
    }

    /// Test-only add to the unified budgeted-leaf counter: the ledger
    /// commit charges its two index-link head reads through the gate
    /// and reports both here alongside the debit.
    #[cfg(test)]
    pub(super) fn add_test_leaf_reads_for_test(&self, leaves: usize) {
        self.test_leaf_reads
            .set(self.test_leaf_reads.get() + leaves);
    }

    /// Test-only read of the sync-walk counter.
    #[cfg(test)]
    pub(super) fn test_preflight_reads_for_test(&self) -> usize {
        self.test_preflight_reads.get()
    }

    /// Test-only reset of the sync-walk counter.
    #[cfg(test)]
    pub(super) fn reset_test_preflight_reads_for_test(&self) {
        self.test_preflight_reads.set(0);
    }

    /// Test-only bucket for a model key: lets a high-occupancy twin
    /// brute-force survivors colliding with a staged head's bucket.
    #[cfg(test)]
    pub(crate) fn model_bucket_for_test(value: u64) -> usize {
        Self::key_bucket(
            Role::Model,
            RoleKey {
                namespace: 0,
                value,
            },
        )
    }

    /// Test-only bucket for a staged key: the held head's own bucket,
    /// so colliding survivors can be posed around it.
    #[cfg(test)]
    pub(crate) fn staged_bucket_for_test(namespace: u64, value: u64) -> usize {
        Self::key_bucket(Role::H9Staged, RoleKey { namespace, value })
    }

    /// Test-only bucket for a fallback association ticket: lets a
    /// churn twin pose retained tickets colliding with a mint's
    /// bucket. Tickets live in namespace zero under the Association
    /// role, exactly like [`StagingLedger::mint_keyassoc`].
    #[cfg(test)]
    pub(crate) fn assoc_bucket_for_test(ticket: u64) -> usize {
        Self::key_bucket(
            Role::Association,
            RoleKey {
                namespace: 0,
                value: ticket,
            },
        )
    }

    /// Test-only list of retained staged keys: the machine twin finds
    /// the held head's key among them.
    #[cfg(test)]
    pub(super) fn staged_keys_for_test(&self) -> Vec<RoleKey> {
        self.slots
            .iter()
            .filter_map(|slot| {
                slot.operation.as_ref()?.roles[Role::H9Staged.index()]
                    .as_ref()
                    .map(|member| member.key)
            })
            .collect()
    }

    pub(super) fn reservation(&self, role: Role, key: RoleKey) -> Option<ReservationId> {
        let at = self.key_slot(role, key)?;
        self.slots[at].operation.as_ref()?.aliases[0]
    }

    pub(super) fn member_bytes(&self, role: Role, key: RoleKey) -> Option<usize> {
        let at = self.key_slot(role, key)?;
        self.slots[at].operation.as_ref()?.roles[role.index()]
            .as_ref()
            .map(|member| member.bytes)
    }

    /// Read one original operation after its H8 lookup. A completed fallback
    /// may release neither an outstanding raw copy nor a converted model call.
    pub(super) fn unconverted_staging(
        &self,
        open: RoleKey,
        staged: RoleKey,
        reservation: ReservationId,
    ) -> bool {
        let Some(at) = self.key_slot(Role::H8Open, open) else {
            return false;
        };
        let operation = self.slots[at]
            .operation
            .as_ref()
            .expect("retained H8 membership");
        operation.aliases.contains(&Some(reservation))
            && operation.roles[Role::H9Staged.index()]
                .as_ref()
                .is_some_and(|member| member.key == staged)
            && operation.roles[Role::Raw.index()].is_none()
            && operation.roles[Role::Model.index()].is_none()
    }

    /// Read the original H8 operation without acquiring/releasing any role.
    /// `staged` is present only for a genuine already-staged H3 original.
    pub(super) fn unconverted_original(
        &self,
        open: RoleKey,
        reservation: ReservationId,
        staged: Option<RoleKey>,
    ) -> bool {
        let Some(at) = self.key_slot(Role::H8Open, open) else {
            return false;
        };
        let operation = self.slots[at]
            .operation
            .as_ref()
            .expect("retained H8 membership");
        operation.aliases.contains(&Some(reservation))
            && operation.roles[Role::H9Staged.index()]
                .as_ref()
                .map(|member| member.key)
                == staged
            && operation.roles[Role::Raw.index()].is_none()
            && operation.roles[Role::Model.index()].is_none()
    }

    pub(super) fn release_role(&mut self, role: Role) {
        // Synchronous callers drain the same budgeted sweep without
        // yielding: each internal step still honors the leaf budget.
        let mut cursor = ReleaseRoleCursor::new();
        loop {
            let mut gate = LeafBudget::new(64);
            if self.release_role_step(role, &mut cursor, &mut gate) {
                break;
            }
        }
    }

    /// One budgeted sweep step over `role` through the shared
    /// pre-debit `gate` (occupied-slot visits plus chain-link reads:
    /// list-head, bucket-head, predecessor and target-successor
    /// loads, one unit each, never beyond exhaustion). Vacant slots
    /// are never visited. Returns whether the sweep completed. The
    /// caller holds `cursor` across steps and must not insert, merge
    /// or transfer until completion.
    pub(super) fn release_role_step(
        &mut self,
        role: Role,
        cursor: &mut ReleaseRoleCursor,
        gate: &mut LeafBudget,
    ) -> bool {
        let indexed = self.indexed();
        loop {
            if gate.remaining() == 0 {
                return false;
            }
            if let Some(mut pending) = cursor.pending_alias_unlink.take() {
                let done = self.chain_unlink_step(&mut pending, gate);
                if !done {
                    cursor.pending_alias_unlink = Some(pending);
                    return false;
                }
                cursor.pending_alias_lane += 1;
                continue;
            }
            if let Some(at) = cursor.pending_alias_slot {
                // The slot was cleared at vacate time; its aliases live in
                // the cursor snapshot until the free push. Unlink the next
                // present lane, or finish the slot when none remain.
                let mut advanced = false;
                while cursor.pending_alias_lane < ROLES {
                    let lane = cursor.pending_alias_lane;
                    if let Some(id) = cursor.pending_alias_ids[lane] {
                        cursor.pending_alias_unlink = Some(PendingUnlink {
                            plane: ID_LINKS,
                            bucket: Self::id_bucket(id),
                            node: node_code(at, lane),
                            prev: INDEX_NONE,
                            splice_ready: false,
                        });
                        advanced = true;
                        break;
                    }
                    cursor.pending_alias_lane += 1;
                }
                if !advanced {
                    if indexed {
                        Self::free_push(&mut self.free_head, &mut self.slots, at);
                    }
                    cursor.pending_alias_slot = None;
                    cursor.pending_alias_ids = [None; ROLES];
                }
                continue;
            }
            if let Some(mut pending) = cursor.pending_key.take() {
                let done = self.chain_unlink_step(&mut pending.unlink, gate);
                if !done {
                    cursor.pending_key = Some(pending);
                    return false;
                }
                // The advance past this slot was stashed at its visit.
                if pending.other_vacant {
                    self.clear_vacated_slot(
                        pending.slot,
                        cursor,
                        pending.aliases,
                        pending.occ_prev,
                        pending.occ_next,
                    );
                }
                continue;
            }
            let at = match cursor.next_occ {
                // A fresh sweep bills its list-head load like an
                // index-head load, then stashes it: a yield before the
                // first visit never re-reads the head.
                None => {
                    let Some(head) = self.budgeted_occ_head(gate) else {
                        return false;
                    };
                    if head == OCC_NONE {
                        return true;
                    }
                    cursor.next_occ = Some(head);
                    head as usize
                }
                Some(next) => {
                    if next == OCC_NONE {
                        return true;
                    }
                    next as usize
                }
            };
            let Some(snapshot) = self.budgeted_slot_snapshot(at, role, gate) else {
                return false;
            };
            // Advance past this slot before its unlinks: later yields
            // resume beyond it, so the visit never repeats even when
            // its unlinks span credits.
            cursor.next_occ = Some(snapshot.occ_next);
            if let Some(key) = snapshot.key {
                let member = self.slots[at]
                    .operation
                    .as_mut()
                    .and_then(|operation| operation.roles[role.index()].take())
                    .expect("swept membership retained");
                self.populations[role.index()] -= 1;
                self.bytes -= member.bytes;
                drop(member);
                if indexed {
                    cursor.pending_key = Some(PendingKeyUnlink {
                        unlink: PendingUnlink {
                            plane: KEY_LINKS,
                            bucket: Self::key_bucket(role, key),
                            node: node_code(at, role.index()),
                            prev: INDEX_NONE,
                            splice_ready: false,
                        },
                        slot: at,
                        other_vacant: snapshot.other_vacant,
                        aliases: snapshot.aliases,
                        occ_prev: snapshot.occ_prev,
                        occ_next: snapshot.occ_next,
                    });
                    continue;
                }
                if snapshot.other_vacant {
                    self.clear_vacated_slot(
                        at,
                        cursor,
                        snapshot.aliases,
                        snapshot.occ_prev,
                        snapshot.occ_next,
                    );
                    continue;
                }
                continue;
            }
            if snapshot.occupied && snapshot.other_vacant {
                self.clear_vacated_slot(
                    at,
                    cursor,
                    snapshot.aliases,
                    snapshot.occ_prev,
                    snapshot.occ_next,
                );
            }
        }
    }

    /// Clear a vacated slot, drop it from the occupied list with its
    /// retained neighbors, and queue its retained alias unlinks in
    /// the cursor. The slot's chain links stay (dangling but linked)
    /// until each alias splice completes; lookups skip the cleared
    /// operation meanwhile. Unindexed tables never linked aliases, so
    /// they finish immediately. Reads nothing: vacancy, aliases and
    /// neighbors were snapshotted at the charged visit.
    fn clear_vacated_slot(
        &mut self,
        at: usize,
        cursor: &mut ReleaseRoleCursor,
        aliases: [Option<ReservationId>; ROLES],
        occ_prev: u32,
        occ_next: u32,
    ) {
        Self::occ_unlink_known(
            &mut self.occ_head,
            &mut self.occ_tail,
            &mut self.slots,
            at,
            occ_prev,
            occ_next,
        );
        self.slots[at].operation = None;
        self.live -= 1;
        if !self.indexed() {
            return;
        }
        cursor.pending_alias_slot = Some(at);
        cursor.pending_alias_lane = 0;
        cursor.pending_alias_ids = aliases;
    }

    fn key_slot(&self, role: Role, key: RoleKey) -> Option<usize> {
        if self.indexed() {
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            let mut code = self.key_heads[Self::key_bucket(role, key)];
            while code != INDEX_NONE {
                #[cfg(test)]
                self.test_slot_visits.set(self.test_slot_visits.get() + 1);
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                let slot = node_slot(code);
                let lane = node_lane(code);
                // Buckets mix lanes on collision: the node owns its own
                // lane's membership, so the lane must match exactly.
                if lane == role.index()
                    && self.slots[slot]
                        .operation
                        .as_ref()
                        .is_some_and(|operation| {
                            operation.roles[lane]
                                .as_ref()
                                .is_some_and(|member| member.key == key)
                        })
                {
                    return Some(slot);
                }
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                code = self.slots[slot].next[KEY_LINKS][lane];
            }
            return None;
        }
        self.slots.iter().position(|slot| {
            #[cfg(test)]
            self.test_slot_visits.set(self.test_slot_visits.get() + 1);
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            slot.operation.as_ref().is_some_and(|operation| {
                operation.roles[role.index()]
                    .as_ref()
                    .is_some_and(|member| member.key == key)
            })
        })
    }

    fn id_slot(&self, id: ReservationId) -> Option<usize> {
        if self.indexed() {
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            let mut code = self.id_heads[Self::id_bucket(id)];
            while code != INDEX_NONE {
                #[cfg(test)]
                self.test_slot_visits.set(self.test_slot_visits.get() + 1);
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                let slot = node_slot(code);
                let lane = node_lane(code);
                if self.slots[slot]
                    .operation
                    .as_ref()
                    .is_some_and(|operation| operation.aliases[lane] == Some(id))
                {
                    return Some(slot);
                }
                #[cfg(test)]
                self.test_preflight_reads
                    .set(self.test_preflight_reads.get() + 1);
                code = self.slots[slot].next[ID_LINKS][lane];
            }
            return None;
        }
        self.slots.iter().position(|slot| {
            #[cfg(test)]
            self.test_slot_visits.set(self.test_slot_visits.get() + 1);
            #[cfg(test)]
            self.test_preflight_reads
                .set(self.test_preflight_reads.get() + 1);
            slot.operation
                .as_ref()
                .is_some_and(|operation| operation.aliases.contains(&Some(id)))
        })
    }

    /// Test-only linear oracles: the old scan algorithms, kept pure
    /// (no cost counting) so the differential test can compare old
    /// against new on every lookup.
    #[cfg(test)]
    fn key_slot_linear_for_test(&self, role: Role, key: RoleKey) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.operation.as_ref().is_some_and(|operation| {
                operation.roles[role.index()]
                    .as_ref()
                    .is_some_and(|member| member.key == key)
            })
        })
    }

    #[cfg(test)]
    fn id_slot_linear_for_test(&self, id: ReservationId) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.operation
                .as_ref()
                .is_some_and(|operation| operation.aliases.contains(&Some(id)))
        })
    }

    /// Test-only indexed-lookup probes for the differential test.
    #[cfg(test)]
    pub(super) fn key_slot_for_test(&self, role: Role, key: RoleKey) -> Option<usize> {
        self.key_slot(role, key)
    }

    #[cfg(test)]
    pub(super) fn id_slot_for_test(&self, id: ReservationId) -> Option<usize> {
        self.id_slot(id)
    }

    /// Test-only free-list census: listed slots plus live operations
    /// always cover the table. The walk is fuel-capped, so a corrupt
    /// list fails loudly instead of hanging the test.
    #[cfg(test)]
    pub(super) fn free_list_len_for_test(&self) -> usize {
        if !self.indexed() {
            return self
                .slots
                .iter()
                .filter(|slot| slot.operation.is_none())
                .count();
        }
        let mut len = 0;
        let mut at = self.free_head;
        while at != INDEX_NONE && len <= self.slots.len() {
            len += 1;
            at = self.slots[at as usize].free_next;
        }
        len
    }

    /// IDs are never recycled. A previously minted ID is released only
    /// after its entire operation (including every merged alias/role) left
    /// the table; a reused physical slot does not revive that identity.
    pub(super) fn reservation_is_released(&self, id: ReservationId) -> bool {
        id.0 != 0 && id.0 <= self.next && self.id_slot(id).is_none()
    }

    pub(super) fn preflight(
        &self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: usize,
    ) -> Result<(), Refusal> {
        if self.key_slot(role, key).is_some() {
            return Err(Refusal::Replay);
        }
        if self.bytes.checked_add(bytes).is_none() {
            return Err(Refusal::Full);
        }
        match existing {
            Some(id) => {
                let at = self.id_slot(id).ok_or(Refusal::Foreign)?;
                if self.slots[at].operation.as_ref().unwrap().roles[role.index()].is_some() {
                    return Err(Refusal::Replay);
                }
            }
            None => {
                if self.live >= self.slots.len() || self.next.checked_add(1).is_none() {
                    return Err(Refusal::Full);
                }
            }
        }
        Ok(())
    }

    pub(super) fn insert(
        &mut self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: usize,
        charge: C,
    ) -> Result<ReservationId, Refusal> {
        self.preflight(role, key, existing, bytes)?;
        self.insert_prechecked(role, key, existing, bytes, charge)
    }

    /// Insert after a successful [`Self::preflight`] with no yield or
    /// table mutation between (the synchronous charge path): skips
    /// the second preflight's duplicate chain walks (one key walk, or
    /// one key plus one id walk when joining), halving mint reads.
    /// Callers that yield between preflight and insert must use
    /// [`Self::insert`] (which re-checks). The `existing` operation
    /// lookup for `at` still walks once (its index is needed).
    pub(super) fn insert_prechecked(
        &mut self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: usize,
        charge: C,
    ) -> Result<ReservationId, Refusal> {
        let at = match existing {
            Some(id) => self.id_slot(id).expect("preflight retained the operation"),
            None => {
                let at = if self.indexed() {
                    #[cfg(test)]
                    self.test_preflight_reads
                        .set(self.test_preflight_reads.get() + 1);
                    Self::free_pop(&mut self.free_head, &mut self.slots)
                        .expect("preflight retained a slot")
                } else {
                    self.slots
                        .iter()
                        .position(|slot| {
                            #[cfg(test)]
                            self.test_slot_visits.set(self.test_slot_visits.get() + 1);
                            #[cfg(test)]
                            self.test_preflight_reads
                                .set(self.test_preflight_reads.get() + 1);
                            slot.operation.is_none()
                        })
                        .expect("preflight retained a slot")
                };
                self.init_fresh_operation(at);
                at
            }
        };
        Ok(self.attach_role_member(role, key, bytes, charge, at))
    }

    /// Initialize a fresh operation in a popped slot: mint its never
    /// recycled id, link its id node, list it occupied, count it
    /// live. Shared by the synchronous insert and the budgeted mint
    /// commit so the two cannot drift.
    pub(super) fn init_fresh_operation(&mut self, at: usize) {
        let id = ReservationId(self.next + 1);
        let mut aliases = [None; ROLES];
        aliases[0] = Some(id);
        self.slots[at].operation = Some(Operation {
            aliases,
            roles: std::array::from_fn(|_| None),
        });
        self.next = id.0;
        self.live += 1;
        Self::occ_push(&mut self.occ_head, &mut self.occ_tail, &mut self.slots, at);
        if self.indexed() {
            Self::chain_link(
                &mut self.id_heads,
                &mut self.slots,
                ID_LINKS,
                Self::id_bucket(id),
                node_code(at, 0),
            );
        }
    }

    /// Attach one role membership to its retained slot: store the
    /// member, count population and bytes, link its key node, and
    /// return the operation's head id. Shared by the synchronous
    /// insert and the budgeted mint commit.
    pub(super) fn attach_role_member(
        &mut self,
        role: Role,
        key: RoleKey,
        bytes: usize,
        charge: C,
        at: usize,
    ) -> ReservationId {
        let operation = self.slots[at].operation.as_mut().unwrap();
        operation.roles[role.index()] = Some(Membership { key, bytes, charge });
        self.populations[role.index()] += 1;
        self.bytes += bytes;
        let head = operation.aliases[0].unwrap();
        if self.indexed() {
            Self::chain_link(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(role, key),
                node_code(at, role.index()),
            );
        }
        head
    }

    pub(super) fn release(&mut self, role: Role, key: RoleKey) -> Option<(usize, C)> {
        let at = self.key_slot(role, key)?;
        if self.indexed() {
            Self::chain_unlink(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(role, key),
                node_code(at, role.index()),
            );
        }
        let operation = self.slots[at].operation.as_mut().unwrap();
        let member = operation.roles[role.index()].take().unwrap();
        self.bytes -= member.bytes;
        self.populations[role.index()] -= 1;
        if operation.roles.iter().all(Option::is_none) {
            let aliases = operation.aliases;
            Self::occ_unlink(&mut self.occ_head, &mut self.occ_tail, &mut self.slots, at);
            self.slots[at].operation = None;
            self.live -= 1;
            if self.indexed() {
                for (lane, alias) in aliases.iter().enumerate() {
                    if let Some(id) = alias {
                        Self::chain_unlink(
                            &mut self.id_heads,
                            &mut self.slots,
                            ID_LINKS,
                            Self::id_bucket(*id),
                            node_code(at, lane),
                        );
                    }
                }
                Self::free_push(&mut self.free_head, &mut self.slots, at);
            }
        }
        Some((member.bytes, member.charge))
    }

    /// Initial cursor for one budgeted membership release.
    pub(super) fn single_release_cursor(&self, role: Role, key: RoleKey) -> SingleReleaseCursor<C> {
        if self.indexed() {
            SingleReleaseCursor {
                role,
                key,
                state: SingleReleaseState::FindingHead {
                    bucket: Self::key_bucket(role, key),
                },
            }
        } else {
            SingleReleaseCursor {
                role,
                key,
                state: SingleReleaseState::FindingLinear { next_slot: 0 },
            }
        }
    }

    /// Initial cursor for one budgeted mint-preflight walk.
    pub(super) fn mint_walk_cursor(&self, role: Role, key: RoleKey) -> MintWalkCursor {
        if self.indexed() {
            MintWalkCursor {
                role,
                key,
                state: MintWalkState::FindingHead {
                    bucket: Self::key_bucket(role, key),
                },
            }
        } else {
            MintWalkCursor {
                role,
                key,
                state: MintWalkState::FindingLinear { next_slot: 0 },
            }
        }
    }

    /// One budgeted mint-preflight step through the shared pre-debit
    /// `gate` (bucket-head load, candidate inspection, next-link
    /// load, linear slot visit — one unit each, never beyond
    /// exhaustion). Returns whether the walk finished and, when it
    /// did, whether the key missed (true) or hit (false). The caller
    /// holds `cursor` across steps and must not insert, merge or
    /// transfer until completion.
    pub(super) fn mint_walk_step(
        &self,
        cursor: &mut MintWalkCursor,
        gate: &mut LeafBudget,
    ) -> Option<bool> {
        loop {
            if gate.remaining() == 0 {
                return None;
            }
            match cursor.state {
                MintWalkState::FindingHead { bucket } => {
                    let current = self.budgeted_head(KEY_LINKS, bucket, gate)?;
                    if current == INDEX_NONE {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    cursor.state = MintWalkState::FindingInspect { bucket, current };
                }
                MintWalkState::FindingInspect { bucket, current } => {
                    if current == INDEX_NONE {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let role = cursor.role;
                    let target = cursor.key;
                    let found = self.budgeted_match(slot, lane, role, target, gate)?;
                    if found {
                        cursor.state = MintWalkState::Hit;
                        return Some(false);
                    }
                    cursor.state = MintWalkState::FindingNext { bucket, current };
                }
                MintWalkState::FindingNext { bucket, current } => {
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let next = self.budgeted_next(slot, KEY_LINKS, lane, gate)?;
                    if next == INDEX_NONE {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    cursor.state = MintWalkState::FindingInspect {
                        bucket,
                        current: next,
                    };
                }
                MintWalkState::FindingLinear { next_slot } => {
                    if next_slot >= self.slots.len() {
                        cursor.state = MintWalkState::Miss;
                        return Some(true);
                    }
                    let role = cursor.role;
                    let key = self.budgeted_slot_key(next_slot, role, gate)?;
                    if key == Some(cursor.key) {
                        cursor.state = MintWalkState::Hit;
                        return Some(false);
                    }
                    cursor.state = MintWalkState::FindingLinear {
                        next_slot: next_slot + 1,
                    };
                }
                MintWalkState::Miss => {
                    return Some(true);
                }
                MintWalkState::Hit => {
                    return Some(false);
                }
            }
        }
    }

    /// Budgeted free-slot pop through the single pre-debit gate: one
    /// leaf for the free-list pop (head + link as one alloc-read,
    /// matching the sync-walk count). `Yield` returns WITHOUT popping
    /// when the credit is exhausted (caller yields); `Full` reports
    /// no vacant slot (caller refuses). Unindexed tables keep no free
    /// list, so they scan for a vacancy linearly instead — one leaf
    /// per visited slot, resuming at `resume` and saving the next
    /// visit there on `Yield`, so retries progress across credits
    /// and `Full` waits for full coverage. A restored slot re-scans
    /// from its own index (the caller resets `resume` to it).
    /// Production tables are indexed; the linear arm keeps larger
    /// tables honest.
    ///
    /// Retention: the linear scan never revisits indices below
    /// `resume` within one cursor, so a slot freed behind the cursor
    /// waits for a fresh cursor — which every new mint starts with
    /// (`free_scan` zero) — rather than being lost. The one
    /// in-cursor exception is the link-grant restore protocol above.
    /// Indexed tables pop from their free list and never read
    /// `resume`, so the rule touches unindexed tables only.
    pub(super) fn budgeted_free_pop(
        &mut self,
        resume: &mut usize,
        gate: &mut LeafBudget,
    ) -> FreePopOutcome {
        if !self.indexed() {
            for at in *resume..self.slots.len() {
                if !gate.try_charge() {
                    *resume = at;
                    return FreePopOutcome::Yield;
                }
                #[cfg(test)]
                self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
                if self.slots[at].operation.is_none() {
                    *resume = at + 1;
                    return FreePopOutcome::Slot(at);
                }
            }
            *resume = self.slots.len();
            return FreePopOutcome::Full;
        }
        if !gate.try_charge() {
            return FreePopOutcome::Yield;
        }
        #[cfg(test)]
        self.test_leaf_reads.set(self.test_leaf_reads.get() + 1);
        match Self::free_pop(&mut self.free_head, &mut self.slots) {
            Some(at) => FreePopOutcome::Slot(at),
            None => FreePopOutcome::Full,
        }
    }

    /// One budgeted step of a single membership release through the
    /// shared pre-debit `gate` (bucket-head load, candidate
    /// inspection, next-link/successor load, linear slot visit — one
    /// unit each, never beyond exhaustion). Returns whether the
    /// release completed plus the removed bytes and charge when a
    /// membership was found and the unlink finished. A missing key
    /// completes with `None` after its bounded lookup. An empty
    /// bucket costs its head load. The caller holds `cursor` across
    /// steps and must not insert, merge or transfer until completion.
    pub(super) fn release_single_step(
        &mut self,
        cursor: &mut SingleReleaseCursor<C>,
        gate: &mut LeafBudget,
    ) -> (bool, Option<(usize, C)>) {
        if matches!(cursor.state, SingleReleaseState::Done) {
            return (true, None);
        }
        loop {
            if gate.remaining() == 0 {
                return (false, None);
            }
            let state = std::mem::replace(&mut cursor.state, SingleReleaseState::Done);
            match state {
                SingleReleaseState::Done => {
                    cursor.state = SingleReleaseState::Done;
                    return (true, None);
                }
                SingleReleaseState::FindingHead { bucket } => {
                    let Some(current) = self.budgeted_head(KEY_LINKS, bucket, gate) else {
                        cursor.state = SingleReleaseState::FindingHead { bucket };
                        return (false, None);
                    };
                    if current == INDEX_NONE {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    cursor.state = SingleReleaseState::FindingInspect {
                        bucket,
                        current,
                        prev: INDEX_NONE,
                    };
                }
                SingleReleaseState::FindingInspect {
                    bucket,
                    current,
                    prev,
                } => {
                    if current == INDEX_NONE {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let role = cursor.role;
                    let target = cursor.key;
                    let Some(snapshot) = self.budgeted_slot_snapshot(slot, role, gate) else {
                        cursor.state = SingleReleaseState::FindingInspect {
                            bucket,
                            current,
                            prev,
                        };
                        return (false, None);
                    };
                    // Buckets mix lanes on collision: the node owns its
                    // own lane's membership, so the lane must match
                    // exactly (pure check on the retained snapshot).
                    if lane == role.index() && snapshot.key == Some(target) {
                        let role_index = role.index();
                        let member = self.slots[slot]
                            .operation
                            .as_mut()
                            .and_then(|op| op.roles[role_index].take())
                            .expect("swept membership retained");
                        self.populations[role_index] -= 1;
                        self.bytes -= member.bytes;
                        let result = (member.bytes, member.charge);
                        let node = node_code(slot, lane);
                        cursor.state = SingleReleaseState::UnlinkingKey {
                            slot,
                            prev,
                            bucket,
                            node,
                            result: Some(result),
                            other_vacant: snapshot.other_vacant,
                            aliases: snapshot.aliases,
                            occ_prev: snapshot.occ_prev,
                            occ_next: snapshot.occ_next,
                        };
                        continue;
                    }
                    cursor.state = SingleReleaseState::FindingNext {
                        bucket,
                        current,
                        prev,
                    };
                }
                SingleReleaseState::FindingNext {
                    bucket,
                    current,
                    prev,
                } => {
                    let slot = node_slot(current);
                    let lane = node_lane(current);
                    let Some(next) = self.budgeted_next(slot, KEY_LINKS, lane, gate) else {
                        cursor.state = SingleReleaseState::FindingNext {
                            bucket,
                            current,
                            prev,
                        };
                        return (false, None);
                    };
                    if next == INDEX_NONE {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    cursor.state = SingleReleaseState::FindingInspect {
                        bucket,
                        current: next,
                        prev: current,
                    };
                }
                SingleReleaseState::FindingLinear { next_slot } => {
                    if next_slot >= self.slots.len() {
                        cursor.state = SingleReleaseState::Done;
                        return (true, None);
                    }
                    let at = next_slot;
                    let role = cursor.role;
                    let Some(snapshot) = self.budgeted_slot_snapshot(at, role, gate) else {
                        cursor.state = SingleReleaseState::FindingLinear { next_slot };
                        return (false, None);
                    };
                    let target = cursor.key;
                    if snapshot.key == Some(target) {
                        let role_index = role.index();
                        let member = self.slots[at]
                            .operation
                            .as_mut()
                            .and_then(|op| op.roles[role_index].take())
                            .expect("swept membership retained");
                        self.populations[role_index] -= 1;
                        self.bytes -= member.bytes;
                        let result = (member.bytes, member.charge);
                        if snapshot.other_vacant {
                            Self::occ_unlink_known(
                                &mut self.occ_head,
                                &mut self.occ_tail,
                                &mut self.slots,
                                at,
                                snapshot.occ_prev,
                                snapshot.occ_next,
                            );
                            self.slots[at].operation = None;
                            self.live -= 1;
                        }
                        cursor.state = SingleReleaseState::Done;
                        return (true, Some(result));
                    }
                    cursor.state = SingleReleaseState::FindingLinear { next_slot: at + 1 };
                }
                SingleReleaseState::UnlinkingKey {
                    slot,
                    prev: prev_code,
                    bucket,
                    node,
                    mut result,
                    other_vacant,
                    aliases,
                    occ_prev,
                    occ_next,
                } => {
                    let target_slot = node_slot(node);
                    let target_lane = node_lane(node);
                    let Some(successor) =
                        self.budgeted_next(target_slot, KEY_LINKS, target_lane, gate)
                    else {
                        cursor.state = SingleReleaseState::UnlinkingKey {
                            slot,
                            prev: prev_code,
                            bucket,
                            node,
                            result,
                            other_vacant,
                            aliases,
                            occ_prev,
                            occ_next,
                        };
                        return (false, None);
                    };
                    if prev_code == INDEX_NONE {
                        self.key_heads[bucket] = successor;
                    } else {
                        self.slots[node_slot(prev_code)].next[KEY_LINKS][node_lane(prev_code)] =
                            successor;
                    }
                    let taken = result.take().expect("pending release keeps its charge");
                    if other_vacant {
                        Self::occ_unlink_known(
                            &mut self.occ_head,
                            &mut self.occ_tail,
                            &mut self.slots,
                            slot,
                            occ_prev,
                            occ_next,
                        );
                        self.slots[slot].operation = None;
                        self.live -= 1;
                        cursor.state = SingleReleaseState::UnlinkingAliases {
                            slot,
                            aliases,
                            lane: 0,
                            pending: None,
                            result: Some(taken),
                        };
                        continue;
                    }
                    cursor.state = SingleReleaseState::Done;
                    return (true, Some(taken));
                }
                SingleReleaseState::UnlinkingAliases {
                    slot,
                    aliases,
                    mut lane,
                    mut pending,
                    mut result,
                } => {
                    while lane < ROLES {
                        let id = aliases[lane];
                        if id.is_none() {
                            lane += 1;
                            continue;
                        }
                        let id = id.unwrap();
                        if pending.is_none() {
                            pending = Some(PendingUnlink {
                                plane: ID_LINKS,
                                bucket: Self::id_bucket(id),
                                node: node_code(slot, lane),
                                prev: INDEX_NONE,
                                splice_ready: false,
                            });
                        }
                        let mut unlink = pending.take().unwrap();
                        let done = self.chain_unlink_step(&mut unlink, gate);
                        if !done {
                            cursor.state = SingleReleaseState::UnlinkingAliases {
                                slot,
                                aliases,
                                lane,
                                pending: Some(unlink),
                                result,
                            };
                            return (false, None);
                        }
                        lane += 1;
                        if gate.remaining() == 0 {
                            cursor.state = SingleReleaseState::UnlinkingAliases {
                                slot,
                                aliases,
                                lane,
                                pending: None,
                                result,
                            };
                            return (false, None);
                        }
                        continue;
                    }
                    Self::free_push(&mut self.free_head, &mut self.slots, slot);
                    let taken = result.take().expect("pending release keeps its charge");
                    cursor.state = SingleReleaseState::Done;
                    return (true, Some(taken));
                }
            }
        }
    }

    /// Resource bookkeeping only. The enclosing journal must already own
    /// actual same-wire provenance before it may call this method.
    pub(super) fn merge(
        &mut self,
        left: ReservationId,
        right: ReservationId,
    ) -> Result<ReservationId, Refusal> {
        let left = self.id_slot(left).ok_or(Refusal::Foreign)?;
        let right = self.id_slot(right).ok_or(Refusal::Foreign)?;
        if left == right {
            return Ok(self.slots[left].operation.as_ref().unwrap().aliases[0].unwrap());
        }
        let a = self.slots[left].operation.as_ref().unwrap();
        let b = self.slots[right].operation.as_ref().unwrap();
        if a.roles
            .iter()
            .zip(&b.roles)
            .any(|(a, b)| a.is_some() && b.is_some())
        {
            return Err(Refusal::Replay);
        }
        let aliases = a.aliases.iter().flatten().count() + b.aliases.iter().flatten().count();
        if aliases > ROLES {
            return Err(Refusal::Full);
        }
        // Every failure was checked before either original membership moves.
        let mut moved_roles = [(
            0usize,
            RoleKey {
                namespace: 0,
                value: 0,
            },
        ); ROLES];
        let mut moved_roles_len = 0;
        let mut moved_ids = [ReservationId(0); ROLES];
        let mut moved_ids_len = 0;
        if self.indexed() {
            // Gather first: the links live in the slots, so unlinking
            // borrows the same storage the membership is read from.
            let doomed = self.slots[right].operation.as_ref().unwrap();
            for (lane, member) in doomed.roles.iter().enumerate() {
                if let Some(member) = member {
                    moved_roles[moved_roles_len] = (lane, member.key);
                    moved_roles_len += 1;
                }
            }
            for alias in doomed.aliases.iter().flatten() {
                moved_ids[moved_ids_len] = *alias;
                moved_ids_len += 1;
            }
            for (lane, key) in &moved_roles[..moved_roles_len] {
                Self::chain_unlink(
                    &mut self.key_heads,
                    &mut self.slots,
                    KEY_LINKS,
                    Self::key_bucket(Role::at(*lane), *key),
                    node_code(right, *lane),
                );
            }
            // Alias lanes are positional; recover them from the stored order.
            let right_aliases = self.slots[right].operation.as_ref().unwrap().aliases;
            let mut unlink_pos = 0;
            for (lane, alias) in right_aliases.iter().enumerate() {
                if let Some(id) = alias {
                    Self::chain_unlink(
                        &mut self.id_heads,
                        &mut self.slots,
                        ID_LINKS,
                        Self::id_bucket(*id),
                        node_code(right, lane),
                    );
                    debug_assert_eq!(moved_ids[unlink_pos], *id);
                    unlink_pos += 1;
                }
            }
        }
        let right_operation = self.slots[right].operation.take().unwrap();
        let left_operation = self.slots[left].operation.as_mut().unwrap();
        let mut moved_pos = [0usize; ROLES];
        let mut moved_pos_len = 0;
        for alias in right_operation.aliases.into_iter().flatten() {
            let pos = left_operation
                .aliases
                .iter()
                .position(|slot| slot.is_none())
                .unwrap();
            left_operation.aliases[pos] = Some(alias);
            moved_pos[moved_pos_len] = pos;
            moved_pos_len += 1;
        }
        for (destination, source) in left_operation.roles.iter_mut().zip(right_operation.roles) {
            if source.is_some() {
                *destination = source;
            }
        }
        let head = left_operation.aliases[0].unwrap();
        Self::occ_unlink(
            &mut self.occ_head,
            &mut self.occ_tail,
            &mut self.slots,
            right,
        );
        self.live -= 1;
        if self.indexed() {
            for (lane, key) in &moved_roles[..moved_roles_len] {
                Self::chain_link(
                    &mut self.key_heads,
                    &mut self.slots,
                    KEY_LINKS,
                    Self::key_bucket(Role::at(*lane), *key),
                    node_code(left, *lane),
                );
            }
            for (pos, id) in moved_pos[..moved_pos_len]
                .iter()
                .zip(&moved_ids[..moved_ids_len])
            {
                Self::chain_link(
                    &mut self.id_heads,
                    &mut self.slots,
                    ID_LINKS,
                    Self::id_bucket(*id),
                    node_code(left, *pos),
                );
            }
            Self::free_push(&mut self.free_head, &mut self.slots, right);
        }
        Ok(head)
    }

    /// Atomically transfer a role. The old physical charge is returned rather
    /// than dropped: the caller releases it only after its old storage drops.
    pub(super) fn transfer(
        &mut self,
        from: Role,
        from_key: RoleKey,
        to: Role,
        to_key: RoleKey,
        bytes: usize,
        charge: C,
    ) -> Result<(ReservationId, usize, C), Refusal> {
        let at = self.key_slot(from, from_key).ok_or(Refusal::Foreign)?;
        let operation = self.slots[at].operation.as_ref().unwrap();
        if from == to
            || self.key_slot(to, to_key).is_some()
            || operation.roles[to.index()].is_some()
        {
            return Err(Refusal::Replay);
        }
        let old_bytes = operation.roles[from.index()].as_ref().unwrap().bytes;
        let total = self
            .bytes
            .checked_sub(old_bytes)
            .and_then(|total| total.checked_add(bytes))
            .ok_or(Refusal::Full)?;
        let operation = self.slots[at].operation.as_mut().unwrap();
        let old = operation.roles[from.index()].take().unwrap();
        operation.roles[to.index()] = Some(Membership {
            key: to_key,
            bytes,
            charge,
        });
        self.populations[from.index()] -= 1;
        self.populations[to.index()] += 1;
        self.bytes = total;
        let head = operation.aliases[0].unwrap();
        if self.indexed() {
            Self::chain_unlink(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(from, from_key),
                node_code(at, from.index()),
            );
            Self::chain_link(
                &mut self.key_heads,
                &mut self.slots,
                KEY_LINKS,
                Self::key_bucket(to, to_key),
                node_code(at, to.index()),
            );
        }
        Ok((head, old.bytes, old.charge))
    }
}

#[cfg(test)]
mod tests;
