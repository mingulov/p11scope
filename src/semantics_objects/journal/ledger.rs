//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Capture resource reservations backed by the registry's existing pool.

use super::MAX_UNSETTLED_STAGED;
use super::reservations::{
    FreePopOutcome, LeafBudget, MintWalkCursor, Refusal, ReleaseRoleCursor, ReservationId,
    ReservationTable, Role, RoleKey, SingleReleaseCursor,
};
use crate::semantics_edge::resources::{
    OWNED_ALLOCATION_PADDING, ResourceLease, SEMANTIC_RESOURCE_LIMIT, SemanticResourceReserver,
};
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "ledger/roles.rs"]
mod roles;

static NEXT_LEDGER_GENERATION: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct LedgerGeneration(u64);

impl LedgerGeneration {
    /// Test-only generation mint for scripted birth cuts (no ledger
    /// meaning; the cut twins never reach an adapter check).
    #[cfg(test)]
    pub(super) fn for_test(value: u64) -> Self {
        Self(value)
    }
}

/// `Role::Model` namespace for deferred-origin charges (6.07b): the
/// origin ticket doubles as the pending-call charge key under
/// namespace 0, so deferred records charge here instead.
const DEFERRED_NAMESPACE: u64 = 1;

/// Budgeted mint-commit link reads: the id-link and key-link head
/// loads behind one association insert, one leaf each. The commit
/// gate debit and the test read report share this count so the two
/// cannot drift.
const COMMIT_LINK_LEAVES: usize = 2;

/// Resource provenance only. The private constructor retains the ledger's
/// nonrecycled generation as well as its private operation ID.
#[derive(Clone, Copy)]
pub(in crate::semantics_objects) struct ExistingReservation {
    generation: LedgerGeneration,
    id: ReservationId,
    raw_key: Option<RoleKey>,
}

impl std::fmt::Debug for ExistingReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExistingReservation(<private>)")
    }
}

impl ExistingReservation {
    /// Exact originally minted reservation identity, before any alias merge.
    /// This comparison creates no reservation or role membership.
    pub(super) fn same_reservation(&self, other: &Self) -> bool {
        self.generation == other.generation && self.id == other.id
    }
}

/// Returned only by a successful actual H9 membership insertion. A replay
/// may use it to prepay the association copy before the staged copy drops.
#[derive(Clone, Copy)]
pub(crate) struct StagedResourceOrigin {
    generation: LedgerGeneration,
    id: ReservationId,
    key: RoleKey,
}

/// One capture's move-only resource owner. The fixed table is paid before its
/// first allocation; each role also retains its own actual pool lease. Legacy
/// scalar-role methods allocate distinct operations. Only the same-wire bridge
/// may join roles under a previously minted private reservation ID.
pub(crate) struct StagingLedger {
    // Drop memberships/buffer before refunding the buffer's charge.
    table: Option<ReservationTable<Option<ResourceLease>>>,
    reserver: Option<SemanticResourceReserver>,
    table_storage: Option<ResourceLease>,
    next_keyassoc: u64,
    next_raw: u64,
    generation: Option<LedgerGeneration>,
    byte_limit: u64,
    // Resumable H8 void sweep: `Some` while a budgeted void still owns
    // slot/link work. No insert, merge or transfer may run until the
    // sweep completes (the machine defers collection meanwhile).
    h8_void: Option<ReleaseRoleCursor>,
    // Resumable stranded staged disposal in flight (association
    // fallback only): set by `start_staged_disposal`, cleared on
    // completion or abandon. While set, no synchronous charge or
    // release may run (its table mutations would break the
    // disposal's budgeted cursors); folds defer meanwhile.
    staged_disposal_in_flight: bool,
}

/// Opaque cursor for one budgeted staged release: the disposal holds
/// it across credits until its head's chain unlink finishes.
pub(crate) struct LedgerReleaseCursor {
    inner: Option<SingleReleaseCursor<Option<ResourceLease>>>,
}

/// Resumable budgeted fallback-association mint: the preflight walk
/// debits head/inspect/next reads through the shared gate one leaf
/// per unit; the commit validates the walked ticket, rechecks the
/// byte limit, reserves the pool charge before touching storage,
/// pops a free slot, debits both index-link head reads and inserts
/// through the shared write path. The caller retains the cursor
/// (and its payload lease) until insert or refusal commits.
/// Refusals match the synchronous mint exactly; tickets never
/// recycle and refusals never consume one. On unindexed tables the
/// free scan resumes at `free_scan` across commit retries (indexed
/// tables pop from their free list and never read it).
pub(crate) struct LedgerMintCursor {
    bytes: u64,
    bytes_usize: usize,
    ticket: u64,
    walk: MintWalkCursor,
    free_scan: usize,
    phase: LedgerMintPhase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LedgerMintPhase {
    Walk,
    Commit,
}

/// One budgeted mint step's outcome: `Yield` (call again with fresh
/// credit; nothing committed) or `Done` with the minted ticket or
/// the refusal.
pub(crate) enum MintStepOutcome {
    Yield,
    Done(Result<u64, LedgerRefusal>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LedgerRefusal {
    Full,
    ReplayRefused,
}

impl From<Refusal> for LedgerRefusal {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Full => Self::Full,
            Refusal::Replay | Refusal::Foreign => Self::ReplayRefused,
        }
    }
}

impl std::fmt::Debug for StagingLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagingLedger")
            .field("operations", &self.census())
            .field("bytes", &self.charged_bytes())
            .finish_non_exhaustive()
    }
}

impl StagingLedger {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::unallocated(None)
    }

    pub(crate) fn with_resources(reserver: SemanticResourceReserver) -> Self {
        Self::unallocated(Some(reserver))
    }

    fn unallocated(reserver: Option<SemanticResourceReserver>) -> Self {
        Self {
            table: None,
            reserver,
            table_storage: None,
            next_keyassoc: 0,
            next_raw: 0,
            generation: NEXT_LEDGER_GENERATION
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                    last.checked_add(1)
                })
                .ok()
                .map(|last| LedgerGeneration(last + 1)),
            byte_limit: SEMANTIC_RESOURCE_LIMIT as u64,
            h8_void: None,
            staged_disposal_in_flight: false,
        }
    }

    /// Whether staged charges hold real pool leases: a resource-backed
    /// ledger keeps every live staged charge through replay.
    pub(crate) fn has_reserver(&self) -> bool {
        self.reserver.is_some()
    }

    #[cfg(test)]
    pub(crate) fn roles_for_test(&self) -> [usize; 5] {
        [
            Role::Raw,
            Role::H8Open,
            Role::Model,
            Role::H9Staged,
            Role::Association,
        ]
        .map(|role| {
            self.table
                .as_ref()
                .map_or(0, |table| table.population(role))
        })
    }

    /// Test-only sum of retained H8 member bytes, measured before the
    /// void so the refund check cannot infer it from the post-void
    /// balance.
    #[cfg(test)]
    pub(crate) fn h8_bytes_for_test(&self) -> u64 {
        self.table
            .as_ref()
            .map_or(0, |table| table.role_bytes_for_test(Role::H8Open) as u64)
    }

    /// Test-only list of retained staged keys as (namespace, value):
    /// the high-occupancy twin finds the held head among them.
    #[cfg(test)]
    pub(crate) fn staged_keys_for_test(&self) -> Vec<(u64, u64)> {
        self.table.as_ref().map_or(Vec::new(), |table| {
            table
                .staged_keys_for_test()
                .iter()
                .map(|key| (key.namespace, key.value))
                .collect()
        })
    }

    /// Test-only bucket for a model token: brute-force colliding
    /// survivors around a staged head's bucket.
    #[cfg(test)]
    pub(crate) fn model_bucket_for_test(value: u64) -> usize {
        ReservationTable::<Option<ResourceLease>>::model_bucket_for_test(value)
    }

    /// Test-only bucket for a staged (namespace, value) key.
    #[cfg(test)]
    pub(crate) fn staged_bucket_for_test(namespace: u64, value: u64) -> usize {
        ReservationTable::<Option<ResourceLease>>::staged_bucket_for_test(namespace, value)
    }

    /// Test-only bucket for a fallback association ticket.
    #[cfg(test)]
    pub(crate) fn assoc_bucket_for_test(ticket: u64) -> usize {
        ReservationTable::<Option<ResourceLease>>::assoc_bucket_for_test(ticket)
    }

    /// Test-only read of the lookup cost counter.
    #[cfg(test)]
    pub(crate) fn test_slot_visits_for_test(&self) -> usize {
        self.table
            .as_ref()
            .map_or(0, |table| table.test_slot_visits_for_test())
    }

    /// Test-only reset of the lookup cost counter.
    #[cfg(test)]
    pub(crate) fn reset_test_slot_visits_for_test(&self) {
        if let Some(table) = self.table.as_ref() {
            table.reset_test_slot_visits_for_test();
        }
    }

    /// Test-only read of the unified budgeted-leaf counter.
    #[cfg(test)]
    pub(crate) fn test_leaf_reads_for_test(&self) -> usize {
        self.table
            .as_ref()
            .map_or(0, |table| table.test_leaf_reads_for_test())
    }

    /// Test-only reset of the unified budgeted-leaf counter.
    #[cfg(test)]
    pub(crate) fn reset_test_leaf_reads_for_test(&self) {
        if let Some(table) = self.table.as_ref() {
            table.reset_test_leaf_reads_for_test();
        }
    }

    /// Test-only read of the sync-walk counter.
    #[cfg(test)]
    pub(crate) fn test_preflight_reads_for_test(&self) -> usize {
        self.table
            .as_ref()
            .map_or(0, |table| table.test_preflight_reads_for_test())
    }

    /// Test-only reset of the sync-walk counter.
    #[cfg(test)]
    pub(crate) fn reset_test_preflight_reads_for_test(&self) {
        if let Some(table) = self.table.as_ref() {
            table.reset_test_preflight_reads_for_test();
        }
    }

    /// Audit custody uses this ledger's existing pool, never a supplied budget.
    pub(super) fn resource_reserver(&self) -> Option<&SemanticResourceReserver> {
        self.reserver.as_ref()
    }

    pub(crate) fn prepare_capacity(&mut self) -> Result<(), LedgerRefusal> {
        if self.table.is_some() {
            return Ok(());
        }
        let bytes =
            ReservationTable::<Option<ResourceLease>>::allocation_bytes(MAX_UNSETTLED_STAGED)
                .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
                .ok_or(LedgerRefusal::Full)?;
        let storage = match &self.reserver {
            Some(reserver) => Some(reserver.reserve(bytes).map_err(|_| LedgerRefusal::Full)?),
            None => {
                #[cfg(not(test))]
                return Err(LedgerRefusal::Full);
                #[cfg(test)]
                None
            }
        };
        let table =
            ReservationTable::try_new(MAX_UNSETTLED_STAGED).map_err(|_| LedgerRefusal::Full)?;
        self.table = Some(table);
        self.table_storage = storage;
        Ok(())
    }

    /// Test-only capacity install with an explicit slot count: mints
    /// against unindexed tables pin the free-scan resume cursor.
    /// Production always prepares exactly `MAX_UNSETTLED_STAGED`.
    #[cfg(test)]
    pub(crate) fn prepare_capacity_with_slots_for_test(
        &mut self,
        slots: usize,
    ) -> Result<(), LedgerRefusal> {
        if self.table.is_some() {
            return Ok(());
        }
        let bytes = ReservationTable::<Option<ResourceLease>>::allocation_bytes(slots)
            .and_then(|bytes| bytes.checked_add(OWNED_ALLOCATION_PADDING))
            .ok_or(LedgerRefusal::Full)?;
        let storage = match &self.reserver {
            Some(reserver) => Some(reserver.reserve(bytes).map_err(|_| LedgerRefusal::Full)?),
            None => None,
        };
        let table = ReservationTable::try_new(slots).map_err(|_| LedgerRefusal::Full)?;
        self.table = Some(table);
        self.table_storage = storage;
        Ok(())
    }

    pub(crate) fn census(&self) -> usize {
        self.table.as_ref().map_or(0, ReservationTable::census)
    }

    /// Reservations this ledger can still mint before its fixed table is
    /// full. Scheduling only: every charge still preflights its own slot.
    pub(crate) fn reservation_room(&self) -> usize {
        MAX_UNSETTLED_STAGED.saturating_sub(self.census())
    }

    /// Test-only free-list length: listed vacancies plus live census
    /// always cover the table. A refused mint must leave this
    /// unchanged (no slot lost on the refusal path).
    #[cfg(test)]
    pub(crate) fn free_list_len_for_test(&self) -> usize {
        self.table
            .as_ref()
            .map_or(0, |table| table.free_list_len_for_test())
    }

    /// Test-only table presence: whether capacity preparation has
    /// run (successfully) since construction or the last move.
    #[cfg(test)]
    pub(crate) fn is_prepared_for_test(&self) -> bool {
        self.table.is_some()
    }

    fn key(value: u64) -> RoleKey {
        RoleKey {
            namespace: 0,
            value,
        }
    }

    fn charge_role(
        &mut self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: u64,
    ) -> Result<ReservationId, LedgerRefusal> {
        self.charge_role_with_credit(role, key, existing, bytes, 0)
    }

    fn charge_role_with_credit(
        &mut self,
        role: Role,
        key: RoleKey,
        existing: Option<ReservationId>,
        bytes: u64,
        credit: u64,
    ) -> Result<ReservationId, LedgerRefusal> {
        // No budgeted H8 void in flight: a synchronous insert under its
        // retained chain/occupied state would corrupt the sweep (stale
        // splices). The machine defers collection while voiding.
        debug_assert!(
            self.h8_void.is_none(),
            "no sync charge while a budgeted void owns the table"
        );
        // No stranded staged disposal in flight: a synchronous insert
        // under its budgeted cursors would corrupt the fallback table
        // (stale splices). Folds defer while the disposal drains.
        debug_assert!(
            !self.staged_disposal_in_flight,
            "no sync charge while a staged disposal owns the table"
        );
        let total = self
            .charged_bytes()
            .saturating_sub(credit)
            .checked_add(bytes)
            .ok_or(LedgerRefusal::Full)?;
        if total > self.byte_limit {
            return Err(LedgerRefusal::Full);
        }
        if existing.is_some() && self.table.is_none() {
            return Err(LedgerRefusal::ReplayRefused);
        }
        self.prepare_capacity()?;
        let bytes = usize::try_from(bytes).map_err(|_| LedgerRefusal::Full)?;
        let table = self.table.as_mut().unwrap();
        table.preflight(role, key, existing, bytes)?;
        // The prospective copy's budget is obtained before its owner inserts
        // storage. Refusal preserves every existing role and physical lease.
        let charge = match &self.reserver {
            Some(reserver) => Some(
                reserver
                    .reserve(
                        bytes
                            .checked_add(OWNED_ALLOCATION_PADDING)
                            .ok_or(LedgerRefusal::Full)?,
                    )
                    .map_err(|_| LedgerRefusal::Full)?,
            ),
            None => None, // Only cfg(test) construction permits an unbound table.
        };
        // Synchronous charge path: the preflight above passed with
        // no yield or table mutation between, so the prechecked
        // insert's expects hold (no second preflight walks).
        table
            .insert_prechecked(role, key, existing, bytes, charge)
            .map_err(Into::into)
    }

    pub(super) fn reserve_raw(
        &mut self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<ExistingReservation, LedgerRefusal> {
        let generation = self.generation.ok_or(LedgerRefusal::Full)?;
        let next = self.next_raw.checked_add(1).ok_or(LedgerRefusal::Full)?;
        let raw_key = RoleKey {
            namespace: producers.native_domain().journal_tag(),
            value: next,
        };
        let id = self.charge_role(Role::Raw, raw_key, None, 0)?;
        self.next_raw = next;
        Ok(ExistingReservation {
            generation,
            id,
            raw_key: Some(raw_key),
        })
    }

    pub(super) fn matches_reservation(&self, reservation: &ExistingReservation) -> bool {
        self.generation == Some(reservation.generation)
    }

    /// Present resource state only: neither a positive grant nor proof of
    /// why ingestion declined the original. All five roles and merged IDs
    /// must have released this actual generation's minted operation.
    pub(super) fn original_is_released(&self, reservation: &ExistingReservation) -> bool {
        self.matches_reservation(reservation)
            && self
                .table
                .as_ref()
                .is_some_and(|table| table.reservation_is_released(reservation.id))
    }

    pub(super) fn generation(&self) -> Option<LedgerGeneration> {
        self.generation
    }

    pub(super) fn release_raw(&mut self, reservation: &ExistingReservation) {
        if self.matches_reservation(reservation)
            && let Some(key) = reservation.raw_key
        {
            self.release_role(Role::Raw, key);
        }
    }

    fn checked_existing(
        &self,
        reservation: &ExistingReservation,
    ) -> Result<ReservationId, LedgerRefusal> {
        self.matches_reservation(reservation)
            .then_some(reservation.id)
            .ok_or(LedgerRefusal::ReplayRefused)
    }

    pub(super) fn charge_h8open_from_raw(
        &mut self,
        ordinal: u64,
        bytes: u64,
        reservation: &ExistingReservation,
    ) -> Result<(), LedgerRefusal> {
        let id = self.checked_existing(reservation)?;
        self.charge_role(Role::H8Open, Self::key(ordinal), Some(id), bytes)
            .map(|_| ())
    }

    pub(super) fn h8_reservation(&self, ordinal: u64) -> Option<ExistingReservation> {
        Some(ExistingReservation {
            generation: self.generation?,
            id: self
                .table
                .as_ref()?
                .reservation(Role::H8Open, Self::key(ordinal))?,
            raw_key: None,
        })
    }

    pub(super) fn matches_unconverted_original(
        &self,
        begin: u64,
        original: &ExistingReservation,
        staged: Option<(u64, u64)>,
    ) -> bool {
        self.matches_reservation(original)
            && self.table.as_ref().is_some_and(|table| {
                table.unconverted_original(
                    Self::key(begin),
                    original.id,
                    staged.map(|(namespace, value)| RoleKey { namespace, value }),
                )
            })
    }

    #[cfg(test)]
    pub(super) fn h8_open_bytes_for_test(&self, begin: u64) -> Option<usize> {
        self.table
            .as_ref()?
            .member_bytes(Role::H8Open, Self::key(begin))
    }

    pub(super) fn matches_completed_staging(
        &self,
        begin_ordinal: u64,
        domain: u64,
        admission: u64,
        staged: &StagedResourceOrigin,
    ) -> bool {
        self.generation == Some(staged.generation)
            && staged.key
                == (RoleKey {
                    namespace: domain,
                    value: admission,
                })
            && self.table.as_ref().is_some_and(|table| {
                table.unconverted_staging(Self::key(begin_ordinal), staged.key, staged.id)
            })
    }

    pub(crate) fn charged_bytes(&self) -> u64 {
        self.table.as_ref().map_or(0, |table| table.bytes() as u64)
    }

    #[cfg(test)]
    pub(crate) fn set_byte_limit(&mut self, limit: u64) {
        self.byte_limit = limit;
    }
}

#[cfg(test)]
#[path = "ledger/tests.rs"]
mod tests;
