//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/ledger.rs

use super::*;

impl StagingLedger {
    pub(in crate::semantics_objects) fn charge_model_from_open(
        &mut self,
        token: u64,
        bytes: u64,
        reservation: &ExistingReservation,
    ) -> Result<(), LedgerRefusal> {
        let id = self.checked_existing(reservation)?;
        self.charge_role(Role::Model, Self::key(token), Some(id), bytes)
            .map(|_| ())
    }

    pub(super) fn release_role(&mut self, role: Role, key: RoleKey) {
        // No budgeted H8 void in flight: a synchronous unlink under its
        // retained chain/occupied state would corrupt the sweep.
        debug_assert!(
            self.h8_void.is_none(),
            "no sync release while a budgeted void owns the table"
        );
        // No stranded staged disposal in flight: a synchronous unlink
        // under its budgeted cursors would corrupt the fallback table.
        debug_assert!(
            !self.staged_disposal_in_flight,
            "no sync release while a staged disposal owns the table"
        );
        if let Some(table) = self.table.as_mut() {
            drop(table.release(role, key));
        }
    }

    pub(crate) fn charge(&mut self, ticket: u64, bytes: u64) -> Result<(), LedgerRefusal> {
        self.charge_role(Role::H9Staged, Self::key(ticket), None, bytes)
            .map(|_| ())
    }

    pub(crate) fn charge_collected(
        &mut self,
        native: crate::attach::capture::NativeDomainId,
        ticket: u64,
        bytes: u64,
        origin: Option<&super::super::joint_driver::JointResourceOrigin>,
    ) -> Result<StagedResourceOrigin, LedgerRefusal> {
        let generation = self.generation.ok_or(LedgerRefusal::Full)?;
        let existing = match origin {
            Some(origin) => {
                if !origin.matches_native(native) {
                    return Err(LedgerRefusal::ReplayRefused);
                }
                Some(self.checked_existing(origin.reservation())?)
            }
            None => None,
        };
        let key = RoleKey {
            namespace: native.journal_tag(),
            value: ticket,
        };
        self.charge_role(Role::H9Staged, key, existing, bytes)
            .map(|id| StagedResourceOrigin {
                generation,
                id,
                key,
            })
    }

    pub(crate) fn release_collected(
        &mut self,
        native: crate::attach::capture::NativeDomainId,
        ticket: u64,
    ) {
        self.release_role(
            Role::H9Staged,
            RoleKey {
                namespace: native.journal_tag(),
                value: ticket,
            },
        );
    }

    pub(crate) fn release(&mut self, ticket: u64, _bytes: u64) {
        self.release_role(Role::H9Staged, Self::key(ticket));
    }

    /// Initial cursor for a collected staged release (native tag plus
    /// ticket). Empty ledgers hold no work and complete at once.
    pub(crate) fn release_cursor_collected(
        &self,
        native: crate::attach::capture::NativeDomainId,
        ticket: u64,
    ) -> LedgerReleaseCursor {
        let inner = self.table.as_ref().map(|table| {
            table.single_release_cursor(
                Role::H9Staged,
                RoleKey {
                    namespace: native.journal_tag(),
                    value: ticket,
                },
            )
        });
        LedgerReleaseCursor { inner }
    }

    /// Initial cursor for a plain staged release (namespace zero).
    /// Empty ledgers hold no work and complete at once.
    pub(crate) fn release_cursor(&self, ticket: u64) -> LedgerReleaseCursor {
        let inner = self
            .table
            .as_ref()
            .map(|table| table.single_release_cursor(Role::H9Staged, Self::key(ticket)));
        LedgerReleaseCursor { inner }
    }

    /// Initial cursor for one budgeted association release (fallback
    /// ledger chain reads during disposal invalidation). Empty
    /// ledgers hold no work and complete at once. Driven by the same
    /// [`Self::release_step`] gate as staged releases.
    pub(crate) fn release_assoc_cursor(&self, ticket: u64) -> LedgerReleaseCursor {
        let inner = self
            .table
            .as_ref()
            .map(|table| table.single_release_cursor(Role::Association, Self::key(ticket)));
        LedgerReleaseCursor { inner }
    }

    /// Drive one budgeted release (staged or association) through
    /// the shared pre-debit `gate`. Returns whether the release
    /// completed and, on completion, the removed bytes and charge when
    /// a membership was found. The caller RETAINS the returned charge
    /// until its payload drops (drop-then-refund): dropping it at
    /// unlink completion would refund the pool while the staged
    /// payload still lives. A missing key completes with `None`.
    pub(crate) fn release_step(
        &mut self,
        cursor: &mut LedgerReleaseCursor,
        gate: &mut LeafBudget,
    ) -> (bool, Option<(usize, Option<ResourceLease>)>) {
        let Some(inner) = cursor.inner.as_mut() else {
            return (true, None);
        };
        let Some(table) = self.table.as_mut() else {
            cursor.inner = None;
            return (true, None);
        };
        let (done, result) = table.release_single_step(inner, gate);
        if done {
            cursor.inner = None;
            (true, result)
        } else {
            debug_assert!(result.is_none());
            (false, None)
        }
    }

    /// Start one budgeted association mint for `bytes`: pure admission
    /// checks (byte limit, table fullness, ticket exhaustion, following
    /// the synchronous mint's order) and the preflight walk cursor for
    /// the next ticket. A missing table refuses Full (its prepare
    /// refused earlier — like the synchronous mint, which prepares
    /// inside charge and refuses when that fails).
    pub(crate) fn start_keyassoc_mint(
        &self,
        bytes: u64,
    ) -> Result<LedgerMintCursor, LedgerRefusal> {
        let total = self
            .charged_bytes()
            .checked_add(bytes)
            .ok_or(LedgerRefusal::Full)?;
        if total > self.byte_limit {
            return Err(LedgerRefusal::Full);
        }
        let bytes_usize = usize::try_from(bytes).map_err(|_| LedgerRefusal::Full)?;
        let Some(table) = self.table.as_ref() else {
            return Err(LedgerRefusal::Full);
        };
        if table.census() >= MAX_UNSETTLED_STAGED {
            return Err(LedgerRefusal::Full);
        }
        let ticket = self
            .next_keyassoc
            .checked_add(1)
            .ok_or(LedgerRefusal::Full)?;
        let walk = table.mint_walk_cursor(Role::Association, Self::key(ticket));
        Ok(LedgerMintCursor {
            bytes,
            bytes_usize,
            ticket,
            walk,
            free_scan: 0,
            phase: LedgerMintPhase::Walk,
        })
    }

    /// Restart a mint's walk with a fresh ticket after an interleaved
    /// mint took the walked one (fresh tickets cannot collide without
    /// interleave, so a hit restarts instead of refusing: the mint
    /// linearizes after the interleaved one, like a later synchronous
    /// mint). Re-runs the admission checks; their refusal ends the
    /// mint without consuming a ticket.
    pub(super) fn restart_keyassoc_mint(
        &self,
        cursor: &mut LedgerMintCursor,
    ) -> Result<(), LedgerRefusal> {
        let fresh = self.start_keyassoc_mint(cursor.bytes)?;
        cursor.ticket = fresh.ticket;
        cursor.walk = fresh.walk;
        cursor.free_scan = fresh.free_scan;
        cursor.phase = LedgerMintPhase::Walk;
        Ok(())
    }

    /// Drive one budgeted mint step through the shared pre-debit
    /// `gate`: the walk first (one leaf per head/inspect/next read),
    /// then the commit (ticket validation, byte-limit recheck, pool
    /// reserve, free pop, both index-link head reads, insert — one
    /// leaf per pop and link). Yields without advancing past a
    /// refused leaf; the caller retains the cursor (and its payload
    /// lease) until `Done`. A refused pop or link charge yields with
    /// the walk-miss retained (no re-walk); the popped slot restores
    /// and the pool lease drops, so the retry is idempotent.
    pub(crate) fn mint_step(
        &mut self,
        cursor: &mut LedgerMintCursor,
        gate: &mut LeafBudget,
    ) -> MintStepOutcome {
        loop {
            match cursor.phase {
                LedgerMintPhase::Walk => {
                    let Some(table) = self.table.as_ref() else {
                        return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                    };
                    match table.mint_walk_step(&mut cursor.walk, gate) {
                        None => return MintStepOutcome::Yield,
                        Some(true) => {
                            cursor.phase = LedgerMintPhase::Commit;
                        }
                        Some(false) => {
                            if self.restart_keyassoc_mint(cursor).is_err() {
                                return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                            }
                        }
                    }
                }
                LedgerMintPhase::Commit => {
                    if self.next_keyassoc.checked_add(1) != Some(cursor.ticket) {
                        if self.restart_keyassoc_mint(cursor).is_err() {
                            return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                        }
                        continue;
                    }
                    if self
                        .charged_bytes()
                        .checked_add(cursor.bytes)
                        .is_none_or(|total| total > self.byte_limit)
                    {
                        return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                    }
                    let Some(table) = self.table.as_ref() else {
                        return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                    };
                    if table.census() >= MAX_UNSETTLED_STAGED {
                        return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                    }
                    // Lease size and pool reserve run before the free
                    // list or the gate is touched (mirroring the
                    // synchronous charge path): a reserve refusal
                    // consumes no leaf and leaks no slot.
                    let Some(lease_bytes) =
                        cursor.bytes_usize.checked_add(OWNED_ALLOCATION_PADDING)
                    else {
                        return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                    };
                    if gate.remaining() == 0 {
                        return MintStepOutcome::Yield;
                    }
                    let charge = match &self.reserver {
                        Some(reserver) => match reserver.reserve(lease_bytes) {
                            Ok(lease) => Some(lease),
                            Err(_) => return MintStepOutcome::Done(Err(LedgerRefusal::Full)),
                        },
                        None => None,
                    };
                    // Commit leaves: the free-list pop plus the id-link
                    // and key-link head reads, one unit each. A refused
                    // link grant restores the exact vacancy and drops
                    // the lease (nothing else runs between, so the pop
                    // cannot go stale); the walk-miss stays retained
                    // and the retry re-pops idempotently.
                    let Some(table) = self.table.as_mut() else {
                        drop(charge);
                        return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                    };
                    let slot = match table.budgeted_free_pop(&mut cursor.free_scan, gate) {
                        FreePopOutcome::Yield => {
                            drop(charge);
                            return MintStepOutcome::Yield;
                        }
                        FreePopOutcome::Full => {
                            drop(charge);
                            return MintStepOutcome::Done(Err(LedgerRefusal::Full));
                        }
                        FreePopOutcome::Slot(at) => at,
                    };
                    if !gate.try_charge_n(COMMIT_LINK_LEAVES) {
                        // The retry re-pops: reset the free scan to the
                        // restored slot so an unindexed retry re-scans
                        // it instead of striding past (indexed tables
                        // re-pop from their free list either way).
                        cursor.free_scan = slot;
                        table.free_restore(slot);
                        drop(charge);
                        return MintStepOutcome::Yield;
                    }
                    #[cfg(test)]
                    table.add_test_leaf_reads_for_test(COMMIT_LINK_LEAVES);
                    table.init_fresh_operation(slot);
                    table.attach_role_member(
                        Role::Association,
                        Self::key(cursor.ticket),
                        cursor.bytes_usize,
                        charge,
                        slot,
                    );
                    self.next_keyassoc = cursor.ticket;
                    return MintStepOutcome::Done(Ok(cursor.ticket));
                }
            }
        }
    }

    pub(crate) fn charge_h8open(&mut self, ordinal: u64, bytes: u64) -> Result<(), LedgerRefusal> {
        self.charge_role(Role::H8Open, Self::key(ordinal), None, bytes)
            .map(|_| ())
    }

    pub(crate) fn release_h8open(&mut self, ordinal: u64) {
        self.release_role(Role::H8Open, Self::key(ordinal));
    }

    pub(crate) fn release_all_h8open(&mut self) {
        // Same guard as the single-release funnel: no budgeted H8
        // void in flight (the stop-path teardown must not unlink
        // under the sweep's retained chain/occupied state either).
        debug_assert!(
            self.h8_void.is_none(),
            "no sync release while a budgeted void owns the table"
        );
        // Same disposal guard as the single-release funnel: no
        // stranded staged disposal in flight either.
        debug_assert!(
            !self.staged_disposal_in_flight,
            "no sync release while a staged disposal owns the table"
        );
        if let Some(table) = self.table.as_mut() {
            table.release_role(Role::H8Open);
        }
    }

    /// Start the resumable H8 void sweep. Empty ledgers (no table or no
    /// H8 population) hold no sweep: `poll_h8_void` then completes at
    /// once with no work.
    pub(crate) fn start_h8_void(&mut self) {
        let needs = self
            .table
            .as_ref()
            .is_some_and(|table| table.population(Role::H8Open) > 0);
        self.h8_void = needs.then(ReleaseRoleCursor::new);
    }

    /// Drive the H8 void sweep through the shared pre-debit gate
    /// for at most `units` leaf units (slot visits plus chain-link
    /// reads). Returns whether the sweep completed and the units
    /// spent (never above `units`).
    pub(crate) fn poll_h8_void(&mut self, units: usize) -> (bool, usize) {
        use super::super::reservations::LeafBudget;
        let Some(cursor) = self.h8_void.as_mut() else {
            return (true, 0);
        };
        let Some(table) = self.table.as_mut() else {
            self.h8_void = None;
            return (true, 0);
        };
        let mut gate = LeafBudget::new(units);
        let done = table.release_role_step(Role::H8Open, cursor, &mut gate);
        let spent = gate.spent();
        debug_assert!(spent <= units);
        if done {
            self.h8_void = None;
        }
        (done, spent)
    }

    /// Whether a budgeted H8 void sweep still owns work.
    pub(crate) fn h8_void_pending(&self) -> bool {
        self.h8_void.is_some()
    }

    /// Mark or clear the stranded staged disposal ownership
    /// (association fallback only): set when the disposal starts,
    /// cleared when it completes or is abandoned for exit.
    pub(crate) fn set_staged_disposal_in_flight(&mut self, in_flight: bool) {
        self.staged_disposal_in_flight = in_flight;
    }

    pub(crate) fn charge_model(&mut self, token: u64, bytes: u64) -> Result<(), LedgerRefusal> {
        self.charge_role(Role::Model, Self::key(token), None, bytes)
            .map(|_| ())
    }

    pub(crate) fn release_model(&mut self, token: u64) {
        self.release_role(Role::Model, Self::key(token));
    }

    /// Charge one deferred origin before its model insertion (6.07b
    /// §§2.2/3.8): keyed by origin ticket under a deferred namespace,
    /// so the charge never collides with the origin pending call's
    /// own Model charge and needs no ledger operation when the record
    /// moves pending→detached or across Join (same ticket).
    pub(crate) fn charge_deferred(&mut self, token: u64, bytes: u64) -> Result<(), LedgerRefusal> {
        self.charge_role(Role::Model, Self::deferred_key(token), None, bytes)
            .map(|_| ())
    }

    /// Release one deferred origin's charge at consume/loss. Tickets
    /// never recycle, so releasing an already-released ticket is a
    /// no-op, never a wrong refund.
    pub(crate) fn release_deferred(&mut self, token: u64) {
        self.release_role(Role::Model, Self::deferred_key(token));
    }

    pub(super) fn deferred_key(value: u64) -> RoleKey {
        RoleKey {
            namespace: DEFERRED_NAMESPACE,
            value,
        }
    }

    pub(crate) fn mint_keyassoc(&mut self, bytes: u64) -> Result<u64, LedgerRefusal> {
        self.mint_keyassoc_from_stage(bytes, None)
    }

    /// `Some`-source callers must release the staged member right after the mint.
    pub(crate) fn mint_keyassoc_from_stage(
        &mut self,
        bytes: u64,
        source: Option<&StagedResourceOrigin>,
    ) -> Result<u64, LedgerRefusal> {
        let (existing, credit) = match source {
            Some(source) => {
                if self.generation != Some(source.generation)
                    || self
                        .table
                        .as_ref()
                        .and_then(|table| table.reservation(Role::H9Staged, source.key))
                        != Some(source.id)
                {
                    return Err(LedgerRefusal::ReplayRefused);
                }
                // The replayed association consumes the staged
                // custody it joins: credit the staged bytes the
                // replay releases right after this mint, so
                // at-capacity fallback replay accounts (N15). This
                // matches release-then-mint ordering exactly while
                // the staged reservation stays live for custody.
                let credit = self
                    .table
                    .as_ref()
                    .and_then(|table| table.member_bytes(Role::H9Staged, source.key))
                    .unwrap_or(0) as u64;
                (Some(source.id), credit)
            }
            None => (None, 0),
        };
        let ticket = self
            .next_keyassoc
            .checked_add(1)
            .ok_or(LedgerRefusal::Full)?;
        self.charge_role_with_credit(
            Role::Association,
            Self::key(ticket),
            existing,
            bytes,
            credit,
        )?;
        self.next_keyassoc = ticket;
        Ok(ticket)
    }

    pub(crate) fn release_keyassoc(&mut self, ticket: u64) {
        self.release_role(Role::Association, Self::key(ticket));
    }

    pub(crate) fn staged(&self) -> usize {
        self.table
            .as_ref()
            .map_or(0, |table| table.population(Role::H9Staged))
    }
}
