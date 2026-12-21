//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/reservations.rs

use super::*;

impl<C> ReservationTable<C> {
    pub(in crate::semantics_objects::journal) fn census(&self) -> usize {
        self.live
    }

    pub(in crate::semantics_objects::journal) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(in crate::semantics_objects::journal) fn population(&self, role: Role) -> usize {
        self.populations[role.index()]
    }

    /// Test-only sum of one role's retained member bytes.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn role_bytes_for_test(&self, role: Role) -> usize {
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
    pub(in crate::semantics_objects::journal) fn test_slot_visits_for_test(&self) -> usize {
        self.test_slot_visits.get()
    }

    /// Test-only reset of the lookup cost counter.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn reset_test_slot_visits_for_test(&self) {
        self.test_slot_visits.set(0);
    }

    /// Test-only read of the unified budgeted-leaf counter.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn test_leaf_reads_for_test(&self) -> usize {
        self.test_leaf_reads.get()
    }

    /// Test-only reset of the unified budgeted-leaf counter.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn reset_test_leaf_reads_for_test(&self) {
        self.test_leaf_reads.set(0);
    }

    /// Test-only add to the unified budgeted-leaf counter: the ledger
    /// commit charges its two index-link head reads through the gate
    /// and reports both here alongside the debit.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn add_test_leaf_reads_for_test(
        &self,
        leaves: usize,
    ) {
        self.test_leaf_reads
            .set(self.test_leaf_reads.get() + leaves);
    }

    /// Test-only read of the sync-walk counter.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn test_preflight_reads_for_test(&self) -> usize {
        self.test_preflight_reads.get()
    }

    /// Test-only reset of the sync-walk counter.
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) fn reset_test_preflight_reads_for_test(&self) {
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
    pub(in crate::semantics_objects::journal) fn staged_keys_for_test(&self) -> Vec<RoleKey> {
        self.slots
            .iter()
            .filter_map(|slot| {
                slot.operation.as_ref()?.roles[Role::H9Staged.index()]
                    .as_ref()
                    .map(|member| member.key)
            })
            .collect()
    }

    pub(in crate::semantics_objects::journal) fn reservation(
        &self,
        role: Role,
        key: RoleKey,
    ) -> Option<ReservationId> {
        let at = self.key_slot(role, key)?;
        self.slots[at].operation.as_ref()?.aliases[0]
    }

    pub(in crate::semantics_objects::journal) fn member_bytes(
        &self,
        role: Role,
        key: RoleKey,
    ) -> Option<usize> {
        let at = self.key_slot(role, key)?;
        self.slots[at].operation.as_ref()?.roles[role.index()]
            .as_ref()
            .map(|member| member.bytes)
    }

    /// Read one original operation after its H8 lookup. A completed fallback
    /// may release neither an outstanding raw copy nor a converted model call.
    pub(in crate::semantics_objects::journal) fn unconverted_staging(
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
    pub(in crate::semantics_objects::journal) fn unconverted_original(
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
}
