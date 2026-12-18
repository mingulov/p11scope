//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Only availability saturates. An overlapping phase cannot spend the
//! unfiled part of a different phase by releasing an oversized request.

use super::HandleTable;

#[derive(Debug, Default)]
pub(super) struct Holds {
    trusted: usize,
    count: usize,
    prearm: usize,
}

impl HandleTable {
    /// Initial and module-only setup use a single combined hold. The
    /// coordinator replaces its semantic hold after returning the old one.
    pub(crate) fn reserve_rows(&mut self, rows: usize) {
        let total = self.holds.trusted.saturating_add(rows);
        self.holds.trusted = if self.pending.is_some() {
            total
        } else {
            total.min(self.cap)
        };
    }

    pub(crate) fn reserve_manifest_rows(&mut self, rows: usize) -> usize {
        let trusted = if self.pending.is_some() {
            rows
        } else {
            rows.min(self.cap)
        };
        self.holds.trusted = trusted;
        trusted
    }

    pub(crate) fn release_rows(&mut self, rows: usize) {
        self.holds.trusted = self.holds.trusted.saturating_sub(rows);
    }

    pub(crate) fn replace_count_demand(&mut self, rows: usize) {
        self.holds.count = rows;
    }

    /// Keep the shipped coordinator's accounting until it opts into
    /// continuing scans. A continuing table tracks this phase separately.
    pub(crate) fn with_prearm_hold<T>(
        &mut self,
        rows: usize,
        file: impl FnOnce(&mut Self) -> T,
    ) -> T {
        if self.pending.is_some() {
            self.holds.prearm = rows;
            let result = file(self);
            self.holds.prearm = 0;
            result
        } else {
            let rows = rows.min(self.cap);
            self.reserve_rows(rows);
            let result = file(self);
            self.release_rows(rows);
            result
        }
    }

    pub(crate) fn scan_cap(&self) -> usize {
        self.cap
            .saturating_sub(self.holds.trusted)
            .saturating_sub(self.holds.prearm)
            .saturating_sub(self.holds.count)
    }

    #[cfg(test)]
    pub(crate) fn outstanding(&self) -> (usize, usize, usize) {
        (self.holds.trusted, self.holds.count, self.holds.prearm)
    }
}

#[cfg(test)]
mod tests {
    use super::HandleTable;
    use crate::discovery::handle_table::{AcquireOutcome, DeferredReason, RowId};
    use crate::discovery::identity::ProvedEntry;

    #[test]
    fn overlapping_holds_release_exactly_one_phase_on_a_shared_pin() {
        let mut table = HandleTable::continuing(2);
        let file = tempfile::NamedTempFile::new().unwrap();
        let key = p11scope_manifest::maps::ObjectKey {
            device: p11scope_manifest::maps::Device {
                major: 12,
                minor: 34,
            },
            inode: 9,
        };
        let open = || {
            ProvedEntry::for_test(
                file.reopen().unwrap(),
                key,
                "one",
                Some(crate::discovery::handle_table::tests::mapped_proof_for(key)),
            )
        };
        let pin = open();
        let (normal, lendable) = table.derive_key(&pin.meta, &pin.file);
        assert!(lendable && !normal.private);
        let pin = pin.with_unique(false);
        let (private, lendable) = table.derive_key(&pin.meta, &pin.file);
        assert!(!lendable && private.private);
        let bare = HandleTable::bare_key(&std::sync::Arc::new(pin.file));
        assert!(bare.private);
        let file_trusted = |table: &mut HandleTable| {
            let pin = open();
            table
                .acquire(pin.file, &pin.meta, DeferredReason::Trusted)
                .held("trusted")
        };
        table.reserve_rows(5);
        assert_eq!(table.outstanding(), (5, 0, 0));
        table.release_rows(5);
        table.reserve_manifest_rows(usize::MAX);
        assert_eq!(table.outstanding(), (usize::MAX, 0, 0));
        table.reserve_manifest_rows(1);
        assert_eq!(table.scan_cap(), 1);
        let a = file_trusted(&mut table);
        let b = table.with_prearm_hold(2, |table| {
            assert_eq!(table.outstanding(), (1, 0, 2));
            assert_eq!(table.scan_cap(), 0);
            file_trusted(table)
        });
        assert!(a.handle.ptr_eq(&b.handle));
        assert_eq!(
            (table.stats().admits, table.stats().shares, table.len()),
            (1, 1, 1)
        );
        assert_eq!(table.outstanding(), (1, 0, 0));
        assert_eq!(table.scan_cap(), 1);
        drop(a);
        assert_eq!(table.prune(2).reaped, 0);
        table.release_rows(1);
        table.with_prearm_hold(1, |table| assert_eq!(table.scan_cap(), 1));
        drop(b);
        assert_eq!(table.prune(2).reaped, 1);
        assert_eq!(table.scan_cap(), 2);

        // A final legal filing must not let a synchronous trusted miss
        // wrap into an old lease or panic (a paid promotion needs no id).
        table.next_row = RowId::MAX - 2;
        let last = file_trusted(&mut table);
        assert_eq!(last.handle.id(), RowId::MAX - 2);
        assert!(file_trusted(&mut table).handle.ptr_eq(&last.handle));
        drop(last);
        for _ in 0..2 {
            let pin = open();
            assert!(matches!(
                table.acquire(pin.file, &pin.meta, DeferredReason::Trusted),
                AcquireOutcome::Deferred(DeferredReason::Trusted)
            ));
        }
        assert_eq!(
            (table.next_row, table.stats().admits, table.stats().defers),
            (RowId::MAX - 1, 2, 2)
        );
    }

    #[test]
    fn single_pass_setup_stays_compatible_until_activation() {
        let mut table = HandleTable::new(2);
        assert_eq!(table.reserve_manifest_rows(7), 2);
        table.release_rows(2);
        table.reserve_manifest_rows(1);
        table.with_prearm_hold(1, |table| assert_eq!(table.scan_cap(), 0));
        assert_eq!(table.scan_cap(), 1);
        table.with_prearm_hold(3, |table| assert_eq!(table.outstanding(), (2, 0, 0)));
        assert_eq!(table.scan_cap(), 2);
    }
}
