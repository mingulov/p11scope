//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Debit-before-read credit for the bounded recovery cursors.
//!
//! A recovery cursor ([`super::recovery_cursor`]) never holds the journal
//! adapter or the model. It sees only [`super::journal::JournalLeaves`] and
//! [`super::state::ModelLeaves`], whose fields are private to their owning
//! modules, and every accessor on them consumes a [`Paid`] token (or a
//! decision token minted by a paid probe). Only [`Credit::pay`] mints a
//! `Paid`, after debiting one unit from the slice and from the caller's
//! service budget. Reading a leaf without paying for it therefore does not
//! compile.
//!
//! One unit pays for one leaf: one row visited (an open entry, a refused
//! begin, a key, a claim, a model view/session/binding/call/deferred
//! record) plus the constant number of indexed lookups that decide it.
//! Iterating a nested collection is never part of a unit: each element is
//! its own leaf, paid before it is read. O(1) emptiness/length metadata
//! of an owned collection and bulk frees that read no leaf are unpaid
//! (owner rule 2026-11-13).

/// One debited unit of recovery credit. It has no public constructor and
/// is neither `Clone` nor `Copy`: each leaf accessor consumes one.
#[must_use = "a paid unit is spent on the leaf it pays for"]
#[derive(Debug)]
pub(in crate::semantics_objects) struct Paid {
    _sealed: (),
}

/// One slice of recovery credit: at most a slice cap of units, never more
/// than the caller's service budget, both debited in lockstep.
pub(in crate::semantics_objects) struct Credit<'a> {
    left: usize,
    budget: &'a mut usize,
    /// Test-only count of units this slice debited. The adapter harvests
    /// it after each recovery slice into its cumulative recovery-units
    /// counter, so tests observe every paid unit (journal leaves, model
    /// rows, claim-probe deposits, doom decisions, empty-table probes),
    /// not just the rows the leaf visitors name. Never authority.
    #[cfg(test)]
    spent_here: usize,
}

impl<'a> Credit<'a> {
    /// A slice of at most `cap` units drawn from `budget`.
    pub(in crate::semantics_objects) fn slice(cap: usize, budget: &'a mut usize) -> Self {
        Self {
            left: cap.min(*budget),
            budget,
            #[cfg(test)]
            spent_here: 0,
        }
    }

    /// Units left in this slice.
    pub(in crate::semantics_objects) fn left(&self) -> usize {
        self.left
    }

    /// Test-only: units this slice debited so far.
    #[cfg(test)]
    pub(in crate::semantics_objects) fn spent(&self) -> usize {
        self.spent_here
    }

    /// Debit one unit, or `None` when the slice is spent (the caller
    /// yields with its resume position, having read nothing).
    pub(in crate::semantics_objects) fn pay(&mut self) -> Option<Paid> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        *self.budget = self.budget.saturating_sub(1);
        #[cfg(test)]
        {
            self.spent_here += 1;
        }
        Some(Paid { _sealed: () })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credit_never_pays_past_its_slice_or_budget() {
        let mut budget = 3usize;
        let mut credit = Credit::slice(64, &mut budget);
        assert_eq!(credit.left(), 3);
        assert_eq!(credit.spent(), 0);
        assert!(credit.pay().is_some() && credit.pay().is_some());
        assert_eq!(credit.left(), 1);
        assert_eq!(credit.spent(), 2);
        assert!(credit.pay().is_some());
        assert!(credit.pay().is_none(), "a spent slice mints nothing");
        assert_eq!(credit.spent(), 3, "every debited unit counts");
        assert_eq!(budget, 0);
        let mut budget = 100usize;
        let mut credit = Credit::slice(2, &mut budget);
        assert!(credit.pay().is_some() && credit.pay().is_some());
        assert!(
            credit.pay().is_none(),
            "the slice cap binds below the budget"
        );
        assert_eq!(credit.spent(), 2);
        assert_eq!(budget, 98);
    }

    /// Per-item absence of credit construction: no production item
    /// may mint credit. The error names the offending item.
    fn check_no_credit_construction(
        items: &[crate::test_support::split_sources::Item],
    ) -> Result<(), String> {
        for forbidden in ["Credit::slice", "Credit {", "usize::MAX"] {
            for item in items {
                if item.body.contains(forbidden) {
                    return Err(format!(
                        "the recovery cursor must not contain `{forbidden}` ({} at {}:{})",
                        item.name, item.file, item.line
                    ));
                }
            }
        }
        Ok(())
    }

    fn write_fixture_file(dir: &tempfile::TempDir, rel: &str, text: &str) {
        let path = dir.path().join(rel);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dirs");
        std::fs::write(&path, text).expect("fixture writes");
    }

    /// Killing fixture: a clean root item plus a violating later
    /// item; the per-item check must fail naming the violator.
    #[test]
    fn credit_check_rejects_construction_in_later_item() {
        let dir = tempfile::tempdir().expect("fixture tempdir");
        write_fixture_file(
            &dir,
            "src/fx.rs",
            "fn clean() {}\n\nfn violator() {\n    let _ = Credit::slice;\n}\n",
        );
        let items =
            crate::test_support::split_sources::production_items_in_at(dir.path(), "src/fx.rs");
        let error = check_no_credit_construction(&items).expect_err("violator must fail");
        assert!(error.contains("violator"), "{error:?}");
    }

    /// The recovery cursor never mints its own credit: every slice it
    /// spends comes from the service budget its caller passed in.
    #[test]
    fn recovery_cursor_never_constructs_credit() {
        let items = crate::test_support::split_sources::production_items_in(
            "src/semantics_objects/recovery_cursor.rs",
        );
        check_no_credit_construction(&items).unwrap();
    }

    /// Killing test: production text hidden in a split child must
    /// still be inspected. A prefix cut at the root's own test
    /// marker stops before the child and misses the violation.
    #[test]
    fn cursor_prefix_cut_survives_adversarial_split() {
        let dir = tempfile::tempdir().expect("fixture tempdir creates");
        let root = dir.path().join("src/fx.rs");
        std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
        std::fs::write(&root, "mod part;\nfn f() {}\n#[cfg(test)]\nmod tests;\n")
            .expect("root writes");
        let child = dir.path().join("src/fx/part.rs");
        std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
        std::fs::write(
            &child,
            "//! split-from: src/fx.rs\nfn g() {\n    let _ = Credit::slice;\n}\n",
        )
        .expect("child writes");
        std::fs::write(dir.path().join("src/fx/tests.rs"), "#[test]\nfn t() {}\n")
            .expect("tests child writes");
        let items =
            crate::test_support::split_sources::production_items_in_at(dir.path(), "src/fx.rs");
        assert!(
            items.iter().any(|item| item.body.contains("Credit::slice")),
            "production items expose the child violation"
        );
        let legacy_prefix = crate::test_support::split_sources::join_chunk_texts(
            &crate::test_support::split_sources::read_chunks_at(dir.path(), "src/fx.rs")
                .expect("fixture reads"),
        )
        .split("#[cfg(test)]\nmod tests")
        .next()
        .expect("marker exists")
        .to_owned();
        assert!(
            !legacy_prefix.contains("Credit::slice"),
            "a prefix cut at the root marker misses child production text"
        );
    }
}
