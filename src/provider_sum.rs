//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one owner of a total over providers.
//!
//! Every provider is an instance of its own and keeps all its calls, so a
//! total is the sum over all of them, whatever the kind of file. A call that
//! one provider passes on to another is a call at each of them. Who made a
//! call is not recorded, so a total with more than one provider says so.

use std::collections::BTreeSet;

use crate::metrics::SlotReport;
use crate::plan::{ModuleId, TargetObject};
use crate::render::DiscoveredModule;

/// Stands with a total of calls or entries over more than one provider.
pub(crate) const PASSED_ON_CALLS: &str = "A call that is passed on from one provider to another \
     counts at each of them, so this can be more than the calls the programs made.";

/// Stands with a total of inventory entries over more than one provider.
/// Inventory entries also hold the calls a provider makes inside itself.
pub(crate) const PASSED_ON_ENTRIES: &str = "A call that is passed on from one provider to another \
     counts at each of them, and a call that a provider makes inside itself counts too, so this \
     can be more than the calls the programs made.";

/// Stands with key operations counted at more than one provider.
pub(crate) const PASSED_ON_OPERATIONS: &str = "Counted at each provider; an operation passed on \
     between providers appears at each of them.";

/// Completed calls, returned errors and entries without a return, added up
/// over every provider, and which providers had any of them.
/// The provider key is the report's module id, or the inventory registry's.
#[derive(Debug, Clone)]
pub(crate) struct ProviderSum<K = ModuleId> {
    pub(crate) calls: u64,
    pub(crate) errors: u64,
    pub(crate) in_flight: u64,
    providers: BTreeSet<K>,
}

impl<K> Default for ProviderSum<K> {
    fn default() -> Self {
        Self {
            calls: 0,
            errors: 0,
            in_flight: 0,
            providers: BTreeSet::new(),
        }
    }
}

impl<K: Ord> ProviderSum<K> {
    /// Add one row. A row whose provider is not known is still part of the
    /// totals; it cannot show that a second provider had calls.
    pub(crate) fn add(&mut self, provider: Option<K>, calls: u64, errors: u64, in_flight: u64) {
        self.calls = self.calls.saturating_add(calls);
        self.errors = self.errors.saturating_add(errors);
        self.in_flight = self.in_flight.saturating_add(in_flight);
        if let Some(provider) = provider
            && (calls > 0 || errors > 0 || in_flight > 0)
        {
            self.providers.insert(provider);
        }
    }

    fn several_providers(&self) -> bool {
        self.providers.len() > 1
    }

    /// The sentence beside a total of calls; `None` with one provider.
    pub(crate) fn calls_sentence(&self) -> Option<&'static str> {
        self.several_providers().then_some(PASSED_ON_CALLS)
    }

    /// The sentence beside a total of inventory entries.
    pub(crate) fn entries_sentence(&self) -> Option<&'static str> {
        self.several_providers().then_some(PASSED_ON_ENTRIES)
    }

    /// The sentence beside key operations; `None` with one provider.
    pub(crate) fn operations_sentence(&self) -> Option<&'static str> {
        self.several_providers().then_some(PASSED_ON_OPERATIONS)
    }
}

impl ProviderSum {
    /// The sum over the report rows. A row without a sole owner belongs to
    /// the provider whose file holds the counted function, when one does.
    pub(crate) fn of_rows(reports: &[SlotReport], modules: &[DiscoveredModule]) -> Self {
        let mut sum = Self::default();
        for row in reports {
            sum.add(
                row_provider(row, modules),
                row.calls,
                row.errors,
                row.in_flight,
            );
        }
        sum
    }
}

/// The sentence that stands beside a count summed over providers, when more
/// than one provider had calls.
pub(crate) fn passed_on_sentence(
    reports: &[SlotReport],
    ev: &crate::render::Evidence,
) -> Option<&'static str> {
    ProviderSum::of_rows(reports, &ev.discovery.modules).calls_sentence()
}

/// The provider a report row counts at: its sole owner, else the file that
/// holds the counted function.
pub(crate) fn row_provider(row: &SlotReport, modules: &[DiscoveredModule]) -> Option<ModuleId> {
    row.module.or_else(|| {
        let target = row.target_object.as_ref()?;
        module_of_file(target, modules)
    })
}

fn module_of_file(target: &TargetObject, modules: &[DiscoveredModule]) -> Option<ModuleId> {
    modules
        .iter()
        .find(|module| module.identity == Some(target.identity) && module.sha256 == target.sha256)
        .map(|module| module.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_every_provider_and_names_passing_on_only_for_two_or_more() {
        let mut sum = ProviderSum::default();
        sum.add(Some(ModuleId(1)), 49, 1, 0);
        sum.add(Some(ModuleId(1)), 2, 0, 1);
        // A provider that had nothing does not count as a second one.
        sum.add(Some(ModuleId(2)), 0, 0, 0);
        sum.add(None, 3, 0, 0);
        assert_eq!((sum.calls, sum.errors, sum.in_flight), (54, 1, 1));
        assert_eq!(sum.calls_sentence(), None);
        assert_eq!(sum.operations_sentence(), None);
        sum.add(Some(ModuleId(2)), 0, 0, 1);
        assert_eq!(sum.calls_sentence(), Some(PASSED_ON_CALLS));
        assert_eq!(sum.operations_sentence(), Some(PASSED_ON_OPERATIONS));
    }

    /// A container wrote its copy of the library, and the copy has the numbers of
    /// the original. A call that has no sole owner counts for the file it went
    /// into, and for none when no row is about that file.
    #[test]
    fn a_copy_with_the_same_numbers_is_another_provider() {
        use crate::discovery::identity::KernelFileIdentity;
        let identity = KernelFileIdentity::scripted(0, 102, 7);
        let file = |sha256: &str| TargetObject {
            dev: (0, 102),
            ino: 7,
            sha256: Some(sha256.into()),
            identity,
        };
        let row = |id, sha256: &str| {
            let mut row = crate::render::tests::discovered_fixture();
            row.id = ModuleId(id);
            row.identity = Some(identity);
            row.dev = (0, 102);
            row.ino = 7;
            row.sha256 = Some(sha256.into());
            row
        };
        let modules = [row(1, "original"), row(2, "copy")];
        let provider = |file: &TargetObject| module_of_file(file, &modules);
        assert_eq!(provider(&file("original")), Some(ModuleId(1)));
        assert_eq!(provider(&file("copy")), Some(ModuleId(2)));
        assert_eq!(provider(&file("another")), None);
        // The original goes on under the numbers of another container.
        let mut moved = file("original");
        moved.dev = (0, 104);
        assert_eq!(provider(&moved), Some(ModuleId(1)));
    }
}
