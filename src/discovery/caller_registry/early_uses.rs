//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Uses of a library by a known program before a look has shown that the
//! program maps it.
//!
//! A program can load a library and call it between two looks. The kernel
//! names the program, so the calls are its own; only the row is missing yet.
//! They wait here for the look that brings it, also when the program had
//! unloaded the library in between and loads it again. A use is refused when no
//! look can come any more: the program has ended, or the capture.

use super::{CallerId, CallerRegistry, ModuleKey, Mutation};
use std::collections::{BTreeMap, HashSet};

/// The uses that wait, and for whom a look can still come.
pub(super) struct EarlyUses {
    looked_at: HashSet<CallerId>,
    waiting: BTreeMap<CallerId, Vec<Mutation>>,
}

/// Whose use it is, and of which library.
fn use_of(mutation: &Mutation) -> Option<(CallerId, &[ModuleKey])> {
    match mutation {
        Mutation::NoteBoundWitness {
            caller, modules, ..
        } => Some((*caller, modules)),
        Mutation::NotePendingCount {
            caller, modules, ..
        } => Some((*caller, modules)),
        _ => None,
    }
}

impl EarlyUses {
    pub(super) fn new() -> Self {
        Self {
            looked_at: HashSet::new(),
            waiting: BTreeMap::new(),
        }
    }

    pub(super) fn waiting(&self) -> impl Iterator<Item = &Mutation> {
        self.waiting.values().flatten()
    }
}

impl CallerRegistry {
    /// `caller` runs and is looked at again: a use of a library that no look
    /// has shown in it yet waits.
    pub(crate) fn expect_look(&mut self, caller: CallerId) {
        self.early_uses.looked_at.insert(caller);
    }

    /// Nobody looks at `caller` any more.
    pub(super) fn expect_no_look(&mut self, caller: CallerId) {
        self.early_uses.looked_at.remove(&caller);
    }

    /// Nobody is looked at any more: the next publication settles every use
    /// that waits. Whether there is one.
    pub(crate) fn expect_no_more_looks(&mut self) -> bool {
        self.early_uses.looked_at.clear();
        !self.early_uses.waiting.is_empty()
    }

    /// Keeps `mutation` when it is a use whose row can still come; gives it
    /// back when it can be applied.
    pub(super) fn keep_early_use(&mut self, mutation: Mutation) -> Option<Mutation> {
        if let Mutation::NotePendingCount {
            pending_id, caller, ..
        } = &mutation
        {
            self.settle_contained_in(*caller, *pending_id);
        }
        self.keep_if_early(mutation)
    }

    /// The count `later` has all calls of an earlier one that waits: that one
    /// goes first, into its row or out of the way. So no call is told twice,
    /// and one count waits for each counter.
    fn settle_contained_in(&mut self, caller: CallerId, later: u64) {
        let Some(waiting) = self.early_uses.waiting.get_mut(&caller) else {
            return;
        };
        let contained = waiting.iter().position(|mutation| {
            matches!(mutation, Mutation::NotePendingCount { pending_id, .. }
                if self.witness.is_contained_in(*pending_id, later))
        });
        if let Some(at) = contained {
            let mutation = waiting.remove(at);
            self.apply(mutation, None);
        }
    }

    fn keep_if_early(&mut self, mutation: Mutation) -> Option<Mutation> {
        let of = use_of(&mutation).and_then(|(caller, modules)| {
            let early = !modules.is_empty()
                && self.early_uses.looked_at.contains(&caller)
                && modules
                    .iter()
                    .filter_map(|module| self.module_id_for(module))
                    .all(|module| self.edge(caller, module).is_none());
            early.then_some(caller)
        });
        let Some(caller) = of else {
            return Some(mutation);
        };
        let waiting = self.early_uses.waiting.entry(caller).or_default();
        waiting.push(mutation);
        None
    }

    /// Applies the waiting uses that have their row now, and those that get
    /// none any more, those of one program in the order in which they came.
    pub(super) fn settle_early_uses(&mut self) {
        for mutation in std::mem::take(&mut self.early_uses.waiting)
            .into_values()
            .flatten()
        {
            if let Some(mutation) = self.keep_if_early(mutation) {
                self.apply(mutation, None);
            }
        }
    }
}
