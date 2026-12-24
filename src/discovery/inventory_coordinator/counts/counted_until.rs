//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Until when each row's calls were counted, told when the counting ends.

use super::*;
use std::collections::BTreeMap;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The publication refused the waiting count of a pair: its row is
    /// complete only through the reading before it. Says so in the row, also
    /// after the counting ended, and returns that instant.
    pub(super) fn counted_until_without(&mut self, key: PairKey, caller: CallerId) -> Option<u64> {
        let Some(PairTarget::Pending {
            modules,
            base_since,
            ..
        }) = self.pairs.pair_targets.get(&key)
        else {
            return None;
        };
        let before = *base_since;
        if let [module] = &modules[..]
            && let Some(id) = self.registry.module_id_for(module)
            && let Some(edge) = self.registry.edge(caller, id)
        {
            let told = self.registry.counted_until_ns(edge).unwrap_or(before);
            self.registry
                .note_counted_until(caller, module, told.min(before));
        }
        Some(before)
    }

    /// The counting ends: every counted row gets the instant through which
    /// its count is complete. That is the start of the last complete reading
    /// of all counters, or the row's own later reading; for a row with calls
    /// that were not added it is the last reading that was. A row counted at
    /// several places is complete only through the earliest of them.
    pub(in crate::discovery::engine::inventory_coordinator) fn note_counted_until(&mut self) {
        let all_read_ns = self
            .coverage
            .capture()
            .and_then(|capture| capture.counters_read_ns)
            .unwrap_or(0);
        let mut until: BTreeMap<(CallerId, ModuleId), u64> = BTreeMap::new();
        for (key, target) in &self.pairs.pair_targets {
            let held = self.pairs.pair_counts.get(key).map(|held| held.read());
            let complete = |added: u64, added_ns: u64| match held {
                Some(held) if held.count > added => added_ns,
                Some(held) => all_read_ns.max(held.anchor_ns),
                None => added_ns,
            };
            let row = match target {
                PairTarget::Bound {
                    caller,
                    module,
                    staged,
                    staged_ns,
                    ..
                } => self
                    .registry
                    .module_id_for(module)
                    .map(|module| ((*caller, module), complete(*staged, *staged_ns))),
                PairTarget::Pending {
                    caller,
                    modules,
                    staged,
                    staged_ns,
                    ..
                } => match &modules[..] {
                    [module] => self
                        .registry
                        .module_id_for(module)
                        .map(|module| ((*caller, module), complete(*staged, *staged_ns))),
                    _ => None,
                },
                PairTarget::Suspended { caller, .. } => {
                    self.recovery.recoveries.get(key).map(|recovery| {
                        ((*caller, recovery.carrier()), recovery.counted_until_ns())
                    })
                }
                PairTarget::Dropped { .. } => None,
            };
            if let Some((row, at_ns)) = row {
                until
                    .entry(row)
                    .and_modify(|was| *was = (*was).min(at_ns))
                    .or_insert(at_ns);
            }
        }
        for ((caller, module), until_ns) in until {
            let Some(module) = self
                .registry
                .module(module)
                .map(|record| record.key.clone())
            else {
                continue;
            };
            self.registry.note_counted_until(caller, &module, until_ns);
        }
    }
}
