//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Until when each row's calls were counted, told when the counting ends.

use super::*;
use std::collections::BTreeMap;

/// What the end of the counting said about the rows.
#[derive(Debug, Default)]
pub(crate) struct SaidAtEnd {
    /// Through when each row is complete, with every count that waited then.
    rows: BTreeMap<(CallerId, ModuleId), u64>,
    /// Pairs whose waiting count could still go to more than one row.
    undecided: HashSet<PairKey>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// The publication refused the waiting count of a pair: its row is
    /// complete only through the reading before it. Returns that instant, and
    /// takes back what the end of the counting said of the row. Before the end
    /// the row names its last reading anyway.
    pub(super) fn counted_until_without(&mut self, key: PairKey, caller: CallerId) -> Option<u64> {
        let (modules, base_since) = match self.pairs.pair_targets.get(&key)? {
            PairTarget::Pending {
                modules,
                base_since,
                ..
            } => (&modules[..], *base_since),
            // An earlier waiting count got its row just now.
            PairTarget::Bound {
                module, base_since, ..
            } => (std::slice::from_ref(module), *base_since),
            PairTarget::Suspended { base_since, .. } => (&[][..], *base_since),
            PairTarget::Dropped { .. } => return None,
        };
        let before = self.placement.row_end(&key).unwrap_or(base_since);
        // The row that has the earlier calls, when several could take these.
        let row = self.recovery.recoveries.get(&key);
        let row = row.and_then(|recovery| self.registry.module(recovery.carrier()));
        let row = row.map(|record| record.key.clone());
        let module = match modules {
            [module] => Some(module),
            _ => row.as_ref(),
        };
        if let Some(module) = module
            && let Some(id) = self.registry.module_id_for(module)
            && let Some(said) = self.placement.said_at_end()
            && let Some(until_ns) = said.rows.get_mut(&(caller, id))
        {
            *until_ns = before.min(*until_ns);
            self.registry.note_counted_until(caller, module, *until_ns);
        }
        Some(before)
    }

    /// The row got the calls of a reading of `key`. Once the counting has
    /// ended the row has its instant already, unless it was not known then
    /// which row would get them.
    pub(super) fn note_row_took(
        &mut self,
        key: &PairKey,
        caller: CallerId,
        module: &ModuleKey,
        read_ns: u64,
    ) {
        let mut until_ns = read_ns;
        if let Some(said) = self.placement.said_at_end()
            && let Some(id) = self.registry.module_id_for(module)
            && let Some(row_ns) = said.rows.get(&(caller, id))
        {
            // Said again when decided: a row that the count only now makes
            // was not there to hear it.
            until_ns = if said.undecided.contains(key) {
                read_ns.min(*row_ns)
            } else {
                *row_ns
            };
        }
        self.registry.note_counted_until(caller, module, until_ns);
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
        let mut undecided = HashSet::new();
        for (key, target) in &self.pairs.pair_targets {
            let held = self.pairs.pair_counts.get(key).map(|held| held.read());
            let complete = |told: u64, added: u64, added_ns: u64| {
                let row_end = self.placement.row_end_before(key, told);
                row_end.unwrap_or(match held {
                    Some(held) if held.count > added => added_ns,
                    Some(held) => all_read_ns.max(held.anchor_ns),
                    // Seen again, and no reading had more calls since.
                    None => all_read_ns.max(added_ns),
                })
            };
            let row = match target {
                PairTarget::Bound {
                    caller,
                    module,
                    base,
                    staged,
                    staged_ns,
                    ..
                } => self
                    .registry
                    .module_id_for(module)
                    .map(|module| ((*caller, module), complete(*base, *staged, *staged_ns))),
                PairTarget::Pending {
                    caller,
                    modules,
                    base,
                    staged,
                    staged_ns,
                    ..
                } => match &modules[..] {
                    [module] => self
                        .registry
                        .module_id_for(module)
                        .map(|module| ((*caller, module), complete(*base, *staged, *staged_ns))),
                    _ => {
                        undecided.insert(*key);
                        None
                    }
                },
                PairTarget::Suspended { caller, .. } => self
                    .recovery
                    .recoveries
                    .get(key)
                    .map(|recovery| (*caller, recovery.carrier()))
                    .zip(self.placement.row_end(key)),
                PairTarget::Dropped { .. } => None,
            };
            if let Some((row, at_ns)) = row {
                until
                    .entry(row)
                    .and_modify(|was| *was = (*was).min(at_ns))
                    .or_insert(at_ns);
            }
        }
        for ((caller, module), until_ns) in &until {
            let Some(module) = self
                .registry
                .module(*module)
                .map(|record| record.key.clone())
            else {
                continue;
            };
            self.registry
                .note_counted_until(*caller, &module, *until_ns);
        }
        self.placement.say_at_end(SaidAtEnd {
            rows: until,
            undecided,
        });
    }
}
