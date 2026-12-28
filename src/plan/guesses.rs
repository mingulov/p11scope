//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Tables that only look like function lists, beside a proven one.

use super::*;
use p11scope_file_functions::{function_names, getter_kind};

const GUESS_REASON: &str = "a possible second function table was not used: nothing connects it to \
     this provider's proven table";

/// Whether the function at this position is a getter. A manifest or an export
/// list names those without any table, so they prove none.
fn is_getter(position: u16) -> bool {
    let name = function_names().get(usize::from(position));
    name.is_some_and(|name| getter_kind(name).is_some())
}

/// Drops the targets of every guessed table of a provider that also has a
/// proven one, and names each dropped table once. A guess stays when it is
/// tied to the provider: all its functions are in the provider's own file (a
/// second list whose getter nobody called yet), or it shares a function at the
/// same position with a proven table.
pub(super) fn without_guesses_beside_proven(mut found: Vec<Discovered<'_>>) -> Vec<Discovered<'_>> {
    let mut proven: BTreeMap<PinnedObjectId, BTreeSet<(u16, PinnedObjectId, u64)>> =
        BTreeMap::new();
    for module in &found {
        for target in &module.targets {
            if target.name_authorized
                && let Some(ordinal) = target.ordinal.map(|slot| slot.ordinal)
                && !is_getter(ordinal)
            {
                proven.entry(module.object).or_default().insert((
                    ordinal,
                    target.object,
                    target.file_offset,
                ));
            }
        }
    }
    for module in &mut found {
        let Some(proven) = proven.get(&module.object) else {
            continue;
        };
        let guesses: BTreeSet<usize> = (module.targets.iter())
            .filter(|target| !target.name_authorized)
            .filter_map(|target| target.table)
            .collect();
        let foreign: BTreeSet<usize> = (module.targets.iter())
            .filter(|target| target.object != module.object)
            .filter_map(|target| target.table)
            .collect();
        let shared: BTreeSet<usize> = (module.targets.iter())
            .filter(|target| {
                (target.ordinal.as_ref()).is_some_and(|slot| {
                    proven.contains(&(slot.ordinal, target.object, target.file_offset))
                })
            })
            .filter_map(|target| target.table)
            .collect();
        let untied = (guesses.intersection(&foreign)).filter(|table| !shared.contains(table));
        for guess in untied {
            let before = module.targets.len();
            module.targets.retain(|target| target.table != Some(*guess));
            // The row takes the place of the table's entries.
            module.entries_seen -= before - module.targets.len();
            module.entries_seen += 1;
            module.skipped.push(Skipped {
                subject: module.path.to_string(),
                reason: GUESS_REASON.into(),
            });
        }
    }
    found
}
