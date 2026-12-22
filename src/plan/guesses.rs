//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tables that only look like function lists, beside a proven one.

use super::*;

const GUESS_REASON: &str = "a possible second function table was not used: nothing connects it to \
     this provider's proven table";

/// Positions of the getters. A manifest or an export list names them without
/// any table, so they prove none.
const GETTERS: [u16; 3] = [3, 68, 69];

/// Drops the targets of every guessed table of a provider that also has a
/// proven one, and names each dropped table once. A guess stays when it is
/// tied to the provider: it shares a function at the same position with a
/// proven table (a provider's 2.x and 3.x lists), or its getter position
/// holds a getter the provider exports (a second list with its own getter).
pub(super) fn without_guesses_beside_proven(mut found: Vec<Discovered<'_>>) -> Vec<Discovered<'_>> {
    let mut proven: BTreeMap<PinnedObjectId, BTreeSet<(u16, PinnedObjectId, u64)>> =
        BTreeMap::new();
    for module in &found {
        for target in &module.targets {
            if target.name_authorized
                && let Some(ordinal) = target.ordinal.map(|slot| slot.ordinal)
                && !GETTERS.contains(&ordinal)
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
        let (Some(proven), Some(evidence)) = (proven.get(&module.object), &module.scan_evidence)
        else {
            continue;
        };
        let exports = &evidence.exports;
        let guesses: BTreeSet<usize> = (module.targets.iter())
            .filter(|target| !target.name_authorized)
            .filter_map(|target| target.table)
            .collect();
        let tied: BTreeSet<usize> = (module.targets.iter())
            .filter(|target| {
                target
                    .ordinal
                    .map(|slot| slot.ordinal)
                    .is_some_and(|ordinal| {
                        proven.contains(&(ordinal, target.object, target.file_offset))
                            || (GETTERS.contains(&ordinal)
                                && target.object == module.object
                                && (exports.symbols.iter())
                                    .any(|(_, offset)| *offset == target.file_offset))
                    })
            })
            .filter_map(|target| target.table)
            .collect();
        for guess in guesses.difference(&tied) {
            module.targets.retain(|target| target.table != Some(*guess));
            module.skipped.push(Skipped {
                subject: module.path.to_string(),
                reason: GUESS_REASON.into(),
            });
        }
    }
    found
}
