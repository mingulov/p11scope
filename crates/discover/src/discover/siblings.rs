//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The sibling parse queue of the provider-directory fallback.
use p11scope_manifest::elf::ProofMeter;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Parses each queued sibling's `DT_NEEDED` once, every agreement proof
/// spending from the one `meter` the whole parse shares; `admit` turns a
/// needed name into the next queued candidate. Once the meter is spent
/// no further sibling is parsed: the queue stops there.
pub(super) fn parse_queued(
    to_parse: &mut Vec<PathBuf>,
    parsed: &mut BTreeSet<PathBuf>,
    meter: &mut ProofMeter,
    mut admit: impl FnMut(&str) -> Option<PathBuf>,
) {
    while let Some(next) = to_parse.pop() {
        if meter.exhausted() {
            break;
        }
        if !parsed.insert(next.clone()) {
            continue;
        }
        let Ok(file) = std::fs::File::open(&next) else {
            continue;
        };
        let Ok(needed) = p11scope_manifest::elf::needed_libraries(&file, meter) else {
            continue;
        };
        to_parse.extend(needed.iter().filter_map(|name| admit(name)));
    }
}

#[cfg(test)]
#[path = "siblings_tests.rs"]
mod tests;
