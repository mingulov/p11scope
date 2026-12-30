//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! What `inventory` knows about calls made before its hooks were set, as the
//! causes every command reports.

use crate::discovery::caller_registry::{EarlierCalls, ModuleId};
use crate::inventory_present::Presentation;
use crate::render::completeness::Cause;
use std::collections::BTreeSet;

/// The libraries with calls that are not counted: the ones programs had
/// before the watch started, and the ones they could use before all their
/// functions were hooked. Programs that already ended are included.
pub(crate) fn early_causes(presentation: &Presentation) -> Vec<Cause> {
    let mut before: BTreeSet<ModuleId> = BTreeSet::new();
    let mut late: BTreeSet<ModuleId> = BTreeSet::new();
    let mut maybe: BTreeSet<ModuleId> = BTreeSet::new();
    for edge in &presentation.edges {
        match edge.earlier_calls {
            Some(EarlierCalls::Missing { .. }) => before.insert(edge.module),
            Some(EarlierCalls::BeforeHooks { .. }) => late.insert(edge.module),
            Some(EarlierCalls::MayBeMissing { in_watch: true, .. }) => late.insert(edge.module),
            Some(EarlierCalls::MayBeMissing { .. }) => maybe.insert(edge.module),
            None => false,
        };
    }
    for module in &presentation.modules {
        let Some(departed) = &module.departed_use else {
            continue;
        };
        if departed.coverage_early > departed.coverage_used_early {
            before.insert(module.id);
        }
        if departed.coverage_used_early > 0 || departed.coverage_maybe_in_watch > 0 {
            late.insert(module.id);
        }
        if departed.coverage_maybe_early > departed.coverage_maybe_in_watch {
            maybe.insert(module.id);
        }
    }
    // The stronger sentence covers the weaker one.
    maybe.retain(|id| !before.contains(id) && !late.contains(id));
    let paths = |ids: &BTreeSet<ModuleId>| -> Vec<String> {
        presentation
            .modules
            .iter()
            .filter(|module| ids.contains(&module.id))
            .filter_map(|module| module.paths.first().cloned())
            .collect()
    };
    let mut causes = Vec::new();
    if !before.is_empty() {
        causes.push(Cause::MappedBeforeWatch(paths(&before)));
    }
    if !maybe.is_empty() {
        causes.push(Cause::MaybeBeforeWatch(paths(&maybe)));
    }
    if !late.is_empty() {
        causes.push(Cause::UsedBeforeHooks(paths(&late)));
    }
    causes
}
