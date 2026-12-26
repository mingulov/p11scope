//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/records.rs

use super::*;

pub(in crate::discovery::engine) fn extend_occurrences<T: Clone + PartialEq>(
    retained: &mut Vec<T>,
    incoming: Vec<T>,
) {
    let mut seen = Vec::new();
    for item in incoming {
        let occurrence = seen.iter().filter(|known| *known == &item).count();
        if retained.iter().filter(|known| *known == &item).count() <= occurrence {
            retained.push(item.clone());
        }
        seen.push(item);
    }
}

/// The union of two source sets in the one order the schema allows:
/// `scan`, `manifest`, `prearm` subsets in that canonical order
/// (docs/schema/observed-profile-v3.md, "in that canonical order",
/// extended by packet 6.13). This is the order `PinnedObjects::sources`
/// already emits; a union that appends in arrival order does not, and a
/// manifest-first module the scan only reaches later renders the illegal
/// `["manifest", "scan"]`.
pub(in crate::discovery::engine) fn canonical_sources(
    retained: &[&'static str],
    incoming: &[&'static str],
) -> Vec<&'static str> {
    ["scan", "manifest", "prearm"]
        .into_iter()
        .filter(|source| retained.contains(source) || incoming.contains(source))
        .collect()
}

/// Merges one snapshot's `objects[]` into the retained set. `objects[]` is
/// "every object this module's planned slots attach into" — one entry per
/// object — and each snapshot already holds one entry per object. A later
/// snapshot of the *same* object with a grown source set is that object
/// described better, not a second object, so it coalesces rather than
/// accumulating. Entries that differ in anything but `sources` are left
/// distinct: this merge unions ownership, it never discards an identity fact.
pub(in crate::discovery::engine) fn merge_object_summaries(
    retained: &mut Vec<render::ObjectSummary>,
    incoming: Vec<render::ObjectSummary>,
) {
    let identity = |object: &render::ObjectSummary| render::ObjectSummary {
        sources: Vec::new(),
        ..object.clone()
    };
    for object in incoming {
        match retained
            .iter_mut()
            .find(|known| identity(known) == identity(&object))
        {
            Some(known) => known.sources = canonical_sources(&known.sources, &object.sources),
            None => retained.push(object),
        }
    }
}
pub(in crate::discovery::engine) fn merge_discovered_module(
    retained: &mut render::DiscoveredModule,
    incoming: render::DiscoveredModule,
) {
    merge_object_summaries(&mut retained.objects, incoming.objects);
    extend_occurrences(&mut retained.tables, incoming.tables);
    extend_occurrences(&mut retained.skipped, incoming.skipped);
    retained.interfaces = retained.interfaces.max(incoming.interfaces);
    retained.corroborated |= incoming.corroborated;
    retained.mapped_at_start |= incoming.mapped_at_start;
    retained.replaced |= incoming.replaced;
    retained.used_before_hooks |= incoming.used_before_hooks;
    retained.sources = canonical_sources(&retained.sources, &incoming.sources);
    for outcome in incoming.corroboration {
        if !retained.corroboration.contains(&outcome) {
            retained.corroboration.push(outcome);
        }
    }
    // The incoming snapshot's interval state supersedes: a module that lost
    // its pre-arm source is genuinely unwatched, and a live watch's current
    // state is always fresher than the retained one. The deciding admission
    // class likewise supersedes when present: early evidence may show a
    // closure array as heuristic/corroborated before all its lookalike
    // tables decode, and the retained record must end at the deciding
    // class, never the first impression. Attach keys only move
    // forward into set, never back to unset: assembly runs once at capture
    // end, and a later snapshot must not clobber assembled keys with `None`.
    if incoming.admission_class.is_some() {
        retained.admission_class = incoming.admission_class;
    }
    retained.watch = incoming.watch;
    if incoming.attached_at_ns.is_some() {
        retained.attached_at_ns = incoming.attached_at_ns;
    }
    if incoming.unobserved_windows.is_some() {
        retained.unobserved_windows = incoming.unobserved_windows;
    }
    if incoming.first_attached_at_ns.is_some() {
        retained.first_attached_at_ns = incoming.first_attached_at_ns;
    }
    if incoming.first_attach_points.is_some() {
        retained.first_attach_points = incoming.first_attach_points;
    }
    // The loader note only moves forward into set, like the attach keys:
    // a learned module stays learned however many snapshots merge.
    if incoming.first_loaded_by.is_some() {
        retained.first_loaded_by = incoming.first_loaded_by;
    }
}
