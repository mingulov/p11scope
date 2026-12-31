//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/records.rs

use super::*;

/// Restore `front` at the head of `queue` in its original order with
/// one bulk move instead of one front insertion per record (each
/// insertion memmoves the whole queue).
pub(in crate::discovery::engine) fn prepend_queued_records(
    queue: &mut Vec<QueuedDiscoveryRecord>,
    mut front: Vec<QueuedDiscoveryRecord>,
) {
    if front.is_empty() {
        return;
    }
    front.append(queue);
    *queue = front;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct SurfaceRequirement {
    pub(in crate::discovery::engine) version: (u8, u8),
    pub(in crate::discovery::engine) all_names: BTreeMap<String, usize>,
    pub(in crate::discovery::engine) resolved_names: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct TableClaims {
    pub(in crate::discovery::engine) all_names: BTreeMap<String, usize>,
    pub(in crate::discovery::engine) resolved_names: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::discovery::engine) struct BoundTableProof {
    pub(in crate::discovery::engine) address: u64,
    pub(in crate::discovery::engine) version: (u8, u8),
    pub(in crate::discovery::engine) entries: usize,
}

/// Pure so all four cases are testable without a live target. `identity` is `None`
/// when the object is not mapped in scope (or was not pinnable), `Some(false)` when
/// the object is mapped but its SHA-256 is not the one the manifest recorded.
pub(in crate::discovery::engine) fn corroborate(
    scan_unavailable: bool,
    identity: Option<bool>,
    targets_agree: bool,
    scan_empty: bool,
) -> Corroboration {
    match identity {
        // A scan that could not read memory found no tables to compare against;
        // that is not evidence against the manifest.
        _ if scan_unavailable => Corroboration::Uncorroborated,
        None => Corroboration::Uncorroborated,
        Some(false) => Corroboration::IdentityMismatch,
        Some(true) if targets_agree => Corroboration::Agreed,
        // Nothing decoded is not a contradiction: the manifest is the only
        // source that ever had offsets here.
        Some(true) if scan_empty => Corroboration::ScanEmpty,
        Some(true) => Corroboration::Conflict,
    }
}

/// Re-derives the §4.12 outcome for every manifest the attach-time
/// reconciliation had to judge blind.
///
/// Corroboration is judged **by capture end**: the design says the observer
/// "corroborates automatically whenever the object is mapped in scope (scan or
/// a live export record)" (spec §4.12), and the schema says `uncorroborated`
/// means "not mapped in scope, or no scan"
/// (`docs/schema/observed-profile-v3.md`). But `rebuild_discovered` — the only
/// caller of `corroborate` — runs once, at attach. A target held on a barrier
/// maps its provider afterwards: the reconciliation sees nothing, records
/// `uncorroborated`, and the live path only ever retains or invalidates that
/// record. By the end the same opened object carries both a scan alias and a
/// manifest alias, and the recorded outcome is stale.
///
/// Only a recorded `uncorroborated` is revisited. Every other outcome was
/// derived with the scan already in hand, and an `identity_mismatch` or
/// `object_fallback` is a decision, not a gap waiting to be filled.
///
/// One re-derived outcome per opened object: the recorded outcome does not
/// carry which manifest produced it. Walking manifests are compared as one
/// union; each manifest of places only is judged on its own, and the object
/// keeps the weakest reading ([`weakest_corroboration`]).
pub(in crate::discovery::engine) fn recorroborate_at_capture_end(
    pinned: &PinnedObjects,
    modules: &[ReconciledModule],
    manifests: &[Manifest],
    counters: &DiscoveryCounters,
) -> BTreeMap<PinnedObjectId, Corroboration> {
    let mut derived = BTreeMap::new();
    // A scan that could not read memory found no tables to compare against;
    // that is not evidence against any manifest, at attach or at the end.
    if counters.scan_unavailable.is_some() {
        return derived;
    }
    for object in counters
        .corroboration
        .iter()
        .filter(|(_, label)| *label == "uncorroborated")
        .flat_map(|(objects, _)| objects)
    {
        // Both a scan alias and a manifest alias resolve to this one opened
        // object: it is mapped in scope, and the scan pinned it. A staged
        // (prearm) alias on the same object does not weaken that agreement.
        let sources = pinned.sources(*object);
        if sources != ["scan", "manifest"] && sources != ["scan", "manifest", "prearm"] {
            continue;
        }
        let scanned: Vec<&ScannedModule> = modules
            .iter()
            .filter(|module| module.object == *object)
            .map(|module| &module.scanned)
            .collect();
        let Some(scan_targets) = scanned_targets_without(&scanned, pinned, &BTreeSet::new()) else {
            // An entry with no comparable pinned identity: there is no exact
            // set to compare, so the recorded outcome stands.
            continue;
        };
        let describing: Vec<&Manifest> = manifests
            .iter()
            .filter(|manifest| manifest_module_object(manifest, pinned) == Some(*object))
            .collect();
        let scan_empty = scanned
            .iter()
            .flat_map(|module| &module.tables)
            .all(|table| table.entries.is_empty());
        let (places_only, walking): (Vec<&Manifest>, Vec<&Manifest>) = describing
            .iter()
            .partition(|manifest| crate::manifest_input::claims_no_table(manifest));
        // Walking manifests keep the exact-set rule over their union. A
        // manifest that names places only is judged on its own, by
        // [`targets_agree`]: a sibling's place or agreeing walk never vouches
        // for it.
        let mut outcomes = Vec::new();
        if !walking.is_empty() {
            let Some(own_targets) = walking
                .iter()
                .map(|manifest| manifest_targets(manifest, pinned))
                .collect::<Option<Vec<_>>>()
                .map(|sets| sets.into_iter().flatten().collect::<BTreeSet<_>>())
            else {
                continue;
            };
            let refused = (walking.iter())
                .any(|manifest| crate::discovery::identity::names_refused_place(manifest));
            let answer = match refused {
                true => ScanAnswer::Contradicts,
                false => exact_tables(pinned, &scan_targets, pinned, &own_targets),
            };
            outcomes.push((false, answer));
        }
        // A manifest with no comparable target set leaves the recorded
        // outcome standing for the whole object, as a walk's does.
        let Some(of_places) = places_only
            .iter()
            .map(|manifest| {
                let own = manifest_targets(manifest, pinned)?;
                Some((
                    crate::manifest_input::is_getter_only(manifest),
                    targets_agree(pinned, &scan_targets, manifest, pinned, &own),
                ))
            })
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        outcomes.extend(of_places);
        let Some(outcome) = outcomes
            .into_iter()
            .map(|(getter_only, agree)| {
                corroborate_manifest(
                    getter_only,
                    false,
                    // Scan and manifest resolved to one opened object, so
                    // the identity comparison already succeeded.
                    Some(true),
                    |_| agree,
                    scan_empty,
                )
            })
            .reduce(weakest_corroboration)
        else {
            continue;
        };
        derived.insert(*object, outcome);
    }
    derived
}

/// The one outcome an object keeps when several manifests describe it: a
/// conflict stands; otherwise the least corroborated reading, so no
/// manifest reads agreed on another's evidence.
pub(in crate::discovery::engine) fn weakest_corroboration(
    left: Corroboration,
    right: Corroboration,
) -> Corroboration {
    let rank = |outcome| match outcome {
        Corroboration::Conflict => 0,
        Corroboration::IdentityMismatch => 1,
        Corroboration::Uncorroborated => 2,
        Corroboration::ScanEmpty => 3,
        Corroboration::Agreed => 4,
    };
    if rank(left) <= rank(right) {
        left
    } else {
        right
    }
}
pub(in crate::discovery::engine) fn corroboration_corroborates(outcome: Corroboration) -> bool {
    matches!(outcome, Corroboration::Agreed | Corroboration::Conflict)
}

/// Every §4.12 outcome recorded against this module's object — one per
/// `--manifest` that named it, plus one `agreed` when pre-arm and scan meet
/// with no manifest naming the object. Empty only when neither did, which
/// the record states as `single_source` rather than as silence.
pub(in crate::discovery::engine) fn corroboration_of(
    counters: &DiscoveryCounters,
    m: &plan::ModuleSummary,
) -> Vec<&'static str> {
    let recorded: Vec<&'static str> = counters
        .corroboration
        .iter()
        .filter(|(objects, _)| objects.contains(&m.object))
        .map(|(_, label)| *label)
        .collect();
    if !recorded.is_empty() {
        return recorded;
    }
    vec![
        if !m.source.contains("manifest") && !m.source.contains("prearm") {
            "single_source"
        } else if m.corroborated {
            "agreed"
        } else {
            "uncorroborated"
        },
    ]
}

pub(in crate::discovery::engine) fn resolve_outcome_owner(
    owner: &OutcomeOwner,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
) -> Option<PinnedObjectId> {
    match owner {
        OutcomeOwner::Scan(locator) => {
            #[expect(
                clippy::disallowed_fields,
                reason = "one scan: the rows of a program are found by its own numbers"
            )]
            let mut matching = modules.iter().filter(|module| {
                module.scanned.view == locator.view
                    && module.scanned.key == locator.key
                    && target_paths_equal(&module.scanned.path, &locator.path)
            });
            let module = matching.next()?;
            matching.next().is_none().then_some(module.object)
        }
        OutcomeOwner::Manifest(locator) => pinned.id_for_manifest(locator.key, &locator.path),
    }
}

/// Places in files, each under the name that stands for it: a right place
/// under a wrong name agrees with nothing.
pub(crate) type NamedTargets = BTreeSet<(PinnedObjectId, (String, u64))>;

/// The rule for manifests that claim whole tables: exactly the names and places
/// that the scan's tables hold.
fn exact_tables(
    pinned: &PinnedObjects,
    scan: &NamedTargets,
    manifest_pins: &PinnedObjects,
    own: &NamedTargets,
) -> ScanAnswer {
    match pinned.exactly_same_targets(scan, manifest_pins, own) {
        true => ScanAnswer::Confirms,
        false => ScanAnswer::Contradicts,
    }
}

/// What the scan's table says about the places of one manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum ScanAnswer {
    /// The scan saw a place, and nothing contradicts the manifest.
    Confirms,
    /// Nothing contradicts the manifest, and the scan saw none of its places.
    SawNothing,
    Contradicts,
}

/// What the scan decoded says about a manifest: the one rule for every command.
/// `scan` is in `pinned`, `own` are the manifest's places in `manifest_pins`.
pub(in crate::discovery::engine) fn targets_agree(
    pinned: &PinnedObjects,
    scan: &NamedTargets,
    manifest: &Manifest,
    manifest_pins: &PinnedObjects,
    own: &NamedTargets,
) -> ScanAnswer {
    // A manifest with a place that its own file refuses is wrong.
    if crate::discovery::identity::names_refused_place(manifest) {
        return ScanAnswer::Contradicts;
    }
    // A getter a table lacks says nothing against it.
    if crate::manifest_input::is_getter_only(manifest) {
        return match pinned.shares_targets(scan, manifest_pins, own) {
            true => ScanAnswer::Confirms,
            false => ScanAnswer::Contradicts,
        };
    }
    if !crate::manifest_input::claims_no_table(manifest) {
        return exact_tables(pinned, scan, manifest_pins, own);
    }
    // Places from symbols: one that the table does not hold is another place of
    // the function when the file itself exports the name there. That only
    // excuses it: an export confirms nothing.
    let mut exported = BTreeMap::new();
    let mut seen = false;
    let consistent = (manifest.surfaces.iter())
        .flat_map(|surface| &surface.functions)
        .all(|function| {
            let Resolution::Resolved {
                object,
                file_offset,
            } = function.resolution
            else {
                return true;
            };
            let Some(id) = (manifest.objects.iter())
                .find(|record| record.id == object)
                .and_then(|record| manifest_pins.id_for_path(&record.path))
            else {
                return false;
            };
            let place = (function.name.clone(), file_offset);
            if pinned.shares_targets(scan, manifest_pins, &BTreeSet::from([(id, place.clone())])) {
                seen = true;
                return true;
            }
            exported
                .entry(id)
                .or_insert_with(|| crate::discovery::scan::exported_places(manifest_pins, id))
                .contains(&place)
        });
    match (consistent, seen) {
        (false, _) => ScanAnswer::Contradicts,
        (true, true) => ScanAnswer::Confirms,
        (true, false) => ScanAnswer::SawNothing,
    }
}
