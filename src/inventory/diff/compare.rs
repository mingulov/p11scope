//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pure comparison of independent inventory observation windows.

use super::{
    input::{self, Snapshot},
    model::*,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[path = "compare/facts.rs"]
mod facts;
use facts::*;
#[path = "compare/projection.rs"]
mod projection;
use projection::*;
#[path = "compare/content_changes.rs"]
mod content_changes;
use content_changes::*;

// Large facts are encoded once per source record/category, never per edge.
// Ranks span both sides and denote exact normalized values, not entities.
#[derive(Clone, Copy)]
struct CallerRanks {
    population: usize,
    lifecycle: usize,
    full: usize,
}
#[derive(Clone, Copy)]
struct ModuleRanks {
    physical: usize,
    paths: usize,
    admission: usize,
    lifecycle: usize,
    full: usize,
}
#[derive(Clone, Copy)]
struct EdgeRanks {
    mapping: usize,
    entries: usize,
    coverage: usize,
    semantics: usize,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeFact {
    caller: usize,
    module: usize,
    mapping: usize,
    entries: usize,
    coverage: usize,
    semantics: usize,
}
struct Ranks {
    callers: Vec<CallerRanks>,
    modules: Vec<ModuleRanks>,
    edges: Vec<EdgeRanks>,
}
struct Prepared {
    summary: SnapshotSummary,
    callers: Vec<CallerRef>,
    modules: Vec<ModuleRef>,
    edges: Vec<EdgeRef>,
}
#[derive(Default)]
struct Group {
    edges: Vec<usize>,
    callers: BTreeSet<usize>,
    modules: BTreeSet<usize>,
    departed_identities: Vec<Vec<u8>>,
    departed_modules: Vec<Vec<u8>>,
}

/// True when a group holds neither live rows nor folded rows on its
/// side: only then is the group absent there.
fn group_empty(group: &Group) -> bool {
    group.edges.is_empty()
        && group.departed_identities.is_empty()
        && group.departed_modules.is_empty()
}

/// Normalized folded-identity facts: the caller-visible fields
/// minus the capture-local caller label (never matched across
/// captures). Departed records carry no instants.
fn departed_identity_fact(identity: &input::DepartedIdentity) -> Vec<u8> {
    encoded(&(
        identity.pid,
        identity.start_time,
        identity.incarnation,
        identity.exe_dev,
        identity.exe_ino,
        identity.exe_path.as_deref(),
        identity.authority.as_str(),
        identity.lifecycle.as_str(),
        identity.lifecycle_reason.as_deref(),
        identity.exec_observed,
        identity.metadata_status.as_deref(),
    ))
}

/// Normalized per-module folded summary: every aggregate count,
/// distribution and breakdown row, plus the identity bounds — but
/// not the identities themselves (they compare per path above).
/// Aggregate counts are module-level facts, so a count change flags
/// every group holding the module, like the module-level facet.
fn departed_module_fact(departed: &input::DepartedUse) -> Vec<u8> {
    let mut entries = departed.entries.clone();
    facts::counted_alone(&mut entries);
    encoded(&(
        departed.callers,
        departed.edges,
        &entries,
        &departed.mapping,
        &departed.semantic_labels,
        &departed.mechanisms,
        departed.mechs_overflow,
        departed.mechs_overflow_calls,
        departed.mechs_overflow_errors,
        &departed.operations,
        &departed.instances,
        departed.identities.len(),
        departed.identities_saturated,
        departed.identities_dropped,
    ))
}
struct Projection<'a> {
    contents: BTreeMap<&'a str, Vec<usize>>,
    paths: BTreeMap<&'a str, BTreeSet<Option<&'a str>>>,
    applications: BTreeMap<(usize, &'a str), Group>,
}

pub(super) fn compare(before: &Snapshot, after: &Snapshot) -> DiffReport {
    let mut paths: Vec<String> = [before, after]
        .into_iter()
        .flat_map(|s| {
            s.edges.iter().filter_map(|e| {
                s.modules[e.module].sha256.as_ref()?;
                exe_path(&s.callers[e.caller])
            })
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect();
    // Folded callers rejoin the compared paths: a departed identity
    // with a recorded exe path on a digested module defines the same
    // group its live edge did, so folded callers neither vanish from
    // the compared groups nor read as removed against a live
    // snapshot. Pathless identities stay module-level only (like
    // pathless live callers).
    {
        let mut folded: BTreeSet<&str> = BTreeSet::new();
        for s in [before, after] {
            for module in &s.modules {
                if module.sha256.is_none() {
                    continue;
                }
                let Some(departed) = module.departed_use.as_ref() else {
                    continue;
                };
                for identity in &departed.identities {
                    if let Some(path) = identity.exe_path.as_deref().filter(|path| !path.is_empty())
                    {
                        folded.insert(path);
                    }
                }
            }
        }
        paths.extend(folded.into_iter().map(str::to_owned));
        paths.sort();
        paths.dedup();
    }
    let path_indexes: BTreeMap<&str, usize> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();
    // Mixed-version comparison: one side predates the departed-caller
    // fold, so its exited callers are live rows where the other side
    // holds folded aggregates. The module facet then ignores
    // `departed_use` (a format difference, not an observation one) and
    // the report carries the sided `pre_fold_before`/`pre_fold_after`
    // limitation; the folded group itself still reports its
    // `departed_use` row change below.
    let mixed_fold = before.pre_fold_input != after.pre_fold_input;
    let fold_limitation = match (before.pre_fold_input, after.pre_fold_input) {
        (true, false) => Some("pre_fold_before"),
        (false, true) => Some("pre_fold_after"),
        _ => None,
    };
    let (br, ar) = ranks(before, after, mixed_fold);
    let b = prepare(before, &br);
    let a = prepare(after, &ar);
    let bp = project(before, &path_indexes);
    let ap = project(after, &path_indexes);
    let mut summary = Summary {
        application_groups_compared: paths.len(),
        application_groups_changed: 0,
        content_both: 0,
        content_before_only: 0,
        content_after_only: 0,
        module_paths_changed: 0,
        unresolved_observations: 0,
    };
    let mut module_contents = Vec::new();
    for digest in bp
        .contents
        .keys()
        .chain(ap.contents.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        let bi = bp
            .contents
            .get(digest)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let ai = ap
            .contents
            .get(digest)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let presence = presence(bi.is_empty(), ai.is_empty());
        match presence {
            Presence::Both => summary.content_both += 1,
            Presence::BeforeOnly => summary.content_before_only += 1,
            Presence::AfterOnly => summary.content_after_only += 1,
        }
        let mut changes = BTreeSet::new();
        if presence != Presence::Both {
            changes.insert("content_presence");
        } else {
            changes.extend(content_changes_for(bi, ai, &br, &ar));
        }
        module_contents.push(ContentRow {
            key: ContentKey {
                sha256: digest.to_owned(),
            },
            presence,
            changes: changes.into_iter().collect(),
            before: mapped(bi, &b.modules),
            after: mapped(ai, &a.modules),
        });
    }
    let mut application_changes = Vec::new();
    let mut changed_paths = BTreeSet::new();
    let empty = Group::default();
    for key in bp
        .applications
        .keys()
        .chain(ap.applications.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        let bg = bp.applications.get(&key).unwrap_or(&empty);
        let ag = ap.applications.get(&key).unwrap_or(&empty);
        let changes = application_changes_for(before, after, bg, ag, &br, &ar);
        if changes.is_empty() {
            continue;
        }
        changed_paths.insert(key.0);
        application_changes.push(ApplicationChange {
            key: ApplicationKey {
                exe_path_ref: ApplicationPathRef(key.0),
                sha256: key.1.to_owned(),
            },
            presence: presence(group_empty(bg), group_empty(ag)),
            changes,
            before: mapped(&bg.edges, &b.edges),
            after: mapped(&ag.edges, &a.edges),
            before_population: population(bg, &b),
            after_population: population(ag, &a),
        });
    }
    summary.application_groups_changed = changed_paths.len();
    let mut module_path_changes = Vec::new();
    let empty_paths = BTreeSet::new();
    for path in bp
        .paths
        .keys()
        .chain(ap.paths.keys())
        .copied()
        .collect::<BTreeSet<_>>()
    {
        let bv = bp.paths.get(path).unwrap_or(&empty_paths);
        let av = ap.paths.get(path).unwrap_or(&empty_paths);
        if bv == av {
            continue;
        }
        module_path_changes.push(ModulePathChange {
            key: PathKey {
                path: path.to_owned(),
            },
            presence: presence(bv.is_empty(), av.is_empty()),
            changes: vec!["content_presence"],
            before: bv
                .iter()
                .map(|s| PathEvidence {
                    sha256: s.map(str::to_owned),
                })
                .collect(),
            after: av
                .iter()
                .map(|s| PathEvidence {
                    sha256: s.map(str::to_owned),
                })
                .collect(),
        });
    }
    summary.module_paths_changed = module_path_changes.len();
    let mut unresolved = unresolved_rows(before, &b, Side::Before);
    unresolved.extend(unresolved_rows(after, &a, Side::After));
    sort_full(&mut unresolved);
    summary.unresolved_observations = unresolved.len();
    let limitations = before
        .limitations
        .iter()
        .chain(&after.limitations)
        .cloned()
        .chain(
            [
                "absence_is_not_removal",
                "application_groups_use_recorded_paths",
                "counts_are_independent_windows",
                "host_boot_continuity_unknown",
                "physical_continuity_unknown",
                "process_continuity_unknown",
                "scope_completeness_unknown",
                "semantic_details_not_compared",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .chain(fold_limitation.into_iter().map(str::to_owned))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    DiffReport {
        schema: "p11scope/inventory-diff/v1",
        before: b.summary,
        after: a.summary,
        comparison: Comparison {
            host_relation: "unknown",
            boot_relation: "unknown",
            process_continuity: "unknown",
            physical_continuity: "unknown",
            counter_relation: "independent_windows",
            scope_relation: if before.scope == after.scope {
                "same_recorded_label"
            } else {
                "different_recorded_labels"
            },
            application_paths: paths,
        },
        summary,
        module_contents,
        application_changes,
        module_path_changes,
        unresolved,
        limitations,
    }
}
