//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/diff/compare.rs

use super::*;

pub(super) fn category(s: &Snapshot, r: &Ranks, i: usize, facet: usize) -> (usize, usize) {
    let e = &s.edges[i];
    let c = r.callers[e.caller];
    let m = r.modules[e.module];
    let v = r.edges[i];
    match facet {
        0 => (m.paths, 0),
        1 => (m.admission, 0),
        2 => (c.lifecycle, m.lifecycle),
        3 => (v.mapping, 0),
        4 => (v.coverage, 0),
        5 => (v.entries, 0),
        _ => (v.semantics, 0),
    }
}
pub(super) fn category_values(
    s: &Snapshot,
    g: &Group,
    r: &Ranks,
    facet: usize,
    anchored: bool,
) -> Vec<(usize, usize, usize, usize)> {
    sorted(
        g.edges
            .iter()
            .map(|&i| {
                let e = &s.edges[i];
                let value = category(s, r, i, facet);
                (
                    if anchored {
                        r.callers[e.caller].population
                    } else {
                        0
                    },
                    if anchored {
                        r.modules[e.module].physical
                    } else {
                        0
                    },
                    value.0,
                    value.1,
                )
            })
            .collect(),
    )
}
// Removing one category keeps every other association intact. Equal
// complements with unequal full facts identify a category whose conditional
// observations changed, even when all of its marginal values are unchanged.
pub(super) fn without_category(
    s: &Snapshot,
    g: &Group,
    r: &Ranks,
    facet: usize,
) -> Vec<[usize; 10]> {
    sorted(
        g.edges
            .iter()
            .map(|&i| {
                let e = &s.edges[i];
                let c = r.callers[e.caller];
                let m = r.modules[e.module];
                let v = r.edges[i];
                let mut key = [
                    c.population,
                    c.lifecycle,
                    m.physical,
                    m.paths,
                    m.admission,
                    m.lifecycle,
                    v.mapping,
                    v.entries,
                    v.coverage,
                    v.semantics,
                ];
                match facet {
                    0 => key[3] = 0,
                    1 => key[4] = 0,
                    2 => {
                        key[1] = 0;
                        key[5] = 0;
                    }
                    3 => key[6] = 0,
                    4 => key[8] = 0,
                    5 => key[7] = 0,
                    _ => key[9] = 0,
                };
                key
            })
            .collect(),
    )
}
pub(super) fn application_changes_for(
    b: &Snapshot,
    a: &Snapshot,
    bg: &Group,
    ag: &Group,
    br: &Ranks,
    ar: &Ranks,
) -> Vec<&'static str> {
    if group_empty(bg) || group_empty(ag) {
        return vec!["content_presence"];
    }
    let mut changes = BTreeSet::new();
    if bg.departed_identities != ag.departed_identities
        || bg.departed_modules != ag.departed_modules
    {
        changes.insert("departed_use");
    }
    if bg.edges.is_empty() || ag.edges.is_empty() {
        // Fold-transition shape: at least one side holds the group
        // only as folded rows, so live-edge facets have no rows on
        // one side. Name the presence transition plus population
        // differences instead of spraying per-facet codes.
        if bg.edges.is_empty() != ag.edges.is_empty() {
            changes.insert("content_presence");
        }
        let caller_equal = caller_population(bg, br) == caller_population(ag, ar);
        let physical_equal = physical_population(bg, br) == physical_population(ag, ar);
        let caller_facts_equal = full_caller_population(bg, br) == full_caller_population(ag, ar);
        let module_facts_equal = full_module_population(bg, br) == full_module_population(ag, ar);
        if !caller_equal {
            changes.insert("caller_population");
        }
        if !physical_equal {
            changes.insert("physical_records");
        }
        if !caller_facts_equal && caller_equal {
            changes.insert("lifecycle");
        }
        if !module_facts_equal && physical_equal {
            let bi: Vec<_> = bg.modules.iter().copied().collect();
            let ai: Vec<_> = ag.modules.iter().copied().collect();
            changes.extend(content_changes_for(&bi, &ai, br, ar));
        }
        return changes.into_iter().collect();
    }
    let caller_equal = caller_population(bg, br) == caller_population(ag, ar);
    let physical_equal = physical_population(bg, br) == physical_population(ag, ar);
    let caller_facts_equal = full_caller_population(bg, br) == full_caller_population(ag, ar);
    let module_facts_equal = full_module_population(bg, br) == full_module_population(ag, ar);
    if !caller_equal {
        changes.insert("caller_population");
    }
    if !physical_equal {
        changes.insert("physical_records");
    }
    let full_equal = sorted(bg.edges.iter().map(|&i| edge_fact(b, br, i)).collect())
        == sorted(ag.edges.iter().map(|&i| edge_fact(a, ar, i)).collect());
    if !full_equal {
        for (facet, code) in [
            "paths",
            "admission",
            "lifecycle",
            "mapping",
            "coverage",
            "entries",
            "semantics",
        ]
        .into_iter()
        .enumerate()
        {
            if category_values(b, bg, br, facet, caller_equal && physical_equal)
                != category_values(a, ag, ar, facet, caller_equal && physical_equal)
                || without_category(b, bg, br, facet) == without_category(a, ag, ar, facet)
            {
                changes.insert(code);
            }
        }
        // Some joint distributions change without an equal complement or a
        // changed marginal. There is no justified pairing of these records:
        // name their varying categories instead of hiding the full-fact change.
        if changes.is_empty() {
            for (facet, code) in [
                "paths",
                "admission",
                "lifecycle",
                "mapping",
                "coverage",
                "entries",
                "semantics",
            ]
            .into_iter()
            .enumerate()
            {
                let values: BTreeSet<_> = bg
                    .edges
                    .iter()
                    .map(|&i| category(b, br, i, facet))
                    .chain(ag.edges.iter().map(|&i| category(a, ar, i, facet)))
                    .collect();
                if values.len() > 1 {
                    changes.insert(code);
                }
            }
        }
    }
    // Edge fanout can compensate for changed distinct-source composition.
    // Compare complete population facts independently of edge equality, and
    // append source reasons after edge classification so neither hides the other.
    if !caller_facts_equal && caller_equal {
        // The caller description is equal; only its supported lifecycle
        // component can make the complete normalized source facts differ.
        changes.insert("lifecycle");
    }
    if !module_facts_equal && physical_equal {
        let bi: Vec<_> = bg.modules.iter().copied().collect();
        let ai: Vec<_> = ag.modules.iter().copied().collect();
        changes.extend(content_changes_for(&bi, &ai, br, ar));
    }
    changes.into_iter().collect()
}
pub(super) fn unresolved_rows(s: &Snapshot, p: &Prepared, side: Side) -> Vec<Unresolved> {
    let mut rows = Vec::new();
    let mut referenced = vec![false; s.callers.len()];
    for (i, m) in s.modules.iter().enumerate() {
        if m.sha256.is_none() {
            rows.push(Unresolved {
                side,
                kind: UnresolvedKind::Module,
                reasons: vec!["missing_module_digest"],
                caller: None,
                module: Some(p.modules[i]),
                observation: None,
            });
        }
    }
    for (i, e) in s.edges.iter().enumerate() {
        referenced[e.caller] = true;
        let mut reasons = Vec::new();
        if exe_path(&s.callers[e.caller]).is_none() {
            reasons.push("missing_executable_path");
        }
        if s.modules[e.module].sha256.is_none() {
            reasons.push("missing_module_digest");
        }
        if !reasons.is_empty() {
            rows.push(Unresolved {
                side,
                kind: UnresolvedKind::Edge,
                reasons,
                caller: None,
                module: None,
                observation: Some(p.edges[i]),
            });
        }
    }
    for (i, used) in referenced.into_iter().enumerate() {
        if !used {
            rows.push(Unresolved {
                side,
                kind: UnresolvedKind::Caller,
                reasons: vec!["no_module_observation"],
                caller: Some(p.callers[i]),
                module: None,
                observation: None,
            });
        }
    }
    rows
}
