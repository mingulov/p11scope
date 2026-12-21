//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/diff/compare.rs

use super::*;

pub(super) fn prepare(s: &Snapshot, r: &Ranks) -> Prepared {
    let callers: Vec<_> = s.callers.iter().map(caller_evidence).collect();
    let caller_order = s
        .callers
        .iter()
        .zip(&r.callers)
        .map(|(c, r)| (c.pid, c.start_time, r.full))
        .collect();
    let (callers, ci) = pool(callers, caller_order);
    let ci: Vec<_> = ci.into_iter().map(CallerRef).collect();
    let modules: Vec<_> = s.modules.iter().map(module_evidence).collect();
    let module_order = modules
        .iter()
        .zip(&r.modules)
        .map(|(m, r)| (m.identity.clone(), r.full))
        .collect();
    let (modules, mi) = pool(modules, module_order);
    let mi: Vec<_> = mi.into_iter().map(ModuleRef).collect();
    let edges: Vec<_> = s
        .edges
        .iter()
        .map(|e| EdgeEvidence {
            caller: ci[e.caller],
            module: mi[e.module],
            mapping: e.mapping.clone(),
            entries: e.entries.clone(),
            coverage: e.coverage.clone(),
            semantics: e.semantics.clone(),
        })
        .collect();
    let edge_order = (0..s.edges.len()).map(|i| edge_fact(s, r, i)).collect();
    let (edges, ei) = pool(edges, edge_order);
    let ei: Vec<_> = ei.into_iter().map(EdgeRef).collect();
    let evidence = SideEvidence {
        callers,
        modules,
        edges,
        caller_occurrences: sorted(ci.clone()),
        module_occurrences: sorted(mi.clone()),
        edge_occurrences: sorted(ei.clone()),
    };
    let mut gaps: Vec<_> = s
        .gaps
        .iter()
        .map(|g| GapEvidence {
            caller: g.caller.map(|i| ci[i]),
            module: g.module.map(|i| mi[i]),
            pid: g.pid,
            subject: g.subject.clone(),
            reason: g.reason.clone(),
            budget: g.budget.clone(),
            repeats: g.repeats,
        })
        .collect();
    sort_full(&mut gaps);
    let mut counters = BTreeMap::from([
        ("callers".into(), Some(s.budgets.callers.refused)),
        ("modules".into(), Some(s.budgets.modules.refused)),
        ("edges".into(), Some(s.budgets.edges.refused)),
        ("endpoints".into(), Some(s.budgets.endpoints.refused)),
        (
            "semantic_state".into(),
            Some(s.budgets.semantic_state.refused),
        ),
    ]);
    counters.insert(
        "inventory_endpoints".into(),
        s.budgets
            .inventory_endpoints
            .as_ref()
            .and_then(|b| b.refused),
    );
    counters.insert(
        "inventory_attach_modules".into(),
        s.budgets
            .inventory_attach_modules
            .as_ref()
            .map(|b| b.refused),
    );
    counters.insert(
        "native_preadmission".into(),
        s.budgets.native_preadmission.as_ref().map(|b| b.refused),
    );
    Prepared {
        summary: SnapshotSummary {
            scope: s.scope.clone(),
            clock: s.clock.clone(),
            observation: s.observation.clone(),
            pid_namespace: s.pid_namespace.clone(),
            scope_completeness: "unknown",
            reported_gaps: s.gaps.len(),
            suppressed_gaps: s.gaps_suppressed,
            gap_links_dropped: s.gap_links_dropped,
            refusals: Refusals {
                reported_budget_gaps: s.gaps.iter().filter(|g| g.budget.is_some()).count(),
                budget_counters: counters,
            },
            budgets: s.budgets.clone(),
            loss_evidence: LossEvidence {
                lifecycle: s.observation.lifecycle.clone(),
                native_witnesses: s.observation.native_witnesses.clone(),
            },
            gaps,
            evidence,
        },
        callers: ci,
        modules: mi,
        edges: ei,
    }
}
pub(super) fn project<'a>(s: &'a Snapshot, paths: &BTreeMap<&str, usize>) -> Projection<'a> {
    let mut p = Projection {
        contents: BTreeMap::new(),
        paths: BTreeMap::new(),
        applications: BTreeMap::new(),
    };
    for (i, m) in s.modules.iter().enumerate() {
        if let Some(digest) = m.sha256.as_deref() {
            p.contents.entry(digest).or_default().push(i);
        }
        for path in &m.paths {
            p.paths
                .entry(path.as_str())
                .or_default()
                .insert(m.sha256.as_deref());
        }
    }
    for (i, e) in s.edges.iter().enumerate() {
        let (Some(path), Some(digest)) = (
            exe_path(&s.callers[e.caller]),
            s.modules[e.module].sha256.as_deref(),
        ) else {
            continue;
        };
        let g = p.applications.entry((paths[path], digest)).or_default();
        g.edges.push(i);
        g.callers.insert(e.caller);
        g.modules.insert(e.module);
    }
    for (mi, module) in s.modules.iter().enumerate() {
        let (Some(digest), Some(departed)) =
            (module.sha256.as_deref(), module.departed_use.as_ref())
        else {
            continue;
        };
        let mut matched: BTreeSet<usize> = BTreeSet::new();
        for identity in &departed.identities {
            let Some(path) = identity.exe_path.as_deref().filter(|path| !path.is_empty()) else {
                continue;
            };
            let Some(index) = paths.get(path) else {
                continue;
            };
            let g = p.applications.entry((*index, digest)).or_default();
            g.modules.insert(mi);
            g.departed_identities.push(departed_identity_fact(identity));
            matched.insert(*index);
        }
        for index in matched {
            let g = p.applications.entry((index, digest)).or_default();
            g.modules.insert(mi);
            g.departed_modules.push(departed_module_fact(departed));
        }
    }
    for group in p.applications.values_mut() {
        group.departed_identities.sort();
        group.departed_modules.sort();
    }
    p
}
pub(super) fn population(g: &Group, p: &Prepared) -> PopulationEvidence {
    PopulationEvidence {
        callers: sorted(g.callers.iter().map(|&i| p.callers[i]).collect()),
        modules: sorted(g.modules.iter().map(|&i| p.modules[i]).collect()),
    }
}
pub(super) fn module_value(m: ModuleRanks, facet: usize) -> usize {
    match facet {
        0 => m.physical,
        1 => m.paths,
        2 => m.admission,
        _ => m.lifecycle,
    }
}
pub(super) fn module_values(indexes: &[usize], r: &Ranks, facet: usize) -> Vec<usize> {
    sorted(
        indexes
            .iter()
            .map(|&i| module_value(r.modules[i], facet))
            .collect(),
    )
}
pub(super) fn module_category_values(
    indexes: &[usize],
    r: &Ranks,
    facet: usize,
    anchored: bool,
) -> Vec<(usize, usize)> {
    sorted(
        indexes
            .iter()
            .map(|&i| {
                let m = r.modules[i];
                (
                    if anchored { m.physical } else { 0 },
                    module_value(m, facet),
                )
            })
            .collect(),
    )
}
pub(super) fn module_without_category(
    indexes: &[usize],
    r: &Ranks,
    facet: usize,
) -> Vec<[usize; 4]> {
    sorted(
        indexes
            .iter()
            .map(|&i| {
                let m = r.modules[i];
                let mut key = [m.physical, m.paths, m.admission, m.lifecycle];
                key[facet] = 0;
                key
            })
            .collect(),
    )
}
pub(super) fn content_changes_for(
    bi: &[usize],
    ai: &[usize],
    br: &Ranks,
    ar: &Ranks,
) -> Vec<&'static str> {
    let full_equal = sorted(bi.iter().map(|&i| br.modules[i].full).collect())
        == sorted(ai.iter().map(|&i| ar.modules[i].full).collect());
    if full_equal {
        return Vec::new();
    }
    let mut changes = BTreeSet::new();
    let physical_equal = module_values(bi, br, 0) == module_values(ai, ar, 0);
    if !physical_equal {
        changes.insert("physical_records");
    }
    for (facet, code) in [(1, "paths"), (2, "admission"), (3, "lifecycle")] {
        if module_category_values(bi, br, facet, physical_equal)
            != module_category_values(ai, ar, facet, physical_equal)
            || module_without_category(bi, br, facet) == module_without_category(ai, ar, facet)
        {
            changes.insert(code);
        }
    }
    // Preserve complete module associations even without edges or an equal
    // complement. These reasons describe variation, never paired records.
    if changes.is_empty() {
        for (facet, code) in [(1, "paths"), (2, "admission"), (3, "lifecycle")] {
            let values: BTreeSet<_> = bi
                .iter()
                .map(|&i| module_value(br.modules[i], facet))
                .chain(ai.iter().map(|&i| module_value(ar.modules[i], facet)))
                .collect();
            if values.len() > 1 {
                changes.insert(code);
            }
        }
    }
    changes.into_iter().collect()
}
pub(super) fn caller_population(g: &Group, r: &Ranks) -> Vec<usize> {
    sorted(g.callers.iter().map(|&i| r.callers[i].population).collect())
}
pub(super) fn physical_population(g: &Group, r: &Ranks) -> Vec<usize> {
    sorted(g.modules.iter().map(|&i| r.modules[i].physical).collect())
}
pub(super) fn full_caller_population(g: &Group, r: &Ranks) -> Vec<usize> {
    sorted(g.callers.iter().map(|&i| r.callers[i].full).collect())
}
pub(super) fn full_module_population(g: &Group, r: &Ranks) -> Vec<usize> {
    sorted(g.modules.iter().map(|&i| r.modules[i].full).collect())
}
