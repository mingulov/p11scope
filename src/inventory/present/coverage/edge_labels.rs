//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present/coverage.rs

use super::*;

/// One edge's coverage in words: ONE wording shared by pager snapshots
/// and dashboard frames (JSON carries the structured
/// `entries.coverage`). Never says "observed" for a zero it cannot
/// prove: witnessed use is "used", an unknown names its reason.
/// Instants render relative to `now_ns` with units — raw monotonic
/// nanoseconds never reach text (JSON keeps `*_ns` with its unit).
pub(crate) fn coverage_label_at(coverage: &UseCoverage, now_ns: u64) -> String {
    let ago = |then_ns: u64| crate::render::fmt_ns(Some(now_ns.saturating_sub(then_ns)));
    match coverage {
        UseCoverage::Counted {
            since_ns,
            lossy: false,
            ..
        } => format!("counted exactly for the last {}", ago(*since_ns)),
        UseCoverage::Counted {
            lossy: true,
            pid_exit: true,
            ..
        } => "counted until the PID target exited (lower bound)".to_string(),
        UseCoverage::Counted {
            since_ns,
            lossy: true,
            ..
        } => format!(
            "counted for the last {} (lossy: some records dropped)",
            ago(*since_ns)
        ),
        UseCoverage::Witnessed { first_ns } => {
            format!("used, count unavailable (first use {} ago)", ago(*first_ns))
        }
        UseCoverage::WatchedNoUse {
            since_ns,
            until_ns: None,
        } => format!("no use for the last {}", ago(*since_ns)),
        UseCoverage::WatchedNoUse {
            since_ns,
            until_ns: Some(until_ns),
        } => format!(
            "no use for {} (watch ended {} ago)",
            crate::render::fmt_ns(Some(until_ns.saturating_sub(*since_ns))),
            ago(*until_ns)
        ),
        UseCoverage::Unknown(reason) => format!("unknown ({})", reason.text()),
    }
}

/// One edge's coverage with its pre-watch window: when a watched
/// edge's mapping predates its watch, the covered-interval "no use"
/// keeps its scope but names the missed window beside it, so the
/// coverage never reads as a bare "no use" while calls before the
/// watch were missed. Other coverages delegate to
/// [`coverage_label_at`].
pub(crate) fn coverage_label_for_edge_at(edge: &EdgeView, now_ns: u64) -> String {
    let base = coverage_label_at(&edge.coverage, now_ns);
    let UseCoverage::WatchedNoUse { since_ns, .. } = &edge.coverage else {
        return base;
    };
    if edge.mapping_first_seen_ns == 0 || edge.mapping_first_seen_ns >= *since_ns {
        return base;
    }
    let before = crate::render::fmt_ns(Some(since_ns.saturating_sub(edge.mapping_first_seen_ns)));
    format!(
        "{base}; mapped at least {before} before the watch started, earlier calls are not counted"
    )
}

/// Forwarding-layer module ids: closure arrays by admission class (plus its
/// hyphenated test spelling) and operator-declared `--forwarding-module`
/// shims by marker. The split set; whether an edge at one splits out is
/// per caller ([`provider_active_callers`], minus
/// [`refused_backend_callers`]). A declared single-table shim splits
/// exactly like a closure array, and never without the declaration.
pub(in crate::inventory_present) fn forwarding_module_ids(
    presentation: &Presentation,
) -> std::collections::BTreeSet<ModuleId> {
    presentation
        .modules
        .iter()
        .filter(|module| {
            module.operator_forwarding
                || matches!(
                    module.admission_class.as_deref(),
                    Some("closure_array" | "closure-array")
                )
        })
        .map(|module| module.id)
        .collect()
}

/// Callers with entries at a watched provider: an edge with
/// `entry_count > 0` at a non-closure module. A closure edge splits to
/// forwarding only for these callers; a caller with no entries at any
/// non-closure module stays logical, since nothing below the layer
/// observed them.
pub(in crate::inventory_present) fn provider_active_callers(
    presentation: &Presentation,
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> std::collections::BTreeSet<CallerId> {
    presentation
        .edges
        .iter()
        .filter(|edge| !forwarding.contains(&edge.module) && edge.entry_count > 0)
        .map(|edge| edge.caller)
        .collect()
}

/// Callers with a refused (non-closure) backend: an edge at a non-closure
/// module whose admission is refused. A refused backend keeps the caller's
/// layer edges logical — a disclosed overcount beats hiding the caller's
/// calls — even when the caller also entered an unrelated active provider.
pub(in crate::inventory_present) fn refused_backend_callers(
    presentation: &Presentation,
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> std::collections::BTreeSet<CallerId> {
    use std::collections::{BTreeMap, BTreeSet};
    let admission: BTreeMap<ModuleId, AdmissionState> = presentation
        .modules
        .iter()
        .map(|module| (module.id, module.admission))
        .collect();
    presentation
        .edges
        .iter()
        .filter(|edge| {
            !forwarding.contains(&edge.module)
                && admission.get(&edge.module) == Some(&AdmissionState::Refused)
        })
        .map(|edge| edge.caller)
        .collect::<BTreeSet<CallerId>>()
}

/// True when an edge's entries are forwarding-layer observations: the
/// edge sits at a closure-array module, its caller also entered a watched
/// provider (whose edge is the logical count), and the caller has no
/// refused backend (which keeps the layer logical). Shared by the layer
/// totals and the departed fold so a folded edge keeps the class the
/// live row showed; the fold classifies from the frozen exited state.
pub(crate) fn edge_layer_is_forwarding(
    module: ModuleId,
    caller: CallerId,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    active: &std::collections::BTreeSet<CallerId>,
    refused: &std::collections::BTreeSet<CallerId>,
) -> bool {
    forwarding.contains(&module) && active.contains(&caller) && !refused.contains(&caller)
}

/// True when an edge's entries are forwarding-layer observations: the
/// edge sits at a closure-array module, its caller also entered a watched
/// provider (whose edge is the logical count), and the caller has no
/// refused backend (which keeps the layer logical).
pub(in crate::inventory_present) fn edge_is_forwarding(
    edge: &EdgeView,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    active: &std::collections::BTreeSet<CallerId>,
    refused: &std::collections::BTreeSet<CallerId>,
) -> bool {
    edge_layer_is_forwarding(edge.module, edge.caller, forwarding, active, refused)
}

/// Forwarding-layer (closure-array admission) modules with entries on
/// their edges, each with its entry total. Provider edges, plus the layer
/// edges of callers with no entries at any non-closure module, are the
/// logical totals and these stay separate, never summed in. Only edges of
/// provider-active callers without a refused backend count here (see
/// [`provider_active_callers`] and [`refused_backend_callers`]).
pub(crate) fn forwarding_entry_layers(presentation: &Presentation) -> Vec<(String, u64)> {
    let forwarding = forwarding_module_ids(presentation);
    let active = provider_active_callers(presentation, &forwarding);
    let refused = refused_backend_callers(presentation, &forwarding);
    let mut layers: Vec<(String, u64)> = presentation
        .modules
        .iter()
        .filter(|module| forwarding.contains(&module.id))
        .map(|module| {
            let entries = presentation
                .edges
                .iter()
                .filter(|edge| {
                    edge.module == module.id
                        && edge_is_forwarding(edge, &forwarding, &active, &refused)
                })
                .map(|edge| edge.entry_count)
                .fold(0u64, u64::saturating_add)
                .saturating_add(
                    module
                        .departed_use
                        .as_ref()
                        .map_or(0, |departed| departed.forwarding_entries),
                );
            let path = module
                .paths
                .first()
                .cloned()
                .unwrap_or_else(|| module.id.label());
            (path, entries)
        })
        .filter(|(_, entries)| *entries > 0)
        .collect();
    layers.sort();
    layers
}

/// Advisory hint when one caller entered two attached non-layer modules
/// exactly equally (the undeclared-shim shape — every shim entry
/// re-observed at the backend). Edges carry no per-function breakdown,
/// so inventory cannot check containment and requires exact equality of
/// at least three entries instead. The observer never splits on
/// coincidence; it names both modules and the `--forwarding-module`
/// remedy instead. Text-only and count-neutral, like the render-lane
/// hint. Declared and closure layers never suggest.
pub(in crate::inventory_present) fn forwarding_suggestion(
    presentation: &Presentation,
) -> Option<String> {
    use std::collections::{BTreeMap, BTreeSet};
    let forwarding = forwarding_module_ids(presentation);
    let admitted: BTreeSet<ModuleId> = presentation
        .modules
        .iter()
        .filter(|module| {
            !forwarding.contains(&module.id) && module.admission != AdmissionState::Refused
        })
        .map(|module| module.id)
        .collect();
    // Per-caller entry totals at admitted non-layer modules.
    let mut per_caller: BTreeMap<CallerId, BTreeMap<ModuleId, u64>> = BTreeMap::new();
    for edge in &presentation.edges {
        if !admitted.contains(&edge.module) || edge.entry_count == 0 {
            continue;
        }
        *per_caller
            .entry(edge.caller)
            .or_default()
            .entry(edge.module)
            .or_default() += edge.entry_count;
    }
    let mut pairs: Vec<(ModuleId, ModuleId)> = Vec::new();
    for totals in per_caller.values() {
        let ids: Vec<ModuleId> = totals.keys().copied().collect();
        for (i, left) in ids.iter().enumerate() {
            for right in &ids[i + 1..] {
                if totals[left] >= 3 && totals[left] == totals[right] {
                    pairs.push((*left, *right));
                }
            }
        }
    }
    pairs.sort();
    pairs.dedup();
    let (first, second) = *pairs.first()?;
    let path = |id: ModuleId| {
        presentation
            .modules
            .iter()
            .find(|module| module.id == id)
            .and_then(|module| module.paths.first().cloned())
            .unwrap_or_else(|| id.label())
    };
    let mut hint = format!(
        "Possible forwarding: entries at {} coincide with entries at {}; if one forwards to the other, declare it with --forwarding-module <path-or-name> so entry totals count each application call once.",
        escape_controls(&path(first)),
        escape_controls(&path(second))
    );
    if pairs.len() > 1 {
        hint.push_str(&format!(
            " ({} more module pair{} coincide)",
            pairs.len() - 1,
            if pairs.len() == 2 { "" } else { "s" }
        ));
    }
    Some(hint)
}

/// Logical vs forwarding-layer entry totals over every edge. Provider
/// edges, plus the layer edges of callers with no entries at any
/// non-closure module or with a refused backend, are logical;
/// closure-array edges of provider-active callers without a refused
/// backend are forwarding observations of those same calls.
pub(crate) fn layer_entry_totals(presentation: &Presentation) -> (u64, u64) {
    let forwarding = forwarding_module_ids(presentation);
    let active = provider_active_callers(presentation, &forwarding);
    let refused = refused_backend_callers(presentation, &forwarding);
    let mut logical = 0u64;
    let mut forwarding_entries = 0u64;
    for edge in &presentation.edges {
        if edge_is_forwarding(edge, &forwarding, &active, &refused) {
            forwarding_entries = forwarding_entries.saturating_add(edge.entry_count);
        } else {
            logical = logical.saturating_add(edge.entry_count);
        }
    }
    // Folded edges keep the class the fold classified from their frozen
    // exited state, so the totals stay exact across the fold.
    for module in &presentation.modules {
        if let Some(departed) = module.departed_use.as_ref() {
            logical = logical.saturating_add(departed.logical_entries);
            forwarding_entries = forwarding_entries.saturating_add(departed.forwarding_entries);
        }
    }
    (logical, forwarding_entries)
}
