//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/verdict.rs

use super::*;

/// Where a refused proxy layer's forwarded calls are counted: the attached
/// providers with their completed calls, top three plus "and K more" — or,
/// when nothing below it counted, an explicit statement to that effect.
/// The skipped layer itself is never listed: a prefix-admitted layer's own
/// stub slots count under its own module id, and naming it as a provider
/// below itself would be circular. A refused layer holds no slots, so the
/// exclusion is a no-op there.
pub(in crate::render) fn closure_forwarding_hint(
    ev: &Evidence,
    reports: &[SlotReport],
    skipped_name: &str,
) -> String {
    let skipped_id = ev
        .discovery
        .modules
        .iter()
        .find(|module| module.path == skipped_name)
        .map(|module| module.id);
    let mut calls = std::collections::BTreeMap::<ModuleId, u64>::new();
    for report in reports {
        if let Some(module) = report.module {
            if Some(module) == skipped_id {
                continue;
            }
            let total = calls
                .get(&module)
                .copied()
                .unwrap_or(0)
                .saturating_add(report.calls);
            calls.insert(module, total);
        }
    }
    let mut providers: Vec<(&str, u64)> = calls
        .iter()
        .filter(|(_, calls)| **calls > 0)
        .filter_map(|(id, calls)| {
            ev.discovery
                .modules
                .iter()
                .find(|module| module.id == *id)
                .map(|module| (module.path.as_str(), *calls))
        })
        .collect();
    providers.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    if providers.is_empty() {
        if ev.discovery.modules.is_empty() {
            return "; no provider below it was captured".into();
        }
        return "; no other attached provider counted calls; the layer's own calls stay in the totals"
            .into();
    }
    let mut list: Vec<String> = providers
        .iter()
        .take(GAP_PROVIDERS_SHOWN)
        .map(|(path, calls)| {
            format!(
                "{}: {calls} call{}",
                escape_controls(path),
                if *calls == 1 { "" } else { "s" }
            )
        })
        .collect();
    let more = providers.len().saturating_sub(GAP_PROVIDERS_SHOWN);
    if more > 0 {
        list.push(format!("and {more} more"));
    }
    format!(
        "; any calls it forwards to them are counted in the attached providers' totals ({})",
        list.join(", ")
    )
}

/// Modules whose attached counts are forwarding-layer observations, never
/// logical calls: closure-array layers admitted beside watched providers.
/// Identified structurally — never by path, name or vendor — from the
/// deciding admission class first (this also catches whole-admitted
/// closures under counter/broad policies, which carry no gap) and from
/// the planner's closure gaps beside it. The split additionally needs any
/// watched, attributed, active non-layer row in the same capture — not
/// necessarily the provider below the layer, any active non-layer module
/// flips the gate — and no refused (whole, non-closure) provider gap: a
/// refused backend keeps the layer logical, since a disclosed overcount
/// beats hiding the application's calls. Without an active attributed row
/// (a lone remote client, a quiet provider, or backend rows observed only
/// through unattributed rows) the layer's calls are the only attributed
/// observation and stay logical, so the set is empty. Render rows carry no
/// caller in any scope, so the gate applies capture-wide. Modules the
/// operator declared with `--forwarding-module` join the same candidate
/// set under the same gate: a single-table shim (pkcs11-spy shape) splits
/// exactly like a closure array once declared, and never without it.
pub(in crate::render) fn forwarding_module_ids(
    ev: &Evidence,
    reports: &[SlotReport],
) -> std::collections::BTreeSet<ModuleId> {
    let mut names = std::collections::BTreeSet::new();
    for skipped in &ev.discovery.modules_skipped {
        if crate::plan::is_closure_array_prefix(&skipped.reason)
            || crate::plan::is_closure_array_refusal(&skipped.reason)
        {
            names.insert(skipped.name.as_str());
        }
    }
    let mut candidates: std::collections::BTreeSet<ModuleId> = ev
        .discovery
        .modules
        .iter()
        .filter(|module| {
            module.admission_class == Some("closure_array") || names.contains(module.path.as_str())
        })
        .map(|module| module.id)
        .collect();
    for id in &ev.discovery.forwarding_declared {
        candidates.insert(*id);
    }
    let backend_refused = ev.discovery.modules_skipped.iter().any(|skipped| {
        !crate::plan::is_partial_coverage(&skipped.reason)
            && !crate::plan::is_closure_array_refusal(&skipped.reason)
    });
    if backend_refused {
        return std::collections::BTreeSet::new();
    }
    let provider_active = reports.iter().any(|row| {
        row.module.is_some_and(|id| !candidates.contains(&id))
            && (row.calls > 0 || row.errors > 0 || row.in_flight > 0)
    });
    if !provider_active {
        return std::collections::BTreeSet::new();
    }
    candidates
}

/// True when a slot row counts calls at a forwarding layer. Attributed
/// rows match by module id; unattributed rows (ambiguous or unresolved
/// ownership) match by the attach target's file identity, since the
/// counts are real even when the owner was not proven.
pub(in crate::render) fn row_is_forwarding(
    report: &SlotReport,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    modules: &[DiscoveredModule],
) -> bool {
    if forwarding.is_empty() {
        return false;
    }
    if let Some(id) = report.module {
        return forwarding.contains(&id);
    }
    if let Some(target) = &report.target_object {
        return modules.iter().any(|module| {
            forwarding.contains(&module.id) && module.dev == target.dev && module.ino == target.ino
        });
    }
    false
}

/// Advisory hint when two attached non-layer modules show coincident call
/// vectors: every per-function count of one is exactly contained in the
/// other (the undeclared-shim shape — every shim call re-observed at the
/// backend). The observer never splits on coincidence (a real provider
/// pair can coincide); it names both modules and the `--forwarding-module`
/// remedy instead. Text-only, like the `--manifest` hints; JSON stays
/// complete on the per-layer facts and this changes no count. The
/// contained side needs at least three calls across at least two
/// functions, so a lone shared probe (init/finalize on two providers)
/// stays silent. Declared and closure layers never suggest.
pub(in crate::render) fn forwarding_suggestion(
    reports: &[SlotReport],
    modules: &[DiscoveredModule],
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> Option<String> {
    use std::collections::BTreeMap;
    let mut vectors: BTreeMap<ModuleId, BTreeMap<String, u64>> = BTreeMap::new();
    for row in reports {
        let Some(id) = row.module else {
            continue;
        };
        if forwarding.contains(&id) || row.calls == 0 {
            continue;
        }
        let mut names = row.names.clone();
        names.sort();
        *vectors
            .entry(id)
            .or_default()
            .entry(names.join(" + "))
            .or_default() += row.calls;
    }
    let ids: Vec<ModuleId> = vectors.keys().copied().collect();
    let mut pairs: Vec<(ModuleId, ModuleId)> = Vec::new();
    for (i, left) in ids.iter().enumerate() {
        for right in &ids[i + 1..] {
            let inner = &vectors[left];
            let outer = &vectors[right];
            let contained = |inner: &BTreeMap<String, u64>, outer: &BTreeMap<String, u64>| {
                inner.len() >= 2
                    && inner.values().sum::<u64>() >= 3
                    && inner
                        .iter()
                        .all(|(name, calls)| outer.get(name).unwrap_or(&0) >= calls)
            };
            if contained(inner, outer) || contained(outer, inner) {
                pairs.push((*left, *right));
            }
        }
    }
    let (first, second) = *pairs.first()?;
    let path = |id: ModuleId| {
        modules
            .iter()
            .find(|module| module.id == id)
            .map(|module| module.path.as_str())
            .unwrap_or("?")
    };
    let mut hint = format!(
        "Possible forwarding: calls at {} coincide with calls at {}; if one forwards to the other, declare it with --forwarding-module <path-or-name> so headline totals count each application call once.",
        path(first),
        path(second)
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

/// Declared-but-unmatched forwarding inputs, echoed whenever present: a
/// `--forwarding-module` input that matched no mapped file must never
/// silently do nothing. The JSON twin is the `unmatched_forwarding` key;
/// never a coverage gap, so it never forces `PARTIAL`.
pub(in crate::render) fn unmatched_forwarding_lines(ev: &Evidence) -> String {
    if ev.discovery.unmatched_forwarding.is_empty() {
        return String::new();
    }
    format!(
        "Unmatched forwarding declarations ({}): {}\n",
        ev.discovery.unmatched_forwarding.len(),
        ev.discovery.unmatched_forwarding.join(", ")
    )
}

/// Narrowing inputs that matched no mapped file, echoed whenever
/// present: a `--module` input that matched nothing must never print
/// as a silent empty capture. The JSON twin is the `unmatched_modules`
/// key; never a coverage gap, so it never forces `PARTIAL`.
pub(in crate::render) fn unmatched_module_lines(ev: &Evidence) -> String {
    if ev.discovery.unmatched_modules.is_empty() {
        return String::new();
    }
    format!(
        "Unmatched --module inputs ({}): {}\n",
        ev.discovery.unmatched_modules.len(),
        ev.discovery
            .unmatched_modules
            .iter()
            .map(|input| escape_controls(input))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
