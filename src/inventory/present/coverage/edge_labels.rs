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

/// Entries over every provider: the live edges, the folded ones and the use
/// no caller could claim. Every provider keeps all its entries, whatever the
/// kind of file.
pub(crate) fn entry_sum(presentation: &Presentation) -> crate::provider_sum::ProviderSum<ModuleId> {
    let mut sum = crate::provider_sum::ProviderSum::default();
    for edge in &presentation.edges {
        sum.add(Some(edge.module), edge.entry_count, 0, 0);
    }
    for module in &presentation.modules {
        if let Some(departed) = module.departed_use.as_ref() {
            sum.add(Some(module.id), departed.entries, 0, 0);
        }
        if let Some(unbound) = module.unbound_use.as_ref() {
            sum.add(Some(module.id), unbound.entries, 0, 0);
        }
    }
    sum
}
