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

/// The calls missed before the watch, for one edge: `None` when nothing
/// shows that the library was mapped earlier.
pub(crate) fn early_window_label(edge: &EdgeView) -> Option<String> {
    let watch_ns = edge.uncounted_before_ns()?;
    let before = crate::render::fmt_ns(Some(watch_ns - edge.mapping_first_seen_ns));
    // Probes set one after the other: the first ones counted already.
    let some = if edge.entry_first_seen_ns.is_some_and(|at| at < watch_ns) {
        "some "
    } else {
        ""
    };
    Some(format!(
        "mapped at least {before} before the watch started, {some}earlier calls are not counted"
    ))
}

/// The same for several edges together: how many of them.
pub(crate) fn early_windows_label(early: u64, edges: u64) -> Option<String> {
    (early > 0).then(|| {
        format!("{early} of {edges} mappings predate the watch, earlier calls are not counted")
    })
}

/// One edge's coverage with its pre-watch window: neither "no use" nor
/// "counted exactly" may stand alone while calls before the watch were
/// missed.
pub(crate) fn coverage_label_for_edge_at(edge: &EdgeView, now_ns: u64) -> String {
    let base = coverage_label_at(&edge.coverage, now_ns);
    match early_window_label(edge) {
        Some(early) => format!("{base}; {early}"),
        None => base,
    }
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
