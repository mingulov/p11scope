//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/coverage.rs

use super::*;

/// One edge's coverage in words: ONE wording shared by pager snapshots
/// and dashboard frames (JSON carries the structured
/// `entries.coverage`). Never says "observed" for a zero it cannot
/// prove: witnessed use is "used", an unknown names its reason.
/// Instants render relative to `now_ns` with units — raw monotonic
/// nanoseconds never reach text (JSON keeps `*_ns` with its unit).
/// `counted_until_ns` is the row's end once the counting has ended: a
/// count that stopped is not told as running up to the report.
pub(crate) fn coverage_label_at(
    coverage: &UseCoverage,
    counted_until_ns: Option<u64>,
    now_ns: u64,
) -> String {
    let ago = |then_ns: u64| crate::render::fmt_ns(Some(now_ns.saturating_sub(then_ns)));
    let span = |since_ns: u64, until_ns: u64| {
        crate::render::fmt_ns(Some(until_ns.saturating_sub(since_ns)))
    };
    match coverage {
        UseCoverage::Counted {
            since_ns,
            lossy: false,
            ..
        } => match counted_until_ns {
            None => format!("counted exactly for the last {}", ago(*since_ns)),
            Some(until_ns) => format!(
                "counted exactly for {} (counting ended {} ago)",
                span(*since_ns, until_ns),
                ago(until_ns)
            ),
        },
        UseCoverage::Counted {
            lossy: true,
            pid_exit: true,
            ..
        } => "counted until the PID target exited (lower bound)".to_string(),
        UseCoverage::Counted {
            since_ns,
            lossy: true,
            ..
        } => match counted_until_ns {
            None => format!(
                "counted for the last {} (lossy: some records dropped)",
                ago(*since_ns)
            ),
            Some(until_ns) => format!(
                "counted for {} (counting ended {} ago; lossy: some records dropped)",
                span(*since_ns, until_ns),
                ago(until_ns)
            ),
        },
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
            span(*since_ns, *until_ns),
            ago(*until_ns)
        ),
        UseCoverage::Unknown(reason) => format!("unknown ({})", reason.text()),
    }
}

/// The calls before the watch, for one edge: `None` when none can be missing.
pub(crate) fn early_window_label(edge: &EdgeView) -> Option<String> {
    let (watch_ns, seen) = match edge.earlier_calls? {
        EarlierCalls::Missing { before_ns } => (before_ns, "mapped before the watch started"),
        EarlierCalls::BeforeHooks { before_ns } => (before_ns, "used before it was hooked"),
        EarlierCalls::MayBeMissing { in_watch: true, .. } => {
            return Some("calls before it was hooked may be missing".into());
        }
        EarlierCalls::MayBeMissing { .. } => {
            return Some("calls before the watch started may be missing".into());
        }
    };
    // Probes set one after the other: the first ones counted already.
    let some = if edge.entry_first_seen_ns.is_some_and(|at| at < watch_ns) {
        "some "
    } else {
        ""
    };
    Some(format!("{seen}, {some}earlier calls are not counted"))
}

/// The same for the edges of one library together: for how many of them calls
/// are missing, and for how many more they may be.
pub(crate) fn early_windows_label(missing: u64, maybe: u64, edges: u64) -> Option<String> {
    let predate =
        format!("{missing} of {edges} mappings predate the watch, earlier calls are not counted");
    match (missing, maybe) {
        (0, 0) => None,
        (_, 0) => Some(predate),
        (0, _) => Some(format!(
            "calls before the watch started may be missing for {maybe} of {edges} programs"
        )),
        _ => Some(format!("{predate}, and may be missing for {maybe} more")),
    }
}

/// The same for the ended programs of one library.
pub(crate) fn departed_early_label(
    departed: &crate::discovery::caller_registry::DepartedUse,
) -> Option<String> {
    early_windows_label(
        departed.coverage_early,
        departed.coverage_maybe_early,
        departed.edges,
    )
}

/// One edge's coverage with its pre-watch window: neither "no use" nor
/// "counted exactly" may stand alone while calls before the watch were
/// missed.
pub(crate) fn coverage_label_for_edge_at(edge: &EdgeView, now_ns: u64) -> String {
    let base = coverage_label_at(&edge.coverage, edge.counted_until_ns, now_ns);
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
