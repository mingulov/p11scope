//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/verdict.rs

use super::*;

/// Display severity of one `modules_skipped` row, most
/// decision-relevant first: a whole-refused provider (no calls counted
/// at all) reads before a partially covered one (some endpoints still
/// watched), which reads before a refused proxy closure (its forwarded
/// calls are counted at the attached providers below it).
pub(in crate::render) fn skipped_severity_rank(reason: &str) -> u8 {
    if is_partly_watched(reason) {
        1
    } else if crate::plan::is_closure_array_refusal(reason) {
        2
    } else {
        0
    }
}

/// `modules_skipped` in display order: severity rank first, plan order
/// within a rank (the sort is stable, so ties keep their plan order).
pub(in crate::render) fn ordered_module_gaps(skipped: &[SkippedOut]) -> Vec<&SkippedOut> {
    let mut ordered: Vec<&SkippedOut> = skipped.iter().collect();
    ordered.sort_by_key(|row| skipped_severity_rank(&row.reason));
    ordered
}

/// Display rows for the module gap lists: severity order, with a
/// same-path occurrence marker (`same-path file i of n`, in display
/// order) whenever a path repeats in the full list. Numbering counts
/// every row, so a shown subset still reads "1 of 3" beside
/// "and 1 more". Unique paths print bare. The capture records no
/// per-skipped file identity, so the marker distinguishes the rows,
/// not the underlying files.
pub(in crate::render) fn display_module_gaps(skipped: &[SkippedOut]) -> Vec<(String, &SkippedOut)> {
    let ordered = ordered_module_gaps(skipped);
    let mut totals = std::collections::BTreeMap::<&str, usize>::new();
    // A row about the file itself is not a second file of its path.
    for row in ordered
        .iter()
        .filter(|row| !says_what_may_be_missing(&row.reason))
    {
        *totals.entry(row.name.as_str()).or_insert(0) += 1;
    }
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    ordered
        .into_iter()
        .map(|row| {
            if says_what_may_be_missing(&row.reason) {
                return (row.name.clone(), row);
            }
            let occurrence = seen.entry(row.name.as_str()).or_insert(0);
            *occurrence += 1;
            let total = totals.get(row.name.as_str()).copied().unwrap_or(1);
            let name = if total > 1 {
                format!("{} (same-path file {occurrence} of {total})", row.name)
            } else {
                row.name.clone()
            };
            (name, row)
        })
        .collect()
}

/// The concise twin of [`module_gap_lines`]: the most decision-relevant
/// refused or partially covered providers with file, plain status and
/// the `--module` remedy, so a concise PARTIAL names its target
/// without requiring `-v`. Identical proxy-closure refusals fold into
/// one short line per distinct reason (see [`folded_closure_line`])
/// instead of repeating the long planner reason per file; the header
/// counts covered rows, so a fold reads "showing 3 of 3", never a
/// hidden remainder. Empty when nothing was refused.
pub(in crate::render) fn concise_module_gap_lines(ev: &Evidence) -> String {
    let total = ev.discovery.modules_skipped.len();
    if total == 0 {
        return String::new();
    }
    let display = display_module_gaps(&ev.discovery.modules_skipped);
    // Foldable members by exact reason, and by whether calls were counted
    // at the file, in display order. A fold renders where its first member
    // sits, so severity order survives.
    let late: Vec<bool> = display
        .iter()
        .map(|(_, row)| hooked_late(ev, row))
        .collect();
    let mut folds: std::collections::BTreeMap<(&str, bool), Vec<usize>> =
        std::collections::BTreeMap::new();
    for (index, (_, row)) in display.iter().enumerate() {
        if crate::plan::is_closure_array_refusal(&row.reason) {
            folds
                .entry((row.reason.as_str(), late[index]))
                .or_default()
                .push(index);
        }
    }
    let mut rendered: std::collections::BTreeSet<(&str, bool)> = std::collections::BTreeSet::new();
    // Rendered lines with the row count each covers (1, or the fold size).
    let mut lines: Vec<(String, usize)> = Vec::new();
    for (index, (name, row)) in display.iter().enumerate() {
        if !crate::plan::is_closure_array_refusal(&row.reason) {
            lines.push((
                format!(
                    "  {}: {}\n",
                    escape_controls(name),
                    gap_line_body(row, late[index])
                ),
                1,
            ));
            continue;
        }
        let key = (row.reason.as_str(), late[index]);
        if !rendered.insert(key) {
            continue;
        }
        let members: Vec<(&str, &SkippedOut)> = folds
            .get(&key)
            .map(|indices| {
                indices
                    .iter()
                    .map(|&i| (display[i].0.as_str(), display[i].1))
                    .collect()
            })
            .unwrap_or_default();
        lines.push((
            folded_closure_line(&members, late[index]),
            members.len().max(1),
        ));
    }
    let shown = lines.len().min(CONCISE_MODULE_GAPS_SHOWN);
    let covered: usize = lines.iter().take(shown).map(|(_, count)| count).sum();
    let mut out = format!("Module gaps (showing {covered} of {total}):\n");
    for (line, _) in lines.iter().take(shown) {
        out.push_str(line);
    }
    if total > covered {
        out.push_str(&format!("  and {} more\n", total - covered));
    }
    out
}

/// What stands for a refused file at which calls were counted all the same:
/// the refusal was an earlier pass, and the hooks went in afterwards.
const HOOKS_SET_LATE: &str = "hooks were set late; earlier calls may be missing";

/// The refused provider files at which calls were counted all the same: a
/// whole refusal of a proxy closure array whose tables attached later. Every
/// file seen under the refused path must have counted calls, because a
/// refusal does not say which of two same-path files it is.
pub(crate) fn watched_late(ev: &Evidence, reports: &[SlotReport]) -> Vec<String> {
    let modules = &ev.discovery.modules;
    let counted = |module: &DiscoveredModule| {
        reports.iter().any(|row| {
            (row.calls > 0 || row.in_flight > 0)
                && crate::provider_sum::row_provider(row, modules) == Some(module.id)
        })
    };
    ev.discovery
        .modules_skipped
        .iter()
        .filter(|skipped| {
            let mut at_path = modules.iter().filter(|m| m.path == skipped.name).peekable();
            refused_whole(skipped) && at_path.peek().is_some() && at_path.all(counted)
        })
        .map(|skipped| skipped.name.clone())
        .collect()
}

fn refused_whole(skipped: &SkippedOut) -> bool {
    crate::plan::is_closure_array_refusal(&skipped.reason)
        && !crate::plan::is_partial_coverage(&skipped.reason)
}

/// Whether this skip is one of a file that was watched late after all.
fn hooked_late(ev: &Evidence, skipped: &SkippedOut) -> bool {
    refused_whole(skipped) && ev.watched_late.contains(&skipped.name)
}

/// One folded concise line for identical proxy-closure refusals: the
/// count, the shared library family, the status, and what is not counted —
/// never the long planner reason (that stays in `-v`). A lone member names
/// its file; members disagreeing on a family fall back to "provider files"
/// instead of naming a wrong one.
pub(in crate::render) fn folded_closure_line(
    members: &[(&str, &SkippedOut)],
    late: bool,
) -> String {
    let partial = members
        .first()
        .is_some_and(|(_, row)| crate::plan::is_partial_coverage(&row.reason));
    let status = if partial {
        "partially covered"
    } else {
        "not attached"
    };
    let what = match (partial, members.len()) {
        (true, _) => "calls made through functions without hooks are not counted",
        (false, 1) => "no hooks on this file; calls made to it are not counted",
        (false, _) => "no hooks on these files; calls made to them are not counted",
    };
    let says = if late {
        HOOKS_SET_LATE.to_string()
    } else {
        format!("{status} ({what})")
    };
    if members.len() == 1 {
        let name = members[0].0;
        return format!("  {}: {says}\n", escape_controls(name));
    }
    let raws: Vec<&str> = members.iter().map(|(_, row)| row.name.as_str()).collect();
    match shared_library_stem(&raws) {
        Some(stem) => format!(
            "  {} {} files{}{says}\n",
            members.len(),
            escape_controls(&stem),
            if late { ": " } else { " " }
        ),
        None => format!(
            "  {} provider files{}{says}\n",
            members.len(),
            if late { ": " } else { " " }
        ),
    }
}

/// The shared `lib<stem>.so*` family of folded file names, if every
/// member agrees: `lib` stripped, cut at `.so`. `None` on any
/// disagreement or degenerate stem, so the fold falls back to
/// "provider files" instead of naming a wrong family.
pub(in crate::render) fn shared_library_stem(names: &[&str]) -> Option<String> {
    let mut stems = names.iter().map(|name| {
        let base = name.rsplit('/').next().unwrap_or(name);
        let base = base.strip_prefix("lib").unwrap_or(base);
        base.split(".so").next().unwrap_or("").to_string()
    });
    let first = stems.next()?;
    if first.is_empty() || stems.any(|stem| stem != first) {
        return None;
    }
    Some(first)
}

/// The named module gaps behind a PARTIAL verdict: every refused or
/// partially covered module with its reason in plain words, what is still
/// counted, and the hint. Empty when nothing was refused. Paths and reasons
/// come from target-namespace labels, so every one is control-escaped.
pub(in crate::render) fn module_gap_lines(ev: &Evidence) -> String {
    let total = ev.discovery.modules_skipped.len();
    if total == 0 {
        return String::new();
    }
    let shown = total.min(MODULE_GAPS_SHOWN);
    let mut out = format!("Module gaps (showing {shown} of {total}):\n");
    for (name, skipped) in display_module_gaps(&ev.discovery.modules_skipped)
        .into_iter()
        .take(shown)
    {
        out.push_str(&format!(
            "  {}: {}\n",
            escape_controls(&name),
            gap_line_body(skipped, hooked_late(ev, skipped))
        ));
    }
    if total > shown {
        out.push_str(&format!("  and {} more\n", total - shown));
    }
    out
}

/// Files the operator excluded with `--exclude-module`, never silent: each
/// with its path, identity, and mapping process count, plus any inputs that
/// matched nothing. A declared choice, not a loss — calls into excluded
/// files were not observed, and the rest of the capture can still be exact.
pub(in crate::render) fn excluded_lines(ev: &Evidence) -> String {
    let mut out = String::new();
    let total = ev.discovery.excluded_modules.len();
    if total > 0 {
        if total == 1 {
            out.push_str("Excluded by you (1 file):\n");
        } else {
            out.push_str(&format!("Excluded by you ({total} files):\n"));
        }
        for excluded in &ev.discovery.excluded_modules {
            let processes = if excluded.processes == 1 {
                "1 process mapped it".to_string()
            } else {
                format!("{} processes mapped it", excluded.processes)
            };
            out.push_str(&format!(
                "  {}: excluded by you (device {} inode {}, {processes}); calls into this file were not observed\n",
                escape_controls(&excluded.path),
                excluded.dev,
                excluded.ino,
            ));
        }
    }
    if !ev.discovery.unmatched_excludes.is_empty() {
        out.push_str(&format!(
            "Unmatched exclusions ({}): {}\n",
            ev.discovery.unmatched_excludes.len(),
            ev.discovery
                .unmatched_excludes
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

/// One named gap line's body: the status, the planner's reason, and what
/// follows from it. A proxy closure array says what is not counted; any
/// other refused provider points at `--module` (unless the reason already
/// carries that hint, as shared-scope refusals do).
pub(in crate::render) fn gap_line_body(skipped: &SkippedOut, late: bool) -> String {
    if says_what_may_be_missing(&skipped.reason) {
        let reason = escape_controls(&skipped.reason);
        return if skipped.reason.starts_with("calls may be missing") {
            reason.into_owned()
        } else {
            format!("calls may be missing - {reason}")
        };
    }
    if late {
        return format!(
            "{HOOKS_SET_LATE} (at first: {})",
            escape_controls(&skipped.reason)
        );
    }
    let status = if crate::plan::is_partial_coverage(&skipped.reason) {
        "partially covered"
    } else {
        "not attached"
    };
    let mut body = format!("{status} - {}", escape_controls(&skipped.reason));
    if crate::plan::is_closure_array_refusal(&skipped.reason) {
        body.push_str("; no hooks on this file; calls made to it are not counted");
    } else if crate::plan::is_closure_array_prefix(&skipped.reason) {
        body.push_str("; calls made through functions without hooks are not counted");
    } else if !skipped.reason.contains("--module") {
        body.push_str(&format!(
            "; capture it alone with --module {}",
            escape_controls(&skipped.name)
        ));
    }
    body
}

/// Narrowing inputs that matched no mapped file, echoed whenever
/// present: a `--module` input that matched nothing must never print
/// as a silent empty capture. The JSON twin is the `unmatched_modules`
/// key; never a coverage gap, so it never forces `PARTIAL`.
pub(in crate::render) fn unmatched_module_lines(ev: &Evidence) -> String {
    // The summary's first lines already name the ones no process used.
    let unmatched = crate::discovery::module_input::not_named(
        &ev.discovery.unmatched_modules,
        &ev.discovery.unused_module_notes,
    );
    if unmatched.is_empty() {
        return String::new();
    }
    format!(
        "Unmatched --module inputs ({}): {}\n",
        unmatched.len(),
        unmatched
            .iter()
            .map(|input| escape_controls(input))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
