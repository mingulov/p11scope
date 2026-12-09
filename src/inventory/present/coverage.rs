//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present.rs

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
pub(super) fn forwarding_module_ids(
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
pub(super) fn provider_active_callers(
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
pub(super) fn refused_backend_callers(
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
pub(super) fn edge_is_forwarding(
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
pub(super) fn forwarding_suggestion(presentation: &Presentation) -> Option<String> {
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

/// The readable summary blocks (key operations, gaps) keep every line
/// at most this many chars: one item per line, with unbounded names
/// (provider files, gap subjects) truncated and marked. Tallies and
/// counts are never truncated — exact digits win over the cap.
pub(super) const SUMMARY_LINE_MAX_CHARS: usize = 100;

/// Char-safe truncation to `max_chars` chars, marked with `...`. Fits
/// already return unchanged.
pub(super) fn ellipsize_to(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let kept: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{kept}...")
}

/// Char-safe truncation to `max_chars` chars on a word boundary, marked
/// with `...`. Cuts at the last space within the budget so titles read
/// whole; a text without spaces in range falls back to a char cut so
/// long machine names still fit. Fits already return unchanged.
pub(super) fn ellipsize_words_to(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars < 4 {
        return ellipsize_to(text, max_chars);
    }
    let kept: String = text.chars().take(max_chars - 3).collect();
    if let Some(last_space) = kept.rfind(' ') {
        let trimmed = kept[..last_space].trim_end();
        if !trimmed.is_empty() {
            return format!("{trimmed}...");
        }
    }
    ellipsize_to(text, max_chars)
}

/// One concise gap group line: `  {count} x {subject} - {reason}`.
/// Short subjects stay whole (cutting a machine name to `nati...`
/// loses it while saving little); the reason gives way instead.
/// Long paths keep their tail at a `/` boundary (`.../libc.so.6`) so
/// distinct files stay distinct; other long subjects keep their head
/// on a word boundary, never mid-word. Only a reason overflowing on
/// its own truncates the whole line, likewise on a word boundary.
pub(super) fn gap_group_line(count: usize, subject: &str, reason: &str) -> String {
    gap_line_with_head(&format!("  {count} x "), subject, reason)
}

/// One bare concise singleton line: `  {subject} - {reason}`, without
/// any count marker. Same truncation policy as [`gap_group_line`].
pub(super) fn gap_single_line(subject: &str, reason: &str) -> String {
    gap_line_with_head("  ", subject, reason)
}

/// One concise line with a caller-supplied head: the shared
/// subject/reason truncation behind [`gap_group_line`] and
/// [`gap_single_line`].
pub(super) fn gap_line_with_head(head: &str, subject: &str, reason: &str) -> String {
    let tail = format!(" - {reason}");
    let fixed = head.chars().count() + tail.chars().count();
    if subject.chars().count() + fixed <= SUMMARY_LINE_MAX_CHARS {
        return format!("{head}{subject}{tail}");
    }
    let budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(fixed);
    /// Subjects at most this long are never cut: the whole-line
    /// fallback below trims the reason instead.
    const SHORT_SUBJECT_KEEP: usize = 32;
    if subject.chars().count() <= SHORT_SUBJECT_KEEP || budget < 4 {
        return ellipsize_words_to(&format!("{head}{subject}{tail}"), SUMMARY_LINE_MAX_CHARS);
    }
    if subject.starts_with('/') {
        let chars: Vec<char> = subject.chars().collect();
        let tail_start = chars.len().saturating_sub(budget - 3);
        let mut cut = tail_start;
        while cut < chars.len() && chars[cut] != '/' {
            cut += 1;
        }
        let shown: String = if cut < chars.len() {
            chars[cut..].iter().collect()
        } else {
            chars[tail_start..].iter().collect()
        };
        if shown.chars().count() >= 2 {
            return format!("{head}...{shown}{tail}");
        }
    }
    let kept_full: String = subject.chars().take(budget - 3).collect();
    // Cut prose on a word boundary so titles read whole; a subject
    // without spaces still fits via the char cut.
    if let Some(last_space) = kept_full.rfind(' ') {
        let trimmed = kept_full[..last_space].trim_end();
        if !trimmed.is_empty() {
            return format!("{head}{trimmed}...{tail}");
        }
    }
    format!("{head}{kept_full}...{tail}")
}

/// The neutral successor spelling of
/// [`crate::discovery::scan::REPLACED_PROVIDER_REASON`] (the wording
/// lane owns the constant): `present` matches it verbatim so the text
/// disclosure below works on either side of the constant change.
pub(super) const REPLACED_FILE_REASON_NEXT: &str =
    "replaced on disk while running; not examined, calls not counted";

/// True for a gap naming a running copy whose file was replaced on
/// disk while it runs: the live replaced-provider reason or its
/// neutral successor. The pre-wording spelling has no producer once
/// the constant change lands, so no test pins it; then both arms
/// coincide and the second may fold into the first.
pub(super) fn is_replaced_file_gap(reason: &str) -> bool {
    reason == crate::discovery::scan::REPLACED_PROVIDER_REASON
        || reason == REPLACED_FILE_REASON_NEXT
}

/// Not-counted notices listed before the block folds: one per
/// distinct (program, replaced file) pair on an empty view; `--json`
/// carries every gap.
pub(super) const REPLACED_NOTICES_SHOWN: usize = 20;

/// One distinct replaced-file program and the file it runs: the
/// caller label with its pid when the gap names a caller, else the
/// pid, else an unknown program. Sorted and deduplicated.
pub(super) fn replaced_file_notices(presentation: &Presentation) -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    for gap in &presentation.gaps {
        if !is_replaced_file_gap(&gap.reason) {
            continue;
        }
        let program = match (gap.caller, gap.pid) {
            (Some(caller), pid) => {
                let pid =
                    pid.or_else(|| retained_caller(presentation, caller).map(|view| view.pid));
                match pid {
                    Some(pid) => format!("{} (PID {pid})", application_label(presentation, caller)),
                    None => application_label(presentation, caller),
                }
            }
            (None, Some(pid)) => format!("PID {pid}"),
            (None, None) => "an unknown program".to_string(),
        };
        seen.insert((program, gap.subject.clone()));
    }
    seen.into_iter().collect()
}

/// Gaps that count toward PARTIAL: every retained row, including a
/// replaced provider file (owner rule 2026-11-09, data-always).
pub(super) fn loss_gap_count(gaps: &[GapView]) -> usize {
    gaps.len()
}

/// Provider-info gaps that count toward PARTIAL: the JSON
/// `provider_observations.gaps` total. One helper for the concise
/// line and the live dashboard headers, so the two can never disagree
/// about the count.
pub(crate) fn provider_gap_total(presentation: &Presentation) -> u64 {
    presentation
        .provider_observations
        .as_ref()
        .map(|observations| observations.gaps.total())
        .unwrap_or(0)
}

/// True for a foreign-root open failure: the retained-root prefix plus
/// the target-root suffix the scan appends. Only these fold by reason;
/// precondition refusals never match.
pub(super) fn is_foreign_root_reason(reason: &str) -> bool {
    reason.starts_with("opening object within retained target root:")
        && reason.contains("(target root ")
}

/// True for an ESRCH retained-root open under a foreign root: the
/// target process ended mid-scan or its foreign root became
/// unusable (a sandbox jail dangling through a dead pid reads
/// exactly this way on alive processes) — the observer cannot tell
/// which, so concise folds every such row into one counted family
/// line instead of one machine-token line per root. Same-root ESRCH
/// keeps the pinned exit-race words; foreign ENOENT keeps its
/// per-root fold; a host-root fallback attempt names a live process
/// instead, so those never match.
pub(super) fn is_unreachable_process_reason(reason: &str) -> bool {
    reason.starts_with("opening object within retained target root: No such process")
        && reason.contains("(target root ")
        && !reason.contains("(host-root fallback:")
}

/// Distinct replaced files at which the concise block folds the
/// family into one counted line. At or below it each running copy
/// keeps its named per-file line; above it (a busy host after a
/// package upgrade leaves dozens) one line carries the exact row
/// and file counts and `--json` lists each.
pub(super) const REPLACED_FAMILY_FOLD_FILES: usize = 2;

/// File names of modules that are or were admitted as providers:
/// a replaced-file row matching one keeps its own named concise row
/// instead of folding into the family's count, so a replaced
/// provider never hides in "N files replaced". Matching is by file
/// name only: the running copy's directory may differ from the
/// admitted path (an update relocates `libsoftokn3.so`), and a
/// same-name collision names an extra row — more disclosure, never
/// less.
pub(super) fn admitted_provider_file_names(
    modules: &[ModuleView],
) -> std::collections::BTreeSet<String> {
    modules
        .iter()
        .filter(|module| {
            module.admission == AdmissionState::Admitted
                || module.admission_history.iter().any(|change| {
                    change.from == AdmissionState::Admitted || change.to == AdmissionState::Admitted
                })
        })
        .flat_map(|module| module.paths.iter())
        .filter_map(|path| path.rsplit('/').next())
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// The file name a replaced-file gap subject names: the final path
/// component without the maps ` (deleted)` suffix a replaced running
/// copy carries. A subject with no path (a device/inode reading)
/// yields itself and never matches a provider name.
pub(super) fn replaced_subject_file_name(subject: &str) -> &str {
    let base = subject.rsplit('/').next().unwrap_or(subject);
    base.strip_suffix(" (deleted)").unwrap_or(base)
}

/// One replaced-files family's concise display: exact distinct-file
/// count; rows (the counted prefix) and processes stay in JSON.
pub(super) fn replaced_fold_display(group: &[&GapView]) -> (String, String) {
    let files: std::collections::BTreeSet<&str> =
        group.iter().map(|gap| gap.subject.as_str()).collect();
    let files = files.len();
    let plural = if files == 1 { "" } else { "s" };
    (
        "replaced files not examined".to_string(),
        format!("{files} file{plural} replaced while running (--json lists each)"),
    )
}

/// The shared-object count one maps-attribution reason names, when
/// it parses as the producer's `maps N shared object…` shape. Any
/// other maps-attribution reason stays out of the family.
pub(super) fn maps_attribution_object_count(subject: &str, reason: &str) -> Option<u64> {
    if subject != "maps attribution" {
        return None;
    }
    let rest = reason.strip_prefix("maps ")?;
    let (count, _) = rest.split_once(" shared object")?;
    count.parse().ok()
}

/// One maps-attribution family's concise display: the exact
/// distinct-process count and the per-process-per-pass mapping counts
/// summed over passes. Never a distinct-object count: the same
/// objects recur across passes and are shared across processes, so
/// the sum is stated as summed mappings. Rows without a pid drop
/// the process count rather than counting zero.
pub(super) fn maps_fold_display(group: &[&GapView]) -> (String, String) {
    let mut processes = std::collections::BTreeSet::new();
    let mut unnamed = 0usize;
    let mut mappings = 0u64;
    for gap in group {
        match gap.pid {
            Some(pid) => {
                processes.insert(pid);
            }
            None => unnamed += 1,
        }
        mappings += maps_attribution_object_count(&gap.subject, &gap.reason).unwrap_or(0);
    }
    let mapping_plural = if mappings == 1 { "" } else { "s" };
    let reason = if unnamed == 0 {
        let processes = processes.len();
        let plural = if processes == 1 { "" } else { "es" };
        format!(
            "{processes} process{plural}; {mappings} mapping{mapping_plural} summed over passes (--json lists each)"
        )
    } else {
        format!("{mappings} mapping{mapping_plural} summed over passes (--json lists each)")
    };
    ("maps attribution".to_string(), reason)
}

/// One unreachable-process family's concise display: a single counted
/// line naming the outcome with exact object and process counts.
/// Rows without a pid read as unreachable objects rather than
/// counting zero processes.
pub(super) fn unreachable_fold_display(group: &[&GapView]) -> (String, String) {
    let mut processes = std::collections::BTreeSet::new();
    let mut unnamed = 0usize;
    for gap in group {
        match gap.pid {
            Some(pid) => {
                processes.insert(pid);
            }
            None => {
                unnamed += 1;
            }
        }
    }
    let objects = group.len();
    let reason = if unnamed == 0 {
        let processes = processes.len();
        let plural = if processes == 1 { "" } else { "es" };
        format!("in {processes} process{plural} ended or unreachable (--json lists each)")
    } else {
        let plural = if objects == 1 { "" } else { "s" };
        format!("{objects} mapped object{plural} unreachable (--json lists each)")
    };
    ("mapped objects not examined".to_string(), reason)
}

/// One foreign-root group's concise display: the cause with its target
/// root, a single keeping its object subject, a group folding to one
/// counted `mapped objects` line that points at JSON for each object.
/// A malformed stored reason falls back to the verbatim text rather
/// than a wrong fold.
pub(super) fn foreign_fold_display(stored: &str, group: &[&GapView]) -> (String, String) {
    let Some((cause, root)) = foreign_fold_parts(stored) else {
        let subject = group
            .first()
            .map(|gap| gap_plain_subject(&gap.subject, stored).to_string())
            .unwrap_or_else(|| "mapped objects".to_string());
        return (subject, stored.to_string());
    };
    // The `in root` wording keeps the counted line within the summary
    // width so the `--json` pointer survives; verbose and JSON carry the
    // full `target root … differs from the observer root` suffix.
    if group.len() == 1 {
        let subject = gap_plain_subject(&group[0].subject, stored).to_string();
        let reason = format!("{cause} in root {root}");
        (subject, reason)
    } else {
        let reason = format!("{cause} in root {root} (--json lists each)");
        ("mapped objects".to_string(), reason)
    }
}

/// The concise cause and target root behind a foreign-root stored
/// reason. Without a fallback attempt the cause is the target open's
/// own error; with one it is that fallback's outcome (the last
/// attempt; JSON and verbose keep every half). A pin fallback
/// appends its ` (map_files fallback: …)` after the foreign-root
/// suffix, so that trailing outcome is peeled first. `None` when the
/// stored text does not parse.
pub(super) fn foreign_fold_parts(stored: &str) -> Option<(String, String)> {
    const MAP_FILES_MARKER: &str = " (map_files fallback: ";
    let (core, map_files_detail) = match stored.rfind(MAP_FILES_MARKER) {
        Some(at) if stored.ends_with(')') => (
            &stored[..at],
            Some(&stored[at + MAP_FILES_MARKER.len()..stored.len() - 1]),
        ),
        _ => (stored, None),
    };
    let (before, after) = core.split_once(" (target root ")?;
    let root = after.strip_suffix(" differs from the observer root)")?;
    if root.is_empty() {
        return None;
    }
    if let Some(detail) = map_files_detail {
        if detail.is_empty() || !before.starts_with("opening object within retained target root:") {
            return None;
        }
        return Some((format!("map_files fallback {detail}"), root.to_string()));
    }
    if let Some((target, fallback)) = before.split_once(" (host-root fallback: ") {
        if !target.starts_with("opening object within retained target root:") {
            return None;
        }
        let outcome = fallback.strip_suffix(")")?;
        Some((format!("host-root fallback {outcome}"), root.to_string()))
    } else {
        let cause = before.strip_prefix("opening object within retained target root: ")?;
        if cause.is_empty() {
            return None;
        }
        Some((cause.to_string(), root.to_string()))
    }
}

/// True for the unlinked-journal gap the concise key-operations line
/// already states as "per-key tracking is off" (OD33/R-50): concise
/// shows it once, on that line — never again as a gap group. The
/// header still counts the row like the coverage line; verbose and
/// JSON keep it.
pub(super) fn is_concise_redundant_per_key_off_gap(gap: &GapView) -> bool {
    gap.subject == "per-key tracking is off; this capture keeps S1 mechanisms and API results"
        && gap.reason == "joint_journal_unavailable"
}

/// The kernel-thread absence note's plural tail, mirroring the
/// `inspect_system` producer template (`{n} processes examined are
/// kernel threads with no user memory to scan`).
pub(super) const KTHREAD_ABSENCE_PLURAL_TAIL: &str =
    "processes examined are kernel threads with no user memory to scan";

/// The singular producer template's tail (`1 process examined is a
/// kernel thread with no user memory to scan`).
pub(super) const KTHREAD_ABSENCE_SINGULAR_TAIL: &str =
    "process examined is a kernel thread with no user memory to scan";

/// The leading examination count of a kernel-thread absence reason,
/// when it matches the producer's singular or plural template
/// exactly. `None` for anything else, so an unknown wording never
/// folds into the summed line.
pub(super) fn kernel_thread_absence_count(reason: &str) -> Option<u64> {
    let (head, tail) = reason.split_once(' ')?;
    let count = head.parse::<u64>().ok()?;
    (tail == KTHREAD_ABSENCE_PLURAL_TAIL || tail == KTHREAD_ABSENCE_SINGULAR_TAIL).then_some(count)
}

/// One folded kernel-thread absence reason carrying the summed
/// examination total across the folded rows. A single window keeps
/// the producer's own per-window wording (those processes were
/// examined once); a multi-window sum counts repeat examinations
/// across passes, never distinct processes.
pub(super) fn kernel_thread_fold_reason(total: u64, single_window: bool) -> String {
    if single_window {
        if total == 1 {
            return format!("1 {KTHREAD_ABSENCE_SINGULAR_TAIL}");
        }
        return format!("{total} {KTHREAD_ABSENCE_PLURAL_TAIL}");
    }
    if total == 1 {
        "1 process examination found a kernel thread with no user memory to scan".to_string()
    } else {
        format!("{total} process examinations found kernel threads with no user memory to scan")
    }
}

/// Concise gap groups listed before the block folds: per-PID
/// subjects (one group per unreadable `/proc/{pid}/mem`) could
/// otherwise print hundreds of lines on a `--system` scan. The
/// header count stays exact; `--json` carries every item.
pub(super) const GAP_GROUPS_SHOWN: usize = 20;

/// Fixed rank of the gap subjects that explain missing counts: they
/// read before every other group (scope or per-object), in this
/// order, so the run-wide reason never folds out under pid-less
/// per-object groups. `None` for every other subject.
pub(super) fn count_explaining_rank(subject: &str) -> Option<u8> {
    const NATIVE_FEED_UNAVAILABLE: &str = "native usage feed unavailable";
    const CAPTURE_FAILED: &str = "inventory capture failed";
    if subject == crate::inventory_capture::STOPPED_BEFORE_ATTACH_SUBJECT {
        Some(0)
    } else if subject == crate::inventory_capture::ZERO_PASS_GAP_SUBJECT {
        Some(1)
    } else if subject == NATIVE_FEED_UNAVAILABLE {
        Some(2)
    } else if subject == CAPTURE_FAILED {
        Some(3)
    } else {
        None
    }
}

/// Scope key for the deferred-attach render fold: the (caller,
/// module, pid) a per-receipt row shares with its summary.
pub(super) type DeferralFoldScope = (Option<CallerId>, Option<ModuleId>, Option<u32>);

/// One ranked ordinary gap group: (count, scope-only, first folded
/// index).
pub(super) type OrdinaryGapGroup = (usize, bool, usize);

/// First folded index over indexed rows (`usize::MAX` when empty; no
/// emitted group is ever empty, so this only types the fold).
pub(super) fn first_folded_index(rows: &[(usize, &GapView)]) -> usize {
    rows.iter()
        .map(|(index, _)| *index)
        .min()
        .unwrap_or(usize::MAX)
}

/// One folded ceiling row's concise line: bare for a lone trip, counted
/// with the exact summed repeats otherwise.
pub(super) fn ceiling_fold_line(row: &GapView) -> String {
    let subject = escape_controls(gap_plain_subject(&row.subject, &row.reason)).into_owned();
    let reason = escape_controls(gap_plain_reason(&row.subject, &row.reason)).into_owned();
    if row.repeats == 1 {
        gap_single_line(&subject, &reason)
    } else {
        gap_group_line(
            usize::try_from(row.repeats).unwrap_or(usize::MAX),
            &subject,
            &reason,
        )
    }
}

/// One ranked ordinary group: its (subject, reason) key and tally.
pub(super) type RankedGapGroup = ((String, String), OrdinaryGapGroup);

/// One concise line unit: a folded ceiling row or a ranked ordinary
/// group.
pub(super) enum ConciseUnit<'a> {
    Ceiling(&'a GapView),
    Group(&'a RankedGapGroup),
}

/// Whether a concise group is protected from the shared cap: the
/// run-wide count-explaining subjects (the capture failure among them)
/// and the terminal scan rows (the live in-progress row and the resume
/// history capacity refusal). One owner for the protected set.
pub(super) fn is_protected_concise_subject(subject: &str) -> bool {
    count_explaining_rank(subject).is_some()
        || subject == crate::discovery::scan_pass::SCAN_IN_PROGRESS_SUBJECT
        || subject == crate::discovery::scan_pass::SCAN_RESUME_HISTORY_FULL_SUBJECT
}

/// The single concise ordering owner. Protected groups (see
/// [`is_protected_concise_subject`]) read first, in rank order: the
/// first tier, so a run-wide or terminal reason never falls under the
/// cap. Then the folded ceiling rows, in first-encounter order, are
/// interval boundaries for every other group: each belongs to the
/// interval holding its first folded row (so a group with rows on both
/// sides of a ceiling reads once, where it first appeared) and keeps the
/// existing rank only within that interval. The merged sequence is the
/// protected tier, interval 0's groups, ceiling 0, interval 1's groups,
/// ceiling 1, …; the caller caps it as one list (never below the
/// protected tier). `ranked` is already in rank order and every sort
/// here is stable.
pub(super) fn concise_interval_order<'a>(
    ceiling: &[(usize, &'a GapView)],
    ranked: &'a [RankedGapGroup],
) -> (usize, Vec<ConciseUnit<'a>>) {
    let interval = |first: usize| ceiling.partition_point(|(index, _)| *index < first);
    let (protected, ordinary): (Vec<&'a RankedGapGroup>, Vec<&'a RankedGapGroup>) = ranked
        .iter()
        .partition(|group| is_protected_concise_subject(&group.0.0));
    let mut groups: Vec<(usize, &'a RankedGapGroup)> = ordinary
        .into_iter()
        .map(|group| (interval(group.1.2), group))
        .collect();
    groups.sort_by_key(|(interval, _)| *interval);
    let reserved = protected.len();
    let mut merged = Vec::with_capacity(
        reserved
            .saturating_add(ceiling.len())
            .saturating_add(groups.len()),
    );
    merged.extend(protected.into_iter().map(ConciseUnit::Group));
    let mut groups = groups.into_iter().peekable();
    for (boundary, (_, row)) in ceiling.iter().enumerate() {
        while let Some((_, group)) = groups.next_if(|(interval, _)| *interval <= boundary) {
            merged.push(ConciseUnit::Group(group));
        }
        merged.push(ConciseUnit::Ceiling(row));
    }
    merged.extend(groups.map(|(_, group)| ConciseUnit::Group(group)));
    (reserved, merged)
}

/// The concise gap summary (F1): a `gaps: N` header plus one indented
/// line per plain subject/reason group, up to [`GAP_GROUPS_SHOWN`]
/// groups; beyond that one fold line names the remainder. Plain words
/// only (reusing `gap_plain_*`); per-gap `gap [` lines stay
/// verbose-only. Counts distinct loss rows like the coverage line, not
/// `repeats` (JSON carries `repeats`). Empty when no loss gaps are
/// retained;
/// suppressed-but-unretained gaps stay in the coverage line.
/// Per-pass kernel-thread absence notes fold into one counted line
/// carrying the summed examination total (each row's count times its
/// repeats) — a sum, never a max; only exact producer wordings on
/// scope rows fold, and the deferred-attach subject folds with its
/// own lane, never here. The unlinked-journal per-key-off row reads
/// on the key-operations line instead of here, so concise states it
/// once. The header still counts every retained row either way.
/// Count-explaining subjects read first, in fixed order; then scope
/// groups (no caller, module or pid) read before per-object groups,
/// so a single scope row is never buried under frequent object rows;
/// within each tier the most frequent group still reads first.
/// Deferred-attach per-receipt rows covered by a stop-time summary
/// group under it, so concise shows one line per module while JSON
/// keeps every row.
/// ESRCH opens under a foreign root fold across roots into one
/// unreachable-process family line (exact object and process
/// counts); replaced-file floods and maps-attribution rows fold
/// the same way (exact row counts with file/process counts; maps
/// mappings are summed over passes, never distinct objects).
/// A replaced row naming an admitted (or was-admitted) provider file
/// never folds: it keeps its own named row. Verbose and JSON keep
/// every row.
/// Scan-budget ceiling trips fold before grouping: one line per
/// subject with the exact summed repeats, each anchored at its first
/// encounter; ordinary groups rank within the interval between two
/// anchors (see [`concise_interval_order`]); a lone trip renders bare.
pub(super) fn concise_gap_summary_block(gaps: &[GapView], modules: &[ModuleView]) -> Vec<String> {
    // The scan-budget ceiling family folds before grouping: one line per
    // subject with the summed repeats. Ordinary rows group and rank
    // under the existing policy; `concise_interval_order` then places
    // each group in the interval of its first folded row between the
    // ceiling anchors, under the same shared cap. Everything below
    // groups the ordinary rows only, keeping each group's first folded
    // index for the placement.
    let folded = fold_ceiling_for_text(gaps);
    let mut ceiling: Vec<(usize, &GapView)> = Vec::new();
    let mut ordinary: Vec<(usize, &GapView)> = Vec::new();
    for (index, gap) in folded.iter().enumerate() {
        if gap.budget.is_none() && gap.reason == SCAN_BUDGET_EXHAUSTED_REASON {
            ceiling.push((index, gap));
        } else {
            ordinary.push((index, gap));
        }
    }
    // Each ordinary group keeps its count, scope flag and first
    // folded index for the ceiling insertion.
    let mut groups: std::collections::BTreeMap<(String, String), OrdinaryGapGroup> =
        std::collections::BTreeMap::new();
    // Deferred-attach fold: the stop-time summaries append while the
    // per-receipt rows stay, so concise groups each covered
    // per-receipt row under its scope's summary reason — one line per
    // module. A per-receipt row with no covering summary (mid-run, or
    // the summary suppressed) still reads on its own, never hidden.
    let folded_by_scope: std::collections::BTreeMap<DeferralFoldScope, &str> = {
        let mut map = std::collections::BTreeMap::new();
        for (_, gap) in ordinary.iter().copied() {
            if gap.subject
                == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
                && crate::discovery::engine::inventory_coordinator::is_deferral_folded_reason(
                    &gap.reason,
                )
            {
                map.entry((gap.caller, gap.module, gap.pid))
                    .or_insert(gap.reason.as_str());
            }
        }
        map
    };
    // Foreign-root ESRCH opens (an ended process or an unusable
    // foreign root — see `is_unreachable_process_reason`) fold across
    // roots into one counted family line below, while other
    // foreign-root open failures (retained-root prefix plus the
    // target-root suffix) fold by stored reason — one counted line per
    // distinct reason naming its root — and size-cap and precondition
    // refusals keep their per-object subject/reason rows below.
    let mut unreachable: Vec<(usize, &GapView)> = Vec::new();
    let mut foreign: std::collections::BTreeMap<&str, Vec<(usize, &GapView)>> =
        std::collections::BTreeMap::new();
    // Same-kind scope folds: per-pass kernel-thread absence notes
    // (one row per pass, each carrying its pass examination count)
    // fold into one counted line with the summed total below. Only
    // exact producer wordings fold; anything else groups verbatim.
    let mut kthreads: Vec<(usize, &GapView)> = Vec::new();
    let mut replaced: Vec<(usize, &GapView)> = Vec::new();
    let mut maps: Vec<(usize, &GapView)> = Vec::new();
    let mut rest: Vec<(usize, &GapView)> = Vec::new();
    for (index, gap) in ordinary.iter().copied() {
        if is_concise_redundant_per_key_off_gap(gap) {
            continue;
        }
        if gap.caller.is_none()
            && gap.module.is_none()
            && gap.pid.is_none()
            && gap_plain_subject(&gap.subject, &gap.reason) == "kernel threads"
            && kernel_thread_absence_count(gap_plain_reason(&gap.subject, &gap.reason)).is_some()
        {
            kthreads.push((index, gap));
        } else if is_unreachable_process_reason(&gap.reason) {
            unreachable.push((index, gap));
        } else if is_foreign_root_reason(&gap.reason) {
            foreign
                .entry(gap.reason.as_str())
                .or_default()
                .push((index, gap));
        } else if is_replaced_file_gap(&gap.reason) {
            replaced.push((index, gap));
        } else if maps_attribution_object_count(&gap.subject, &gap.reason).is_some() {
            maps.push((index, gap));
        } else {
            rest.push((index, gap));
        }
    }
    // A replaced provider file never folds into the family's count:
    // rows matching an admitted (or was-admitted) provider file name
    // keep their named rows however large the flood; the rest fold
    // past the threshold as before. Small families keep their named
    // rows: the replaced fold serves floods (more distinct files
    // than the threshold), and a lone maps row keeps its own reason.
    let providers = admitted_provider_file_names(modules);
    let mut folded: Vec<(usize, &GapView)> = Vec::with_capacity(replaced.len());
    for (index, gap) in replaced {
        if providers.contains(replaced_subject_file_name(gap.subject.as_str())) {
            rest.push((index, gap));
        } else {
            folded.push((index, gap));
        }
    }
    let mut replaced = folded;
    let replaced_files: std::collections::BTreeSet<&str> = replaced
        .iter()
        .map(|(_, gap)| gap.subject.as_str())
        .collect();
    if replaced_files.len() <= REPLACED_FAMILY_FOLD_FILES {
        rest.append(&mut replaced);
    }
    if maps.len() <= 1 {
        rest.append(&mut maps);
    }
    for (index, gap) in rest {
        let mut reason_text = gap.reason.as_str();
        if gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
            && crate::discovery::engine::inventory_coordinator::is_deferral_receipt_reason(
                &gap.reason,
            )
            && let Some(folded) = folded_by_scope.get(&(gap.caller, gap.module, gap.pid))
        {
            reason_text = folded;
        }
        let subject = escape_controls(gap_plain_subject(&gap.subject, reason_text)).into_owned();
        let reason = escape_controls(gap_plain_reason(&gap.subject, reason_text)).into_owned();
        let scope = gap.caller.is_none() && gap.module.is_none() && gap.pid.is_none();
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, true, usize::MAX));
        entry.0 += 1;
        entry.1 = entry.1 && scope;
        entry.2 = entry.2.min(index);
    }
    for (stored, group) in &foreign {
        let rows: Vec<&GapView> = group.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = foreign_fold_display(stored, &rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Foreign-root rows always name an object, so the group is never
        // a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += group.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(group));
    }
    if !kthreads.is_empty() {
        // The examination total sums every folded row's count times
        // its repeats (an identical row recorded twice examined
        // twice its count). The group count is the folded row
        // count, like every other group; all members are scope
        // rows, so a fresh key reads as a scope group.
        let mut total = 0u64;
        for (_, gap) in &kthreads {
            if let Some(count) =
                kernel_thread_absence_count(gap_plain_reason(&gap.subject, &gap.reason))
            {
                total = total.saturating_add(count.saturating_mul(gap.repeats));
            }
        }
        let single_window = kthreads.len() == 1 && kthreads[0].1.repeats == 1;
        let subject = escape_controls("kernel threads").into_owned();
        let reason = escape_controls(&kernel_thread_fold_reason(total, single_window)).into_owned();
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, true, usize::MAX));
        entry.0 += kthreads.len();
        entry.2 = entry.2.min(first_folded_index(&kthreads));
    }
    if !unreachable.is_empty() {
        let rows: Vec<&GapView> = unreachable.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = unreachable_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Unreachable-process rows always name an object, so the family
        // is never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += unreachable.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&unreachable));
    }
    if !replaced.is_empty() {
        let rows: Vec<&GapView> = replaced.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = replaced_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Replaced-file rows always name an object, so the family is
        // never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += replaced.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&replaced));
    }
    if !maps.is_empty() {
        let rows: Vec<&GapView> = maps.iter().map(|(_, gap)| *gap).collect();
        let (subject, reason) = maps_fold_display(&rows);
        let subject = escape_controls(&subject).into_owned();
        let reason = escape_controls(&reason).into_owned();
        // Maps-attribution rows always name a process, so the family
        // is never a scope group.
        let entry = groups
            .entry((subject, reason))
            .or_insert((0, false, usize::MAX));
        entry.0 += maps.len();
        entry.1 = false;
        entry.2 = entry.2.min(first_folded_index(&maps));
    }
    if groups.is_empty() && ceiling.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<((String, String), OrdinaryGapGroup)> = groups.into_iter().collect();
    ranked.sort_by(|left, right| {
        // `Option` orders `None` below every `Some`, so a missing
        // rank maps to last place explicitly.
        count_explaining_rank(&left.0.0)
            .unwrap_or(u8::MAX)
            .cmp(&count_explaining_rank(&right.0.0).unwrap_or(u8::MAX))
            .then_with(|| right.1.1.cmp(&left.1.1))
            .then_with(|| right.1.0.cmp(&left.1.0))
            .then_with(|| left.0.cmp(&right.0))
    });
    let mut lines = vec![format!("gaps: {}", loss_gap_count(gaps))];
    let (reserved, merged) = concise_interval_order(&ceiling, &ranked);
    let units = merged.len();
    let shown = units.min(GAP_GROUPS_SHOWN.max(reserved));
    for unit in &merged[..shown] {
        lines.push(match unit {
            ConciseUnit::Ceiling(row) => ceiling_fold_line(row),
            ConciseUnit::Group(((subject, reason), (count, _, _))) => {
                gap_group_line(*count, subject, reason)
            }
        });
    }
    let rest = units.saturating_sub(shown);
    if rest == 1 {
        lines.push("  and 1 more group (--json has every item)".to_string());
    } else if rest > 1 {
        lines.push(format!("  and {rest} more groups (--json has every item)"));
    }
    lines
}

/// Concise pointer for missed short-lived processes: the gap group may
/// fold beyond [`GAP_GROUPS_SHOWN`], but a one-shot workload's owner
/// still needs the why and the right mode at first sight. The count
/// parses from the pinned reason's leading number; an unparsable
/// reason still names the mode. Verbose and JSON keep the full gap.
pub(super) fn concise_short_lived_pointer(gaps: &[GapView]) -> Option<String> {
    let gap = gaps.iter().find(|gap| {
        gap.subject
            == crate::discovery::engine::inventory_coordinator::SHORT_LIVED_NEVER_SCANNED_SUBJECT
    })?;
    let tail = "one-shot commands are best observed with `p11scope run`";
    let count = gap
        .reason
        .split_whitespace()
        .next()
        .and_then(|head| head.parse::<u64>().ok());
    match count {
        Some(n) => Some(format!(
            "note: {n} short-lived process(es) exited before any scan; {tail}."
        )),
        None => Some(format!(
            "note: short-lived processes exited before any scan; {tail}."
        )),
    }
}

/// Concise pointer for endpoints still deferred at stop: the `limits:`
/// line can read "(0 refused)" while thousands of endpoints never
/// attached, so the stop-summary total reads here in one plain line
/// with the lower-bounds caveat. Sums the `{still} still deferred at
/// stop` count of every deferred-attach stop summary — one row per
/// module, so the sum is exact across modules; per-receipt rows and
/// finished-late modules contribute nothing. Still-deferred is a
/// stop-time level, not an event count, so `repeats` never multiplies
/// it. `None` when nothing was still deferred.
pub(super) fn concise_deferred_pointer(gaps: &[GapView]) -> Option<String> {
    const STILL_DEFERRED: &str = " still deferred at stop";
    let mut total = 0u64;
    let mut unparsable = false;
    for gap in gaps.iter().filter(|gap| {
        gap.subject == crate::discovery::engine::inventory_coordinator::DEFERRED_ATTACH_SUBJECT
    }) {
        let Some((head, _)) = gap.reason.split_once(STILL_DEFERRED) else {
            continue;
        };
        // The count reads "({still} still ..." or "; {still} still ...":
        // the token keeps a leading paren in the first shape.
        match head
            .split_whitespace()
            .next_back()
            .map(|count| count.trim_start_matches('('))
            .and_then(|count| count.parse::<u64>().ok())
        {
            Some(still) => total = total.saturating_add(still),
            None => unparsable = true,
        }
    }
    if total > 0 {
        let noun = if total == 1 { "endpoint" } else { "endpoints" };
        Some(format!(
            "note: {total} {noun} still deferred at stop; counted uses are lower bounds."
        ))
    } else if unparsable {
        Some("note: endpoints were still deferred at stop; counted uses are lower bounds.".into())
    } else {
        None
    }
}

/// One gap subject in plain words (text only; JSON keeps the stored
/// subject). The Joint subjects map — the disclosed refusal, the
/// silent-bootstrap one, and the unlinked-journal disclosure;
/// everything else passes through verbatim. The void and deferral
/// rows share the Joint-unavailable stored subject with per-process
/// seal gaps, so the reason disambiguates them: scope-wide void rows
/// never claim a per-process non-start, and deferral rows read
/// paused, never unstarted.
pub(super) fn gap_plain_subject<'a>(subject: &'a str, reason: &'a str) -> &'a str {
    if subject == JOINT_RETAINED_S1_SUBJECT {
        if reason.ends_with("_claim_history_loss") {
            return "Per-key tracking lost history for this process; function counts above are unaffected";
        }
        if reason.strip_prefix("joint_void_").is_some() {
            return "Per-key tracking lost history for tracked processes; function counts above are unaffected";
        }
        if reason == "joint_resume_deferred_below_fence" {
            return "Per-key tracking paused for this process; function counts above are unaffected";
        }
    }
    match subject {
        JOINT_RETAINED_S1_SUBJECT | JOINT_BIRTH_UNAVAILABLE_SUBJECT => {
            "Per-key tracking did not start for this process; function counts above are unaffected"
        }
        JOINT_BIRTH_DEFERRED_SUBJECT => {
            "Per-key tracking started late for this process; earlier calls keep plain counts"
        }
        "per-key tracking is off; this capture keeps S1 mechanisms and API results" => {
            "per-key tracking is off; function and mechanism counts are unaffected"
        }
        "exact image authority unavailable" => {
            "process identity checked from /proc (PID and start time), not by the kernel"
        }
        other => other,
    }
}

/// One gap reason in plain words (text only; JSON keeps the stored
/// reason). Unknown reasons pass through verbatim so a new gap lane
/// always surfaces. The subject disambiguates causes a bare reason
/// cannot name (a replaced file's unlinked path is never an exit).
pub(super) fn gap_plain_reason<'a>(subject: &str, reason: &'a str) -> &'a str {
    // A replaced file's open failure names its unlinked path: the file
    // is gone because it was replaced on disk, never an exit race and
    // never a foreign root, whatever the open half reads. Name the
    // replaced cause with the uncounted consequence; verbose keeps the
    // machine error beside the plain words, JSON verbatim. Only a full
    // ` (deleted)` subject with the retained-root prefix matches.
    if subject.ends_with(" (deleted)")
        && reason.starts_with("opening object within retained target root:")
    {
        return "replaced file unavailable for pinning; calls not counted";
    }
    if let Some(_suffix) = reason.strip_prefix("joint_seal_") {
        return "per-key tracking ended early";
    }
    if let Some(_suffix) = reason.strip_prefix("joint_fallback_") {
        return "per-key tracking fell back to plain counts";
    }
    // Scope-wide void gaps (every sub-cause), the one-call retained-S1
    // claim gaps (exact void, cause-neutral unretained, and unclaimable),
    // and the per-feed below-fence deferral: history loss with retained
    // counts, and the wait to restart past it.
    if reason.strip_prefix("joint_void_").is_some()
        || reason.strip_prefix("joint_unretained_").is_some()
        || reason.strip_prefix("joint_unclaimable_").is_some()
    {
        return "per-key tracking lost part of its history";
    }
    if reason == "joint_resume_deferred_below_fence" {
        return "per-key tracking waits to restart after lost history";
    }
    if reason == JOINT_REENTRY_COMPLETED_REASON {
        return "per-key tracking restarted after lost history";
    }
    // The deferred-admission note (a non-loss retry) names its retry;
    // every other semantic-unavailable site is plain unavailability.
    // Verbose keeps the machine token beside the words, JSON verbatim.
    if reason == "semantic_unavailable:no_receipt" {
        return "will retry on the next scan; no calls lost";
    }
    if reason == "semantic_unavailable" || reason.starts_with("semantic_unavailable:") {
        return "per-key tracking unavailable";
    }
    // Joint birth refusals: capacity names its limit, registration and
    // install name their stage, native observation names its refusal,
    // and every claim variant keeps the first-call wording. A generic
    // joint-birth fallback catches future variants so no token leaks
    // to concise; verbose keeps each token beside the words.
    if reason == "joint_birth_registration_Capacity"
        || reason == "joint_birth_install_Capacity"
        || reason == "semantic_resource_capacity"
    {
        return "per-key tracking hit its capacity";
    }
    if reason.strip_prefix("joint_birth_registration_").is_some() {
        return "per-key tracking registration refused";
    }
    if reason.strip_prefix("joint_birth_install_").is_some() {
        return "per-key tracking install refused";
    }
    if reason.strip_prefix("joint_birth_native_").is_some() {
        return "per-key tracking observation refused";
    }
    if reason.strip_prefix("joint_birth_claim_").is_some() {
        return "process was not tracked from its first call";
    }
    // Existing specific birth refusals keep their wording ahead of the
    // generic fallback below.
    if reason == "joint_birth_unoffered" {
        return "no key session was offered to track";
    }
    if reason == "joint_birth_no_admission" {
        return "process was not admitted for tracking";
    }
    if reason == "joint_birth_unbound" {
        return "caller not bound for tracking";
    }
    if reason == "joint_birth_admission_mismatch" {
        return "tracking admission mismatched";
    }
    if reason == "joint_birth_candidate_missing" {
        return "tracking candidate missing";
    }
    if reason == "joint_birth_original_mismatch" {
        return "tracking origin mismatched";
    }
    // A deferred birth is a counted delay (capacity), never a refusal:
    // the re-offered birth still installs. Name the deferral ahead of
    // the generic refusal fallback below; verbose keeps each token
    // beside the words.
    if reason.strip_prefix("joint_birth_deferred_").is_some() {
        return "per-key tracking for this process was deferred (capacity)";
    }
    if reason.strip_prefix("joint_birth_").is_some() {
        return "per-key tracking refused this process";
    }
    // A chrooted-target failure that attempted the gated host-root
    // fallback names a live process whose object missed (or was refused)
    // under both roots — never an exit race, even when the target half
    // reads ENOENT. Name the fallback; verbose keeps the machine error
    // beside the plain words, JSON verbatim. The retained-root prefix is
    // required: marker text in an unrelated reason stays verbatim.
    if reason.starts_with("opening object within retained target root:")
        && reason.contains("(host-root fallback:")
    {
        return "object unavailable from the process's root or the host-root fallback";
    }
    // A sandboxed-target failure that attempted the `map_files` fallback
    // names a live process whose object missed under its unreachable root
    // and through the VMA link — never an exit race, even when the
    // target half reads ESRCH. Name the fallback, exactly like the
    // host-root one above; verbose keeps the machine error beside the
    // plain words, JSON verbatim. The retained-root prefix is required:
    // marker text in an unrelated reason stays verbatim.
    if reason.starts_with("opening object within retained target root:")
        && reason.contains("(map_files fallback:")
    {
        return "object unavailable from the process's root or the map_files fallback";
    }
    // A foreign-root open failure names its target root (the chroot or
    // container it missed under) — never an exit race, even when the
    // target half reads ENOENT. Concise folds these per distinct reason
    // with the root; verbose keeps the machine error beside the words,
    // JSON verbatim. Only a full foreign-root reason matches, as in
    // `is_foreign_root_reason`; marker text elsewhere stays verbatim.
    if is_foreign_root_reason(reason) {
        return "object unavailable in foreign target root";
    }
    // Exited-process races surface as file errors on present system
    // files; word them as the race, not a missing library. Verbose
    // keeps the machine error beside the plain words, JSON verbatim.
    if reason.starts_with("opening object within retained target root: No such file or directory")
        || reason.starts_with("opening object within retained target root: No such process")
    {
        return "process exited during scan (file gone before it could be read)";
    }
    // The stopped-before-attach family (the production reason and its
    // stem): the stored reason carries the stop cause and elapsed
    // time, which the 100-char cap would cut before "counts not
    // attached". Concise folds it to one short clause keeping all
    // three facts (never attached, rows shown, counts missing);
    // verbose keeps the stored reason beside it, JSON keeps it verbatim.
    if reason.contains("the completed collection applied scan-only") {
        return "probes never attached; modules and callers shown, counts not attached";
    }
    // The overlay-witness unavailable family (canonical plus every
    // enriched `: <stage>` suffix) folds to one plain clause; verbose
    // keeps the machine token beside it, JSON keeps it verbatim.
    if reason
        .strip_prefix("original_file_unproven: kernel witness unavailable")
        .is_some()
    {
        return "kernel proof unavailable";
    }
    if let Some(captured) = reason.strip_prefix("live capture refused (") {
        // The PID auto-fallback gap carries the full host summary
        // (JSON and verbose keep it); concise folds it to one short
        // clause. Only a Denied refusal with capabilities actually
        // missing carries the grant tail, so its presence is the
        // privilege signal.
        if captured.ends_with(
            "; grant the minimal capability set for full capture (see 'p11scope doctor')",
        ) {
            return "live capture refused (missing capabilities); run 'p11scope doctor'";
        }
        return "live capture refused (see 'p11scope doctor')";
    }
    if reason
        .strip_prefix("call counts unavailable on this host:")
        .is_some()
    {
        // The old-kernel auto-fallback gap carries the full host
        // summary (JSON and verbose keep it); concise folds it to one
        // short clause naming what is missing.
        return "call counts unavailable on this host (see 'p11scope doctor')";
    }
    // A typed unproven site (`provider_instance_unproven:<site>`) keeps
    // the bare code's plain words; JSON and verbose keep the site.
    if reason
        .strip_prefix("provider_instance_unproven:")
        .is_some_and(|site| {
            !site.is_empty()
                && site
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
    {
        return "provider instance not proven";
    }
    match reason {
        "joint_image_refused" => "process was not tracked from its first call",
        "joint_journal_unavailable" => "per-key tracking is off in this run",
        "before_semantic_boundary" => "earlier calls not counted",
        "no_calls" => "no calls to track",
        "instance_unproven" => "instance not proven",
        "provider_instance_unproven" => "provider instance not proven",
        "caller_unbound" => "caller not bound",
        "unauthorized" => "not authorized",
        "ambiguous_descriptor" => "ambiguous descriptor",
        "count_only" => "counts only, no details",
        "semantic_loss" => "semantic data lost",
        "out_of_order_return" => "out-of-order return",
        "instance_retired" => "instance retired",
        "image_retired" => "image retired",
        "task_retired" => "task retired",
        "capture_stopped" => "capture stopped",
        "instance_capacity" => "instance capacity reached",
        "semantic_state_capacity" => "tracking state full",
        "authority_exhausted" => "tracking authority exhausted",
        "negative_state_capacity" => "tracking state full",
        "foreign_or_unproven_caller" => "caller not confirmed",
        "no BPF image identity; scan-lane incarnations by pidfd/start-time with exe-identity exec detection" => {
            "some processes were identified from /proc only"
        }
        "original_file_unproven: the kernel witness proved another file" => {
            "mapping is another file, not the held file"
        }
        "original_file_unproven: witness query budget exhausted" => "kernel proof budget exhausted",
        "original_file_unproven: witness anchor binding failed" => "kernel proof anchor failed",
        other => other,
    }
}

/// One module's concise outcome across its grouped edges: refused modules
/// were never watched (a proxy forwards to real providers); otherwise the
/// observed entry total, or the shared zero-use wording when nothing was
/// counted. Plain words only; per-edge coverage stays verbose-only.
pub(super) fn concise_module_status(
    presentation: &Presentation,
    module: ModuleId,
    edges: &[&EdgeView],
) -> String {
    if let Ok(index) = presentation
        .modules
        .binary_search_by_key(&module, |view| view.id)
    {
        let view = &presentation.modules[index];
        if view.admission == AdmissionState::Refused {
            let proxy = view
                .admission_class
                .as_deref()
                .is_some_and(|class| class.contains("closure"))
                || view
                    .admission_reasons
                    .iter()
                    .any(|reason| crate::plan::is_closure_awaiting_publication(reason));
            if proxy {
                return "not watched (proxy)".to_string();
            }
            return "not watched".to_string();
        }
    }
    let total: u64 = edges.iter().map(|edge| edge.entry_count).sum();
    if total > 0 {
        let noun = if total == 1 { "entry" } else { "entries" };
        return format!("{total} {noun} observed");
    }
    if edges
        .iter()
        .all(|edge| matches!(edge.coverage, UseCoverage::WatchedNoUse { .. }))
        && !edges.is_empty()
    {
        // A pre-watch mapping names its missed window beside the
        // covered-interval "no use", so concise never reads as a bare
        // "no use" while calls before the watch were missed. A single
        // edge names its exact window; several name their count with
        // the exact windows in -v and JSON.
        let windows: Vec<u64> = edges
            .iter()
            .filter_map(|edge| match &edge.coverage {
                UseCoverage::WatchedNoUse { since_ns, .. }
                    if edge.mapping_first_seen_ns > 0 && edge.mapping_first_seen_ns < *since_ns =>
                {
                    Some(since_ns.saturating_sub(edge.mapping_first_seen_ns))
                }
                _ => None,
            })
            .collect();
        if windows.is_empty() {
            return "no use in the covered interval".to_string();
        }
        if windows.len() == 1 && edges.len() == 1 {
            let before = crate::render::fmt_ns(Some(windows[0]));
            return format!(
                "no use in the covered interval; mapped at least {before} before the watch \
                 started, earlier calls are not counted"
            );
        }
        return format!(
            "no use in the covered interval; {} of {} mappings predate the watch, earlier calls \
             are not counted",
            windows.len(),
            edges.len()
        );
    }
    if edges
        .iter()
        .all(|edge| matches!(edge.coverage, UseCoverage::Unknown(UnknownReason::ScanOnly)))
    {
        return "activity not captured".to_string();
    }
    "activity unknown".to_string()
}

/// One concise line per module with folded departed callers: the
/// module name, the exact folded counts, up to three folded caller
/// paths, and any past-the-bound tails. Concise and quiet only;
/// verbose names the same aggregate on its module detail lines.
pub(super) fn render_concise_departed(out: &mut String, presentation: &Presentation) {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    let mut modules: Vec<&ModuleView> = presentation
        .modules
        .iter()
        .filter(|module| module.departed_use.is_some())
        .collect();
    modules.sort_by_key(|module| module_display_name(presentation, module.id));
    for module in modules {
        let departed = module.departed_use.as_ref().expect("filtered above");
        let mut names: BTreeSet<String> = BTreeSet::new();
        for identity in departed.identities.values() {
            names.insert(retained_path_label(
                identity.exe.as_ref().and_then(|exe| exe.path.as_deref()),
                "Unknown executable",
            ));
        }
        let all_names: Vec<String> = names.into_iter().collect();
        let mut shown: Vec<String> = all_names.iter().take(3).cloned().collect();
        if all_names.len() > 3 {
            shown.push("...".to_string());
        }
        let paths = if shown.is_empty() {
            String::new()
        } else {
            format!(" ({})", shown.join(", "))
        };
        let mut tail = String::new();
        if departed.identities_dropped > 0 {
            tail.push_str(&format!(
                " (+{} identities past the bound)",
                departed.identities_dropped
            ));
        }
        if departed.mechs_overflow > 0 {
            tail.push_str(&format!(
                " (+{} mechanisms past the row bound)",
                departed.mechs_overflow
            ));
        }
        let _ = writeln!(
            out,
            "{}: {} departed caller{} folded with {} entr{} in {} edge{}{paths}{tail}",
            module_display_name(presentation, module.id),
            departed.callers,
            if departed.callers == 1 { "" } else { "s" },
            departed.entries,
            if departed.entries == 1 { "y" } else { "ies" },
            departed.edges,
            if departed.edges == 1 { "" } else { "s" },
        );
    }
}

/// One concise per-caller scope line (F10): the per-caller entry total
/// plus the container/pod label. Only callers with a label get a line —
/// host callers stay covered by the provider lines above, and missing or
/// unavailable metadata yields `None` (no line, never a wrong ID).
pub(super) fn concise_caller_scope_line(
    app: &str,
    pid: u32,
    entries: u64,
    metadata: Option<crate::caller_metadata::presentation::CallerMetadata>,
) -> Option<String> {
    let label =
        crate::caller_metadata::presentation::concise_scope_label(metadata.as_ref()?, false)?;
    let noun = if entries == 1 { "entry" } else { "entries" };
    Some(format!(
        "caller {app} pid {pid}: {entries} {noun} observed, {label}"
    ))
}

/// Concise per-caller scope lines shown before the overflow summary.
pub(super) const CONCISE_SCOPE_LINES_SHOWN: usize = 8;

/// Concise per-caller scope lines, in caller order, only when the
/// `--caller-metadata cgroup` opt-in frame is on. Totals are logical:
/// forwarding-layer observations stay in the forwarding split above and
/// never inflate the caller's own count. At most eight lines print, then
/// an overflow line; a caller-context count line (nonzero parts only)
/// names labeled, unknown and pending callers with edges, so missing
/// observations never vanish silently. Callers without an edge print
/// nothing; the view degrades to the provider lines alone.
pub(super) fn render_concise_caller_scope_lines(out: &mut String, presentation: &Presentation) {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    if !presentation.caller_metadata.summary.enabled {
        return;
    }
    let forwarding = forwarding_module_ids(presentation);
    let active = provider_active_callers(presentation, &forwarding);
    let refused = refused_backend_callers(presentation, &forwarding);
    let mut totals: BTreeMap<CallerId, u64> = BTreeMap::new();
    for edge in &presentation.edges {
        let total = totals.entry(edge.caller).or_default();
        if !edge_is_forwarding(edge, &forwarding, &active, &refused) {
            *total = total.saturating_add(edge.entry_count);
        }
    }
    let mut labeled = 0usize;
    let mut unknown = 0usize;
    let mut pending = 0usize;
    let mut lines: Vec<String> = Vec::new();
    for caller in &presentation.callers {
        let Some(total) = totals.get(&caller.id) else {
            continue;
        };
        let metadata = presentation.caller_metadata.metadata(caller.id);
        if let Some(line) = concise_caller_scope_line(
            &application_label(presentation, caller.id),
            caller.pid,
            *total,
            metadata,
        ) {
            labeled += 1;
            lines.push(line);
        } else if let Some(metadata) = metadata {
            match metadata.status {
                crate::caller_metadata::presentation::MetadataStatus::Pending => pending += 1,
                crate::caller_metadata::presentation::MetadataStatus::Sampled => {}
                crate::caller_metadata::presentation::MetadataStatus::Stale
                | crate::caller_metadata::presentation::MetadataStatus::Historical
                    if metadata.validity.is_some() => {}
                crate::caller_metadata::presentation::MetadataStatus::Unknown
                | crate::caller_metadata::presentation::MetadataStatus::Stale
                | crate::caller_metadata::presentation::MetadataStatus::Historical => unknown += 1,
            }
        } else {
            unknown += 1;
        }
    }
    let shown = lines.len().min(CONCISE_SCOPE_LINES_SHOWN);
    for line in lines.iter().take(shown) {
        let _ = writeln!(out, "{line}");
    }
    let more = lines.len().saturating_sub(shown);
    if more > 0 {
        let noun = if more == 1 { "caller" } else { "callers" };
        let _ = writeln!(out, "and {more} more labeled {noun} (-v or --json)");
    }
    if labeled + unknown + pending > 0 {
        let mut parts: Vec<String> = Vec::new();
        if labeled > 0 {
            parts.push(format!("{labeled} labeled"));
        }
        if unknown > 0 {
            parts.push(format!("{unknown} unknown"));
        }
        if pending > 0 {
            parts.push(format!("{pending} pending"));
        }
        let _ = writeln!(out, "caller context: {} (-v for details)", parts.join(", "));
    }
}

/// Why requested provider info went unobserved: the auto-to-scan
/// fallback leaves the named scope gap (the scan lane has no info
/// feed); otherwise no module finished `C_GetInfo`.
pub(super) fn provider_info_absence_cause(presentation: &Presentation) -> &'static str {
    let fell_back_to_scan = presentation
        .gaps
        .iter()
        .any(|gap| gap.subject == "native usage feed unavailable");
    if fell_back_to_scan {
        "auto capture fell back to scan"
    } else {
        "no provider completed C_GetInfo"
    }
}

/// Row contract: `docs/schema/inventory-v1.md` provider-observations Text bullet.
pub(super) fn render_provider_info_lines(
    out: &mut String,
    presentation: &Presentation,
    verbose: bool,
) {
    use std::fmt::Write as _;
    let observations = presentation.provider_observations.as_ref();
    // Group rows by module once so every per-module render below is
    // linear in its own rows.
    let mut tokens_by_module: BTreeMap<ModuleId, Vec<&crate::inventory_provider_info::TokenRow>> =
        BTreeMap::new();
    let mut mechanisms_by_module: BTreeMap<
        ModuleId,
        Vec<&crate::inventory_provider_info::MechanismRow>,
    > = BTreeMap::new();
    if let Some(observations) = observations {
        for row in &observations.tokens {
            tokens_by_module.entry(row.module).or_default().push(row);
        }
        for row in &observations.mechanisms {
            mechanisms_by_module
                .entry(row.module)
                .or_default()
                .push(row);
        }
    }
    for module in &presentation.modules {
        let tokens: &[&crate::inventory_provider_info::TokenRow] = tokens_by_module
            .get(&module.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mechanisms: &[&crate::inventory_provider_info::MechanismRow] = mechanisms_by_module
            .get(&module.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let rows_for_module = !tokens.is_empty() || !mechanisms.is_empty();
        let Some(info) = &module.provider_info else {
            if verbose && rows_for_module {
                render_provider_info_rows(out, tokens, mechanisms);
            }
            continue;
        };
        let _ = writeln!(
            out,
            "provider: {} {}.{} (cryptoki {}.{}, {})",
            info.description
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
            info.library_major,
            info.library_minor,
            info.cryptoki_major,
            info.cryptoki_minor,
            info.manufacturer
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
        );
        if verbose {
            render_provider_info_rows(out, tokens, mechanisms);
        }
    }
    // Requested but nothing observed — no completed C_GetInfo, no
    // token or mechanism rows (gaps alone are not observations):
    // name the request and the cause, as the key-operations text
    // does. The gaps block below carries the detail.
    let any_observed = presentation
        .modules
        .iter()
        .any(|module| module.provider_info.is_some())
        || observations.is_some_and(|observations| {
            !observations.tokens.is_empty() || !observations.mechanisms.is_empty()
        });
    if presentation.provider_info_requested && !any_observed {
        let _ = writeln!(
            out,
            "provider info: requested, but none observed ({})",
            provider_info_absence_cause(presentation),
        );
    }
    if verbose && let Some(observations) = observations {
        let gaps = &observations.gaps;
        let mut parts = Vec::new();
        for (reason, count) in gaps.ordered() {
            if count > 0 {
                parts.push(format!("{reason}={count}"));
            }
        }
        if !parts.is_empty() {
            let _ = writeln!(out, "  provider info gaps: {}", parts.join(", "));
        }
    }
}

/// Row contract: `docs/schema/inventory-v1.md` provider-observations Text bullet.
pub(super) fn render_provider_info_rows(
    out: &mut String,
    tokens: &[&crate::inventory_provider_info::TokenRow],
    mechanisms: &[&crate::inventory_provider_info::MechanismRow],
) {
    use std::fmt::Write as _;
    let mut tokens: Vec<_> = tokens.to_vec();
    tokens.sort_by_key(|row| (row.slot, row.caller));
    let mut slot_counts: BTreeMap<u64, usize> = BTreeMap::new();
    for row in &tokens {
        *slot_counts.entry(row.slot).or_default() += 1;
    }
    for row in &tokens {
        let shared_slot = slot_counts.get(&row.slot).copied().unwrap_or(0) > 1;
        let caller = if shared_slot {
            format!(" (caller {})", row.caller.label())
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "  token slot {}: {} {} fw {}.{} hw {}.{} pin {}-{}{caller}",
            row.slot,
            row.manufacturer
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
            row.model
                .as_deref()
                .map(|text| escape_controls(text).into_owned())
                .unwrap_or_else(|| "?".to_string()),
            row.firmware_major,
            row.firmware_minor,
            row.hardware_major,
            row.hardware_minor,
            row.pin_min_len,
            row.pin_max_len,
        );
    }
    let mut mechanisms: Vec<_> = mechanisms.to_vec();
    mechanisms.sort_by_key(|row| (row.slot, row.mechanism, row.caller));
    let mut limit_counts: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    for row in &mechanisms {
        *limit_counts.entry((row.slot, row.mechanism)).or_default() += 1;
    }
    for row in &mechanisms {
        let shared = limit_counts
            .get(&(row.slot, row.mechanism))
            .copied()
            .unwrap_or(0)
            > 1;
        let caller = if shared {
            format!(" (caller {})", row.caller.label())
        } else {
            String::new()
        };
        let name = crate::mechanism_names::mechanism_name(row.mechanism)
            .map(|name| format!(" ({name})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  mechanism 0x{:x}{name} slot {}: limits {}-{}, flags 0x{:x}{caller}",
            row.mechanism, row.slot, row.min_key_size, row.max_key_size, row.flags,
        );
    }
}
