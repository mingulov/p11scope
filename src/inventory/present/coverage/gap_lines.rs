//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/coverage.rs

use super::*;

/// The readable summary blocks (key operations, gaps) keep every line
/// at most this many chars: one item per line, with unbounded names
/// (provider files, gap subjects) truncated and marked. Tallies and
/// counts are never truncated — exact digits win over the cap.
pub(in crate::inventory_present) const SUMMARY_LINE_MAX_CHARS: usize = 100;

/// Char-safe truncation to `max_chars` chars, marked with `...`. Fits
/// already return unchanged.
pub(in crate::inventory_present) fn ellipsize_to(text: &str, max_chars: usize) -> String {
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
pub(in crate::inventory_present) fn ellipsize_words_to(text: &str, max_chars: usize) -> String {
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
pub(in crate::inventory_present) fn gap_group_line(
    count: usize,
    subject: &str,
    reason: &str,
) -> String {
    gap_line_with_head(&format!("  {count} x "), subject, reason)
}

/// One bare concise singleton line: `  {subject} - {reason}`, without
/// any count marker. Same truncation policy as [`gap_group_line`].
pub(in crate::inventory_present) fn gap_single_line(subject: &str, reason: &str) -> String {
    gap_line_with_head("  ", subject, reason)
}

/// One concise line with a caller-supplied head: the shared
/// subject/reason truncation behind [`gap_group_line`] and
/// [`gap_single_line`].
pub(in crate::inventory_present) fn gap_line_with_head(
    head: &str,
    subject: &str,
    reason: &str,
) -> String {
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

/// True for a gap naming a running copy whose file was replaced on
/// disk while it runs: the live replaced-provider reason, owned by
/// the wording lane ([`crate::discovery::scan::REPLACED_PROVIDER_REASON`]).
pub(in crate::inventory_present) fn is_replaced_file_gap(reason: &str) -> bool {
    reason == crate::discovery::scan::REPLACED_PROVIDER_REASON
}

/// Not-counted notices listed before the block folds: one per
/// distinct (program, replaced file) pair on an empty view; `--json`
/// carries every gap.
pub(in crate::inventory_present) const REPLACED_NOTICES_SHOWN: usize = 20;

/// One distinct replaced-file program and the file it runs: the
/// caller label with its pid when the gap names a caller, else the
/// pid, else an unknown program. Sorted and deduplicated.
pub(in crate::inventory_present) fn replaced_file_notices(
    presentation: &Presentation,
) -> Vec<(String, String)> {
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
pub(in crate::inventory_present) fn loss_gap_count(gaps: &[GapView]) -> usize {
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
pub(in crate::inventory_present) fn is_foreign_root_reason(reason: &str) -> bool {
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
pub(in crate::inventory_present) fn is_unreachable_process_reason(reason: &str) -> bool {
    reason.starts_with("opening object within retained target root: No such process")
        && reason.contains("(target root ")
        && !reason.contains("(host-root fallback:")
}

/// Distinct replaced files at which the concise block folds the
/// family into one counted line. At or below it each running copy
/// keeps its named per-file line; above it (a busy host after a
/// package upgrade leaves dozens) one line carries the exact row
/// and file counts and `--json` lists each.
pub(in crate::inventory_present) const REPLACED_FAMILY_FOLD_FILES: usize = 2;

/// File names of modules that are or were admitted as providers:
/// a replaced-file row matching one keeps its own named concise row
/// instead of folding into the family's count, so a replaced
/// provider never hides in "N files replaced". Matching is by file
/// name only: the running copy's directory may differ from the
/// admitted path (an update relocates `libsoftokn3.so`), and a
/// same-name collision names an extra row — more disclosure, never
/// less.
pub(in crate::inventory_present) fn admitted_provider_file_names(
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
pub(in crate::inventory_present) fn replaced_subject_file_name(subject: &str) -> &str {
    let base = subject.rsplit('/').next().unwrap_or(subject);
    scopekit_procfs::maps::deleted_name_str(base).unwrap_or(base)
}

/// One replaced-files family's concise display: exact distinct-file
/// count; rows (the counted prefix) and processes stay in JSON.
pub(in crate::inventory_present) fn replaced_fold_display(group: &[&GapView]) -> (String, String) {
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
pub(in crate::inventory_present) fn maps_attribution_object_count(
    subject: &str,
    reason: &str,
) -> Option<u64> {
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
pub(in crate::inventory_present) fn maps_fold_display(group: &[&GapView]) -> (String, String) {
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
pub(in crate::inventory_present) fn unreachable_fold_display(
    group: &[&GapView],
) -> (String, String) {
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
pub(in crate::inventory_present) fn foreign_fold_display(
    stored: &str,
    group: &[&GapView],
) -> (String, String) {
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
pub(in crate::inventory_present) fn foreign_fold_parts(stored: &str) -> Option<(String, String)> {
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
pub(in crate::inventory_present) fn is_concise_redundant_per_key_off_gap(gap: &GapView) -> bool {
    gap.subject == "per-key tracking is off; this capture keeps S1 mechanisms and API results"
        && gap.reason == "joint_journal_unavailable"
}

/// One gap as its full line, written here for the report and the
/// dashboard: plain words with the machine token beside them, escaped,
/// with the budget or the count of repeats it stands for.
pub(crate) fn gap_text_line(gap: &GapView) -> String {
    // Subjects and reasons carry target-controlled strings (paths,
    // error text), so both are escaped.
    let plain_subject = gap_plain_subject(&gap.subject, &gap.reason);
    let plain_reason = gap_plain_reason(&gap.subject, &gap.reason);
    let mut subject = escape_controls(plain_subject).into_owned();
    if plain_subject != gap.subject {
        subject = format!("{subject} ({})", escape_controls(&gap.subject));
    }
    let mut reason = escape_controls(plain_reason).into_owned();
    if plain_reason != gap.reason {
        reason = format!("{reason} ({})", escape_controls(&gap.reason));
    }
    if let Some(refusal) = gap.budget {
        return format!(
            "gap [{subject}] {reason} (budget {}: limit {}, requested {})",
            refusal.resource, refusal.limit, refusal.requested,
        );
    }
    // Rows that merge many events into one say how many: re-armed
    // continuations, lost calls of one cause, and folded scan-budget
    // trips. (JSON carries `repeats` for every row.)
    let merged_rearms = gap.subject == crate::inventory_semantics::RUNNING_REARM_SUBJECT;
    let merged_retained_s1 = gap.subject == JOINT_RETAINED_S1_SUBJECT
        && ["joint_void_", "joint_unretained_", "joint_unclaimable_"]
            .iter()
            .any(|prefix| gap.reason.starts_with(prefix));
    let merged_folded = gap.reason == SCAN_BUDGET_EXHAUSTED_REASON;
    if gap.repeats > 1 && (merged_rearms || merged_retained_s1 || merged_folded) {
        format!("gap [{subject}] {reason} ({} times)", gap.repeats)
    } else {
        format!("gap [{subject}] {reason}")
    }
}
