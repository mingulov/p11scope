//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present/rows.rs

use super::*;

/// The dashboard's compact entry count: the number only where it is a
/// fact (a counted or ongoing watched edge, or a positive count — `+`
/// marks a lossy lower bound), `?` where the count is unavailable
/// (unknown coverage, witnessed use without a count, or a frozen watch,
/// whose zero holds only for its interval). A zero never reads as a
/// fact the coverage cannot back.
pub(crate) fn entries_display(edge: &EdgeView) -> String {
    match &edge.coverage {
        UseCoverage::Counted { lossy: true, .. } if edge.entry_count > 0 => {
            format!("{}+", edge.entry_count)
        }
        UseCoverage::Counted { lossy: false, .. }
        | UseCoverage::WatchedNoUse { until_ns: None, .. } => edge.entry_count.to_string(),
        _ if edge.entry_count > 0 => edge.entry_count.to_string(),
        _ => "?".to_string(),
    }
}

/// One module's admission history in words
/// (`refused->admitted@32.10s ago`), empty when the first verdict still
/// stands. `now_ns` anchors the relative wording; raw monotonic
/// nanoseconds never reach text.
pub(crate) fn admission_history_label_at(history: &[AdmissionChange], now_ns: u64) -> String {
    history
        .iter()
        .map(|change| {
            format!(
                "{}->{}@{} ago",
                change.from.label(),
                change.to.label(),
                crate::render::fmt_ns(Some(now_ns.saturating_sub(change.at_ns)))
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Semantic budget status: `withheld` while no edge holds semantic
/// state and none ever folded claims, `observed` once any does. ONE
/// computation shared by the JSON document, pager snapshots, and
/// dashboard headers.
pub(crate) fn semantic_status(budgets: &BudgetView) -> &'static str {
    if budgets.semantic_occupied > 0 || budgets.semantic_folded_claims {
        "observed"
    } else {
        "withheld"
    }
}

/// Resolve a retained caller incarnation, never the current image of its PID.
pub(in crate::inventory_present) fn retained_caller(
    presentation: &Presentation,
    caller: CallerId,
) -> Option<&CallerView> {
    presentation
        .callers
        .binary_search_by_key(&caller, |view| view.id)
        .ok()
        .map(|index| &presentation.callers[index])
}

/// Last nonempty Linux path component, preserving only the retained deletion
/// marker. Escaping happens before a label reaches any terminal layout.
pub(in crate::inventory_present) fn retained_path_label(
    path: Option<&str>,
    unknown: &str,
) -> String {
    let Some(path) = path else {
        return unknown.into();
    };
    let (path, deleted) = scopekit_procfs::maps::deleted_name_str(path)
        .map_or((path, ""), |name| {
            (name, scopekit_procfs::maps::DELETED_MARK)
        });
    let Some(basename) = path.rsplit('/').find(|part| !part.is_empty()) else {
        return unknown.into();
    };
    escape_controls(&format!("{basename}{deleted}")).into_owned()
}

/// Executable name from the retained caller ID; labels are not identity keys.
/// A retained app hint appends in brackets (`python3 [tool]`); the hint is
/// display-only and never changes counts, joins, or identity.
pub(crate) fn application_label(presentation: &Presentation, caller: CallerId) -> String {
    let base = retained_path_label(
        retained_caller(presentation, caller)
            .and_then(|caller| caller.exe.as_ref())
            .and_then(|exe| exe.path.as_deref()),
        "Unknown executable",
    );
    let hint = retained_caller(presentation, caller).and_then(|caller| caller.app_hint.as_ref());
    match hint {
        Some(hint) => format!("{base} [{}]", escape_controls(&hint.value)),
        None => base,
    }
}

/// Full retained path, preserving only the trailing deletion marker.
/// Provider lines name the whole path so two same-named files stay
/// distinguishable; escaping happens before a label reaches any layout.
pub(in crate::inventory_present) fn retained_full_path_label(
    path: Option<&str>,
    unknown: &str,
) -> String {
    let Some(path) = path else {
        return unknown.into();
    };
    let (path, deleted) = scopekit_procfs::maps::deleted_name_str(path)
        .map_or((path, ""), |name| {
            (name, scopekit_procfs::maps::DELETED_MARK)
        });
    if path.is_empty() {
        return unknown.into();
    }
    escape_controls(&format!("{path}{deleted}")).into_owned()
}

/// Module path from its first retained path, keeping physical IDs separate.
pub(crate) fn module_label(presentation: &Presentation, module: ModuleId) -> String {
    let path = presentation
        .modules
        .binary_search_by_key(&module, |view| view.id)
        .ok()
        .and_then(|index| presentation.modules[index].paths.first())
        .map(String::as_str);
    retained_full_path_label(path, "Unknown module")
}

/// Full origin identity behind one provider head: the canonical pod
/// UID, container ID and parsed runtime. Freshness is not identity: a
/// sampled row and its aged twin describe one origin. Display prefixes
/// are not identity either: two containers can share a 12-hex prefix.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::inventory_present) struct ModuleOriginKey {
    pub(in crate::inventory_present) pod: Option<String>,
    pub(in crate::inventory_present) container: Option<String>,
    pub(in crate::inventory_present) runtime: Option<&'static str>,
}

/// Bracketed origin for a provider head from its mapping callers' opt-in
/// container metadata: `[container <12hex> (<runtime>, cgroup hint)]` when
/// every labeled caller agrees on one [`ModuleOriginKey`],
/// `[multiple origins]` when labeled callers carry two or more, and none
/// when no caller carries a label (host-only callers or the
/// `--caller-metadata` frame off). Agreement compares full canonical IDs,
/// never truncated display prefixes, and never freshness: a stale twin
/// of a sampled row is the same origin. The single-origin head reuses
/// the caller scope label (the sampled row's when one is sampled, else
/// the first), so the head and the per-caller scope lines cannot drift.
/// Display-only: the per-caller scope lines keep each row's own
/// freshness marker and JSON carries the full IDs. Never reads new
/// process data.
pub(in crate::inventory_present) fn module_origin_suffix(
    presentation: &Presentation,
    module: ModuleId,
) -> Option<String> {
    use crate::caller_metadata::presentation::{
        MetadataStatus, concise_scope_label, runtime_label,
    };
    use std::collections::BTreeMap;
    let mut origins: BTreeMap<ModuleOriginKey, Vec<(MetadataStatus, String)>> = BTreeMap::new();
    for edge in &presentation.edges {
        if edge.module != module {
            continue;
        }
        let metadata = presentation.caller_metadata.metadata(edge.caller);
        if let Some(metadata) = metadata
            && let Some(label) = concise_scope_label(&metadata, false)
        {
            origins
                .entry(ModuleOriginKey {
                    pod: metadata.pod.uid.map(|uid| uid.as_str().to_string()),
                    container: metadata.container.id.map(|id| id.as_str().to_string()),
                    runtime: metadata.container.runtime.map(runtime_label),
                })
                .or_default()
                .push((metadata.status, label));
        }
    }
    match origins.len() {
        0 => None,
        1 => {
            let (_, rows) = origins.into_iter().next().expect("one origin counted");
            let (_, label) = rows
                .iter()
                .find(|(status, _)| *status == MetadataStatus::Sampled)
                .or(rows.first())
                .expect("one row counted");
            Some(format!(" [{label}]"))
        }
        _ => Some(" [multiple origins]".to_string()),
    }
}

/// Structured provider head for width-bounded cells: the retained
/// path plus the optional `[dev major:minor ino inode]` identity and
/// bracketed container-origin suffixes as one separate part (empty when
/// neither applies). Width-bounded cells truncate only the path and keep
/// the suffix part only when it fits alongside; the `[mN]` id keeps rows
/// distinct and unbounded snapshots/JSON keep the full label via
/// [`module_display_name`]. Returned parts are already escaped; callers
/// must not re-split the flat label on ` [` since a path can contain it.
pub(crate) fn module_display_parts(
    presentation: &Presentation,
    module: ModuleId,
) -> (String, String) {
    use std::collections::BTreeMap;
    let mut heads: BTreeMap<String, usize> = BTreeMap::new();
    for candidate in &presentation.modules {
        let head = format!(
            "{}{}",
            module_label(presentation, candidate.id),
            module_origin_suffix(presentation, candidate.id).unwrap_or_default()
        );
        *heads.entry(head).or_default() += 1;
    }
    let base = module_label(presentation, module);
    if base == "Unknown module" {
        return (base, String::new());
    }
    let origin = module_origin_suffix(presentation, module).unwrap_or_default();
    let duplicate = heads
        .get(&format!("{base}{origin}"))
        .is_some_and(|count| *count > 1);
    if !duplicate {
        return (base, origin);
    }
    let identity = presentation
        .modules
        .binary_search_by_key(&module, |view| view.id)
        .ok()
        .map(|index| {
            let view = &presentation.modules[index];
            format!(
                " [dev {}:{} ino {}]",
                view.device_major, view.device_minor, view.inode
            )
        })
        .unwrap_or_default();
    (base, format!("{identity}{origin}"))
}

/// One provider head for every inventory text view: the full retained
/// path, a `[dev major:minor ino inode]` identity suffix when two
/// modules would otherwise read identically (same path string, e.g. one
/// file seen through two mounts), and the bracketed container origin
/// when its callers carry one. Unique host paths print bare.
pub(crate) fn module_display_name(presentation: &Presentation, module: ModuleId) -> String {
    let (base, extra) = module_display_parts(presentation, module);
    format!("{base}{extra}")
}

/// Human explanation of existing evidence, with positive history first.
/// `now_ns` anchors the relative coverage wording; see [`coverage_label_at`].
pub(crate) fn observation_label_at(edge: &EdgeView, now_ns: u64) -> String {
    if edge.entry_count > 0 {
        let mut label = format!("At least {} entries observed", edge.entry_count);
        if edge.entry_saturated {
            label.push_str(" (counter saturated)");
        }
        if matches!(edge.coverage, UseCoverage::Counted { lossy: true, .. }) {
            label.push_str(" (capture incomplete)");
        }
        return label;
    }
    match &edge.coverage {
        UseCoverage::Witnessed { .. } => "Use observed; count unavailable".into(),
        UseCoverage::WatchedNoUse { since_ns, .. } => {
            // A mapping first seen before the watch started leaves a
            // pre-watch window whose calls are not counted: name it. A
            // zero (unknown) or post-watch first sighting keeps the
            // plain covered-interval line.
            if edge.mapping_first_seen_ns > 0 && edge.mapping_first_seen_ns < *since_ns {
                let before = crate::render::fmt_ns(Some(
                    since_ns.saturating_sub(edge.mapping_first_seen_ns),
                ));
                return format!(
                    "No entries observed during the covered interval; mapped at least {before} \
                     before the watch started, earlier calls are not counted"
                );
            }
            "No entries observed during the covered interval".into()
        }
        UseCoverage::Counted { lossy: false, .. } => {
            "No entries observed in counted interval".into()
        }
        UseCoverage::Counted { lossy: true, .. } => "Activity unknown; capture incomplete".into(),
        UseCoverage::Unknown(UnknownReason::PendingFirstUse) => "Observation pending".into(),
        UseCoverage::Unknown(UnknownReason::ScanOnly) if edge.mapping == MappingState::Mapped => {
            "Module mapped; activity not captured".into()
        }
        UseCoverage::Unknown(UnknownReason::ScanOnly) => "Activity not captured".into(),
        UseCoverage::Unknown(_) => {
            format!(
                "Activity unknown; {}",
                escape_controls(&coverage_label_at(&edge.coverage, now_ns))
            )
        }
    }
}

/// Lifecycle explanation of this retained incarnation, secondary to its name.
pub(crate) fn caller_lifecycle_label(caller: &CallerView) -> Option<&'static str> {
    match caller.lifecycle {
        CallerLifecycle::Mapped => None,
        CallerLifecycle::ExecRetired => Some("Application executed a new image"),
        CallerLifecycle::Exited => Some("Process exited"),
        CallerLifecycle::Unknown => Some("Process state unknown"),
    }
}

/// Display name of one launcher-chain link: the app-identity label when
/// a future lane fills it, else the exe basename, else `pid N`.
pub(in crate::inventory_present) fn launcher_link_name(ancestor: &LauncherAncestor) -> String {
    ancestor
        .label
        .as_deref()
        .or(ancestor.exe.as_deref())
        .map(|name| escape_controls(name).into_owned())
        .unwrap_or_else(|| format!("pid {}", ancestor.pid))
}

/// The `-v` launcher chain for one caller (`app <- parent <- ...`,
/// repeated identical wrappers collapsed as `sh (x2)`), or `None` when
/// no ancestors were captured and no unit applies. A partial chain
/// keeps the ancestors read plus the named gap; an init-only parent
/// with a unit renders `app (from unit)`; gap-only detail stays in JSON.
pub(crate) fn launcher_chain_text(presentation: &Presentation, caller: CallerId) -> Option<String> {
    let record = retained_caller(presentation, caller)?;
    if record.launched_by.is_empty() {
        if record.launched_by_origin == LauncherOrigin::InitParent
            && let Some(unit) = record.launched_by_unit.as_deref()
        {
            return Some(format!(
                "{} (from {})",
                application_label(presentation, caller),
                escape_controls(unit)
            ));
        }
        return None;
    }
    let mut parts = vec![application_label(presentation, caller)];
    for (ancestor, folded) in collapse_launcher_chain(&record.launched_by) {
        let mut link = launcher_link_name(&ancestor);
        if folded > 0 {
            link.push_str(&format!(" (x{})", folded + 1));
        }
        parts.push(link);
    }
    let mut text = parts.join(" <- ");
    if let Some(gap) = record.launcher_gap.as_ref() {
        text.push_str(&format!(" <- ? ({})", escape_controls(&gap.reason)));
    }
    Some(text)
}

/// The concise one-hop suffix (` (from cron)`, or ` (from unit)` for an
/// init-only parent with a `.service` systemd unit), or `None` when the
/// caller has no named parent and no service unit. Concise shows named
/// links and `.service` units only: a nameless first link (`pid N` in
/// `-v`) and scopes/transient units print no suffix here and stay in
/// `-v` and JSON. Capture already filters init, the user manager and
/// container inits, so any recorded first link is meaningful. One
/// helper so the app-identity lane merges its label here.
pub(crate) fn caller_origin_suffix(
    presentation: &Presentation,
    caller: CallerId,
) -> Option<String> {
    let record = retained_caller(presentation, caller)?;
    if let Some(parent) = record.launched_by.first() {
        let name = parent.label.as_deref().or(parent.exe.as_deref())?;
        return Some(format!(" (from {})", escape_controls(name)));
    }
    if record.launched_by_origin == LauncherOrigin::InitParent
        && let Some(unit) = record.launched_by_unit.as_deref()
        && unit.ends_with(".service")
    {
        return Some(format!(" (from {})", escape_controls(unit)));
    }
    None
}
