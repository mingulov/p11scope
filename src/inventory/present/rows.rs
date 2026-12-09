//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present.rs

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
pub(super) fn retained_caller(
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
pub(super) fn retained_path_label(path: Option<&str>, unknown: &str) -> String {
    let Some(path) = path else {
        return unknown.into();
    };
    let (path, deleted) = path
        .strip_suffix(" (deleted)")
        .map_or((path, ""), |path| (path, " (deleted)"));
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
pub(super) fn retained_full_path_label(path: Option<&str>, unknown: &str) -> String {
    let Some(path) = path else {
        return unknown.into();
    };
    let (path, deleted) = path
        .strip_suffix(" (deleted)")
        .map_or((path, ""), |path| (path, " (deleted)"));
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
pub(super) struct ModuleOriginKey {
    pub(super) pod: Option<String>,
    pub(super) container: Option<String>,
    pub(super) runtime: Option<&'static str>,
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
pub(super) fn module_origin_suffix(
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
pub(super) fn launcher_link_name(ancestor: &LauncherAncestor) -> String {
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

/// One verbose edge line with internal caller/module ids, lifecycle and
/// coverage: the full per-edge detail `-v` promises. Concise groups by
/// provider instead (see `render_concise_edges`).
pub(super) fn render_verbose_edge(out: &mut String, presentation: &Presentation, edge: &EdgeView) {
    use std::fmt::Write as _;
    let caller = retained_caller(presentation, edge.caller);
    let identity = caller.map_or_else(
        || edge.caller.label(),
        |caller| {
            format!(
                "{} pid {} incarnation {}",
                caller.id.label(),
                caller.pid,
                caller.incarnation
            )
        },
    );
    let _ = write!(
        out,
        "application {} [{identity}] -> module {} [{}]: {}",
        application_label(presentation, edge.caller),
        module_display_name(presentation, edge.module),
        edge.module.label(),
        observation_label_at(edge, presentation.ended_ns),
    );
    if let Some(lifecycle) = caller.and_then(caller_lifecycle_label) {
        let _ = write!(out, "; {lifecycle}");
    }
    // Other unknown reasons already accompany the zero-count explanation;
    // positive history still keeps its unknown coverage reason alongside it.
    let show_coverage = match edge.coverage {
        UseCoverage::Counted { .. } => edge.entry_count == 0,
        UseCoverage::WatchedNoUse { .. }
        | UseCoverage::Unknown(UnknownReason::PendingFirstUse | UnknownReason::ScanOnly) => true,
        UseCoverage::Unknown(_) => edge.entry_count > 0,
        UseCoverage::Witnessed { .. } => false,
    };
    if show_coverage {
        // The base label: the observation above already names the
        // pre-watch window, so the edge-qualified label would repeat it.
        // (The edge dump and dashboard coverage items, which show no
        // observation, keep the qualified label.)
        let _ = write!(
            out,
            "; coverage {}",
            escape_controls(&coverage_label_at(&edge.coverage, presentation.ended_ns))
        );
    }
    out.push('\n');
}

/// Concise application edges grouped per provider: one line per module
/// naming the mapped application count and the outcome, without internal
/// caller/module ids (those stay verbose-only). JSON keeps every edge.
/// Reason label for an unidentified image without a path. The
/// EXEC-joined kernel word reads decoded (`dev major:minor`), like the
/// published JSON pair — never the raw word.
pub(super) fn unknown_exe_label(exe: &crate::discovery::caller_registry::UnboundExe) -> String {
    match exe.resolution {
        ExeResolution::PathUnknown => {
            let device = p11scope_manifest::maps::Device::from_kdev(exe.dev);
            format!(
                "unknown executable (dev {}:{}, ino {})",
                device.major, device.minor, exe.ino
            )
        }
        ExeResolution::ExecRecordLost => "executable unknown (exec record lost)".to_string(),
        ExeResolution::NoExecRecord => "executable unknown (no exec record)".to_string(),
        ExeResolution::ExeUnavailable => {
            "executable unknown (exe identity unavailable)".to_string()
        }
        // Unreachable: a resolved image carries a path. Read unknown
        // rather than panic: the path is absent, whatever the label.
        ExeResolution::ProcAlive | ExeResolution::ScanLearned | ExeResolution::SystemIndex => {
            "executable unknown (unresolved)".to_string()
        }
    }
}

/// Where one unidentified executable came from (verbose detail).
pub(super) fn exe_source_label(resolution: ExeResolution) -> &'static str {
    match resolution {
        ExeResolution::ProcAlive => "via live process",
        ExeResolution::ScanLearned => "via scan record",
        ExeResolution::SystemIndex => "via system index",
        ExeResolution::PathUnknown => {
            "no path matched (deleted file, container overlay, or non-system binary)"
        }
        ExeResolution::ExeUnavailable => "the kernel exe read failed",
        ExeResolution::NoExecRecord => "no exec record joined",
        ExeResolution::ExecRecordLost => "lifecycle evidence lost",
    }
}

/// One exe group ready to render: the shared shape behind the
/// pid-slice line and the merged-summary line.
pub(super) struct RankedExeGroup<'a> {
    /// Resolved path when the group keys by path (basename
    /// collision needs it); `None` for unknown groups.
    pub(super) path: Option<&'a str>,
    /// Representative executable (unknown-group label source).
    pub(super) exe: &'a UnboundExe,
    pub(super) calls: u64,
    pub(super) first_ns: u64,
    /// Exact image count (the member-list length on the pid-slice
    /// path, the folded total on the merged path).
    pub(super) images: u64,
    /// Oldest-first pid sample (every member on the pid-slice path,
    /// the five oldest on the merged path).
    pub(super) sample: Vec<&'a UnboundPid>,
    /// Richest identity-candidate list, if any member is ambiguous.
    pub(super) ambiguous: Option<&'a [String]>,
}

/// The concise executable line from ranked groups: busiest five with
/// call counts and oldest pids, the rest counted. `overflow` names
/// the folded past-the-bound counts (merged path only): images
/// with their call bound, or — when refreshes of folded images
/// added calls with no new image — the calls alone; `dropped`
/// counts saturation-dropped images. `None` when there is nothing
/// to name.
pub(super) fn render_ranked_exe_groups(
    mut groups: Vec<RankedExeGroup<'_>>,
    dropped: u64,
    overflow: Option<(u64, u64)>,
) -> Option<String> {
    if groups.is_empty() {
        return None;
    }
    groups.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.first_ns.cmp(&b.first_ns)));
    // Basenames shared by two groups on this line read by full path.
    let mut basenames: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for group in &groups {
        if let Some(path) = group.path {
            let basename = path
                .rsplit('/')
                .find(|part| !part.is_empty())
                .unwrap_or(path);
            *basenames.entry(basename).or_default() += 1;
        }
    }
    let mut parts = Vec::new();
    for group in groups.iter().take(5) {
        let name = match group.path {
            Some(path) => {
                let basename = path
                    .rsplit('/')
                    .find(|part| !part.is_empty())
                    .unwrap_or(path);
                let display = if basenames.get(basename).is_some_and(|count| *count > 1) {
                    path
                } else {
                    basename
                };
                escape_controls(display).into_owned()
            }
            None => unknown_exe_label(group.exe),
        };
        // An ambiguous image keeps its name first; the marker lists
        // the candidates' full paths beside it -- the richest list in
        // the group when members disagree, the first two with the
        // rest counted. Counts never change.
        let name = match group.ambiguous {
            Some(candidates) => {
                let shown: Vec<String> = candidates
                    .iter()
                    .take(2)
                    .map(|candidate| escape_controls(candidate).into_owned())
                    .collect();
                let more = candidates.len().saturating_sub(shown.len());
                if more > 0 {
                    format!("{name} (ambiguous: {} (+{more} more))", shown.join(", "))
                } else {
                    format!("{name} (ambiguous: {})", shown.join(", "))
                }
            }
            None => name,
        };
        let mut members = group.sample.clone();
        members.sort_by(|a, b| {
            a.first_call_ns
                .cmp(&b.first_call_ns)
                .then(a.pid_host.cmp(&b.pid_host))
        });
        let shown: Vec<String> = members
            .iter()
            .take(5)
            .map(|pid| pid.pid_host.to_string())
            .collect();
        let pids_more = group.images.saturating_sub(shown.len() as u64);
        let pids_text = if group.images == 1 {
            format!("host pid {}", shown.join(", "))
        } else if pids_more > 0 {
            format!("host pids {} (+{pids_more} more)", shown.join(", "))
        } else {
            format!("host pids {}", shown.join(", "))
        };
        parts.push(format!(
            "{name} ({} call{}, {pids_text})",
            group.calls,
            if group.calls == 1 { "" } else { "s" },
        ));
    }
    match overflow {
        Some((images, calls)) if images > 0 => {
            parts.push(format!(
                "{images} more image{} past the exe-group bound ({calls} call{})",
                if images == 1 { "" } else { "s" },
                if calls == 1 { "" } else { "s" },
            ));
        }
        // A calls-only overflow: re-witnessed folded images past
        // the re-witness window add calls with no new image. Their
        // calls stay counted with the overflow; name them, never
        // drop them.
        Some((0, calls)) if calls > 0 => {
            parts.push(format!(
                "{calls} more call{} past the exe-group bound (refresh{} of folded images)",
                if calls == 1 { "" } else { "s" },
                if calls == 1 { "" } else { "es" },
            ));
        }
        _ => {}
    }
    let hidden = groups
        .iter()
        .skip(5)
        .fold(0u64, |hidden, group| hidden.saturating_add(group.images));
    let more = hidden.saturating_add(dropped);
    let mut line = format!("unidentified executables: {}", parts.join("; "));
    if more > 0 {
        line.push_str(&format!(" (+{more} more)"));
    }
    Some(line)
}

/// The concise executable line (pid-slice path): unidentified caller
/// images grouped by executable with call counts and pids, busiest
/// group first. Resolved groups read by basename (full path when
/// basenames collide on the line); unknown groups read their reason.
/// Up to five groups and five pids per group; the rest counts.
/// Test-facing (the grouping twins pin it); production renders
/// merged summaries through [`render_merged_exe_groups`].
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn render_unidentified_executables(pids: &[UnboundPid], dropped: u64) -> Option<String> {
    if pids.is_empty() {
        return None;
    }
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum GroupKey<'a> {
        Path(&'a str),
        Unknown(ExeResolution, u64, u64),
    }
    let mut members: std::collections::HashMap<GroupKey<'_>, Vec<&UnboundPid>> =
        std::collections::HashMap::new();
    for pid in pids {
        let key = match (&pid.exe.path, pid.exe.resolution) {
            (Some(path), resolution) if resolution.is_resolved() => GroupKey::Path(path),
            _ => GroupKey::Unknown(pid.exe.resolution, pid.exe.dev, pid.exe.ino),
        };
        members.entry(key).or_default().push(pid);
    }
    let groups: Vec<RankedExeGroup<'_>> = members
        .into_iter()
        .map(|(key, members)| {
            let calls = members
                .iter()
                .fold(0u64, |calls, pid| calls.saturating_add(pid.calls_at_least));
            let first_ns = members
                .iter()
                .map(|pid| pid.first_call_ns)
                .min()
                .unwrap_or(u64::MAX);
            let richest = members
                .iter()
                .copied()
                .filter(|pid| pid.exe.identity_candidates.len() > 1)
                .max_by_key(|pid| pid.exe.identity_candidates.len());
            let (path, exe) = match key {
                GroupKey::Path(path) => (Some(path), &members[0].exe),
                GroupKey::Unknown(..) => (None, &members[0].exe),
            };
            RankedExeGroup {
                path,
                exe,
                calls,
                first_ns,
                images: u64::try_from(members.len()).unwrap_or(u64::MAX),
                sample: members.to_vec(),
                ambiguous: richest.map(|pid| pid.exe.identity_candidates.as_slice()),
            }
        })
        .collect();
    render_ranked_exe_groups(groups, dropped, None)
}

/// The concise executable line (merged-summary path): folded and
/// retained images grouped alike, with the counted overflow past the
/// group bound trailing the busiest groups.
pub(super) fn render_merged_exe_groups(
    groups: &[UnboundExeGroup],
    overflow_images: u64,
    overflow_calls: u64,
    dropped: u64,
) -> Option<String> {
    if groups.is_empty() {
        return None;
    }
    let ranked: Vec<RankedExeGroup<'_>> = groups
        .iter()
        .map(|group| {
            let path = match &group.key {
                UnboundExeGroupKey::Path(path) => Some(path.as_str()),
                UnboundExeGroupKey::Unknown(..) => None,
            };
            RankedExeGroup {
                path,
                exe: &group.exe,
                calls: group.calls,
                first_ns: group.first_ns,
                images: group.images,
                sample: group.sample.iter().collect(),
                ambiguous: group.ambiguous.as_deref(),
            }
        })
        .collect();
    render_ranked_exe_groups(ranked, dropped, Some((overflow_images, overflow_calls)))
}

pub(super) fn render_concise_edges(out: &mut String, presentation: &Presentation) {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    let mut by_module: BTreeMap<ModuleId, Vec<&EdgeView>> = BTreeMap::new();
    for edge in &presentation.edges {
        by_module.entry(edge.module).or_default().push(edge);
    }
    let mut groups: Vec<(ModuleId, Vec<&EdgeView>)> = by_module.into_iter().collect();
    groups.sort_by_key(|(module, _)| module_display_name(presentation, *module));
    for (module, edges) in groups {
        let mut callers: BTreeSet<CallerId> = BTreeSet::new();
        let mut names: BTreeSet<String> = BTreeSet::new();
        for edge in &edges {
            callers.insert(edge.caller);
            let mut name = application_label(presentation, edge.caller);
            if let Some(suffix) = caller_origin_suffix(presentation, edge.caller) {
                name.push_str(&suffix);
            }
            names.insert(name);
        }
        let count = callers.len();
        let noun = if count == 1 {
            "application"
        } else {
            "applications"
        };
        let all_names: Vec<String> = names.into_iter().collect();
        let mut shown: Vec<String> = all_names.iter().take(3).cloned().collect();
        if all_names.len() > 3 {
            shown.push("...".to_string());
        }
        let status = concise_module_status(presentation, module, &edges);
        let _ = writeln!(
            out,
            "{}: mapped by {count} {noun} ({}); {status}",
            module_display_name(presentation, module),
            shown.join(", "),
        );
    }
}

pub(super) fn render_snapshot_inner(
    presentation: &Presentation,
    summary_only: bool,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    use std::fmt::Write as _;
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    let mut out = String::new();
    let budgets = &presentation.budgets;
    let _ = writeln!(
        out,
        "inventory {} ({} pass{}, {} caller{}, {} provider file{}, {} edge{})",
        presentation.scope_label,
        presentation.passes,
        if presentation.passes == 1 { "" } else { "es" },
        presentation.callers.len(),
        if presentation.callers.len() == 1 {
            ""
        } else {
            "s"
        },
        presentation.modules.len(),
        if presentation.modules.len() == 1 {
            ""
        } else {
            "s"
        },
        presentation.edges.len(),
        if presentation.edges.len() == 1 {
            ""
        } else {
            "s"
        },
    );
    // Proven-exited rows retired after they were rendered no longer
    // appear in callers[]; name them so the headline is not read as the
    // capture's lifetime caller count. Rows that carried attributed
    // calls folded into the departed aggregate with their counts; the
    // rest exited without attributed calls.
    let without_calls = budgets
        .callers_retired
        .saturating_sub(budgets.callers_retired_with_calls);
    if without_calls > 0 {
        let _ = writeln!(out, "{without_calls} exited without attributed calls");
    }
    if budgets.callers_retired_with_calls > 0 {
        let _ = writeln!(
            out,
            "{} departed callers folded with {} calls",
            budgets.callers_retired_with_calls, budgets.edges_folded_entries,
        );
    }
    // One coverage format everywhere (profile, inspect, inventory):
    // `coverage: complete`, or `coverage: partial` with the nonzero
    // segments — loss gaps, refusals, provider-info gaps,
    // pending aggregates, suppressed-but-unretained. Zero counts
    // stay out; the gaps block below names the reasons. Never
    // `complete` while the JSON `provider_observations.gaps` hold
    // counts, and never while settled aggregates await disclosure:
    // known-but-undisclosed loss is partial without publishing a
    // mutable gap identity.
    let gaps = loss_gap_count(&presentation.gaps);
    let provider_gaps = provider_gap_total(presentation);
    let pending = presentation.pending_aggregate_loss;
    if gaps == 0
        && budgets.refusals() == 0
        && presentation.gaps_suppressed == 0
        && provider_gaps == 0
        && pending == 0
    {
        let _ = writeln!(out, "coverage: complete");
    } else {
        let mut segments = Vec::new();
        if gaps > 0 {
            segments.push(format!("{gaps} gap{}", if gaps == 1 { "" } else { "s" }));
        }
        if budgets.refusals() > 0 {
            segments.push(format!("{} refused", budgets.refusals()));
        }
        if provider_gaps > 0 {
            segments.push(format!("provider info: {provider_gaps} refused"));
        }
        if pending > 0 {
            segments.push(format!(
                "{pending} pending aggregate{}",
                if pending == 1 { "" } else { "s" }
            ));
        }
        if presentation.gaps_suppressed > 0 {
            segments.push(format!("{} more not shown", presentation.gaps_suppressed));
        }
        let _ = writeln!(out, "coverage: partial - {}", segments.join(", "));
    }
    // The edge list below never carries module-level use no caller could
    // claim: short-lived callers exit before their witness rows bind, so
    // their folded entries would hide behind an innocent edge count. The
    // summary names the unattributed totals in plain words, reusing the
    // module line's gate (unidentified rows with a positive lower bound);
    // rows bound to an identified caller are attributed, never counted
    // here. JSON keeps the per-module record either way.
    {
        let mut rows: u64 = 0;
        let mut entries: u64 = 0;
        for module in &presentation.modules {
            if let Some(unbound) = &module.unbound_use {
                let unidentified = unbound.reasons.keys().any(|code| *code != NO_MAPPING_EDGE);
                if unidentified {
                    rows = rows.saturating_add(unbound.rows);
                    entries = entries.saturating_add(unbound.entries);
                }
            }
        }
        if entries > 0 {
            // When distinct caller images are known, name them with the
            // same numbers and nouns as the unidentified-callers line
            // below (calls, caller processes); otherwise name the
            // witness rows (no second line to match, JSON keeps both).
            if presentation.unbound_images > 0 {
                let images = presentation.unbound_images;
                let _ = writeln!(
                    out,
                    "unattributed use: at least {} call{} from {} caller process{} never bound to a caller",
                    entries,
                    if entries == 1 { "" } else { "s" },
                    images,
                    if images == 1 { "" } else { "es" }
                );
            } else {
                let _ = writeln!(
                    out,
                    "unattributed use: at least {} call{} in {} witness row{} never bound to a caller",
                    entries,
                    if entries == 1 { "" } else { "s" },
                    rows,
                    if rows == 1 { "" } else { "s" }
                );
            }
        }
        // Slice 1: distinct unidentified caller images, run-wide. M
        // is informative even when N is 0 (callers touched the
        // provider but no call volume folded), so the gate is M
        // alone. Exactly the folded lower bound: nothing else sums
        // into N.
        if presentation.unbound_images > 0 {
            // Part C: up to five historical host pids after the
            // clause, always with the historical qualifier; the rest
            // (unshown collected plus saturation-dropped) count as
            // more. The registry carries the global oldest five
            // (taken before the group-bound drain), so this names
            // the true oldest even past the bound — the kept
            // groups' union alone would miss drained older pids.
            let oldest: &[UnboundPid] = &presentation.unbound_oldest_pids;
            let pids = if oldest.is_empty() {
                String::new()
            } else {
                let shown: Vec<String> = oldest
                    .iter()
                    .take(5)
                    .map(|pid| pid.pid_host.to_string())
                    .collect();
                let more = presentation
                    .unbound_images
                    .saturating_sub(shown.len() as u64)
                    .saturating_add(presentation.unbound_pids_dropped);
                if more > 0 {
                    format!(
                        "; host pids {} (+{more} more; not running now or never scanned)",
                        shown.join(", ")
                    )
                } else {
                    format!(
                        "; host pids {} (not running now or never scanned)",
                        shown.join(", ")
                    )
                }
            };
            let _ = writeln!(
                out,
                "unidentified callers: at least {} call{} from {} caller process{} not fully identified (exited or never scanned){}{}",
                entries,
                if entries == 1 { "" } else { "s" },
                presentation.unbound_images,
                if presentation.unbound_images == 1 {
                    ""
                } else {
                    "es"
                },
                pids,
                if presentation.unbound_images_saturated {
                    "; image bound reached, more callers possible"
                } else {
                    ""
                }
            );
            // The same images grouped by executable with call counts.
            if let Some(line) = render_merged_exe_groups(
                &presentation.unbound_exe_groups,
                presentation.unbound_fold_overflow_images,
                presentation.unbound_fold_overflow_calls,
                presentation.unbound_pids_dropped,
            ) {
                let _ = writeln!(out, "{line}");
            }
        }
        // Slice 1, issue 9: caller images that never got an identity
        // are missing from M above; name the strain beside it.
        if presentation.identity_unavailable_refused > 0 {
            let _ = writeln!(
                out,
                "identity unavailable: no caller identity for {} process image{}{}",
                presentation.identity_unavailable_refused,
                if presentation.identity_unavailable_refused == 1 {
                    ""
                } else {
                    "s"
                },
                if presentation.identity_budget_exhausted {
                    " (ticket budget spent)"
                } else {
                    ""
                }
            );
        }
    }
    // Key-operation summary: revision, status, row counts and
    // per-category terminal counts from the shared projection.
    // Counts and the fixed category/unit/status vocabulary only —
    // never object handles, labels, metadata or instances.
    {
        use crate::key_operation_projection::ObsStatus;
        let observations = &presentation.object_observations;
        if observations.status == ObsStatus::Unavailable {
            // No journal producer is linked (the default without
            // --key-operations, or a build without the journal object):
            // say plainly that per-key tracking is off (OD33/R-50).
            // Other reasons name the cause in plain words, with the
            // machine reason beside it in verbose text (JSON keeps it).
            if observations.reason == "journal_unavailable" {
                // A refused semantic subset names its rerun remedy first;
                // a refused journal start leaves a "key operations
                // unavailable" scope gap: --key-operations was requested
                // but per-key tracking never started. Name the request and
                // the cause; a request without --manifest never attempts
                // a start (no gap exists), so it names the missing flag
                // instead of reading "off"; without that gap tracking is
                // simply off.
                if let Some(line) = key_operations_manifest_line(presentation) {
                    let _ = writeln!(out, "{line}");
                } else if let Some(cause) = key_operations_refusal_cause(presentation) {
                    let _ = writeln!(
                        out,
                        "key operations: requested, but per-key tracking did not start ({cause})"
                    );
                } else if presentation.key_operations_requested && !presentation.manifests_present {
                    let _ = writeln!(
                        out,
                        "key operations: requested, but per-key tracking needs --manifest"
                    );
                } else if verbose {
                    let _ = writeln!(
                        out,
                        "key operations: not reported (per-key tracking is off; \
                         reason: journal_unavailable)"
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "key operations: not reported (per-key tracking is off)"
                    );
                }
            } else {
                let plain = key_observation_plain_reason(observations.reason);
                if verbose && plain != observations.reason {
                    let _ = writeln!(
                        out,
                        "key operations: not available - {plain} (reason: {})",
                        observations.reason
                    );
                } else {
                    let _ = writeln!(out, "key operations: not available - {plain}");
                }
            }
        } else {
            // Readable block: one header line plus one indented line per
            // provider and category, then the unknown, unattributed and
            // unknown-type lines. Same counts and vocabulary as the old
            // one-line enumeration, only laid out; JSON is unchanged.
            let groups = key_provider_groups(presentation, observations);
            let unknown = unknown_keys_tallies(observations);
            let sessions = observations.sessions.len();
            let keys = observations.objects.len();
            let providers = groups.len();
            let _ = writeln!(
                out,
                "key operations: {keys} key{} on {providers} provider{}; rev {} {}; {sessions} session{}",
                if keys == 1 { "" } else { "s" },
                if providers == 1 { "" } else { "s" },
                observations.revision,
                observations.status.label(),
                if sessions == 1 { "" } else { "s" },
            );
            // A non-`none` reason reads on its own line so the header
            // stays short, with the machine reason beside it in verbose
            // text (JSON keeps it).
            if observations.reason != "none" {
                // v0.7.0 issue 2: the reason must match the rows. A
                // partial `authority_lost` section whose rows continue
                // never reads "stopped" — it names the loss while the
                // exact rows beside it continue. With no rows at all
                // (counts only) the stopped wording stays accurate.
                let rows_continue = !observations.key_operations.is_empty()
                    || !observations.unknown_key_operations.is_empty();
                let plain = if observations.reason == "authority_lost" && rows_continue {
                    "per-key tracking lost some calls; exact rows continue"
                } else if observations.reason == "live_joint_feed_absent" && !rows_continue {
                    // Retained counts without key rows: no rows to
                    // continue, so the note names plain counts.
                    "live per-key tracking unavailable; plain counts only"
                } else {
                    key_observation_plain_reason(observations.reason)
                };
                if verbose && plain != observations.reason {
                    let _ = writeln!(out, "  {plain} (reason: {})", observations.reason);
                } else {
                    let _ = writeln!(out, "  {plain}");
                }
            }
            // Without --key-sizes, -v names the missing sizes once
            // per run (families, creation and token-reported sizes
            // still show).
            if verbose
                && !presentation.key_sizes_requested
                && (!observations.key_operations.is_empty()
                    || !observations.unknown_key_operations.is_empty())
            {
                let _ = writeln!(
                    out,
                    "  sizes from operation lengths need --key-sizes (families, creation and token-reported sizes still shown)"
                );
            }
            let any_tallies =
                groups.iter().any(|group| !group.tallies.is_empty()) || !unknown.is_empty();
            if !any_tallies {
                let _ = writeln!(out, "  no key operations observed");
            }
            for group in &groups {
                // The group's sorted instance labels stay verbose-only;
                // concise names the provider, never internal ids.
                // Instance labels are projection strings: escaped like
                // every other snapshot field.
                let suffix = if verbose {
                    let labels: Vec<String> = group
                        .instances
                        .iter()
                        .map(|label| escape_controls(label).into_owned())
                        .collect();
                    format!(" ({})", labels.join(", "))
                } else {
                    String::new()
                };
                for tally in &group.tallies {
                    let segment = match group.notes.get(tally.category) {
                        Some(note) => format!("{}{}", key_tally_segment(tally), note),
                        None => key_tally_segment(tally),
                    };
                    let _ = writeln!(
                        out,
                        "{}",
                        key_detail_line(&group.name, &segment, &suffix, !group.unidentified)
                    );
                }
            }
            for (tally, reasons) in &unknown {
                let suffix = if verbose {
                    format!(" ({})", reasons.join(", "))
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "{}",
                    key_detail_line("unknown keys", &key_tally_segment(tally), &suffix, false)
                );
            }
            // Verbose per-row inference detail (non-blank rows,
            // primary and secondary alike), bounded with a counted
            // overflow line.
            if verbose {
                let mut shown = 0usize;
                let mut hidden = 0usize;
                for row in &observations.key_operations {
                    let Some(line) = inferred_row_detail(row) else {
                        continue;
                    };
                    if shown < KEY_DETAIL_ROWS_SHOWN {
                        let _ = writeln!(out, "{line}");
                        shown += 1;
                    } else {
                        hidden += 1;
                    }
                }
                if hidden == 1 {
                    let _ = writeln!(out, "  and 1 more key row (not shown)");
                } else if hidden > 1 {
                    let _ = writeln!(out, "  and {hidden} more key rows (not shown)");
                }
                // Verbose per-row unknown-mechanism detail (rows
                // carrying by-number counts), bounded with a counted
                // overflow line.
                let mut unknown_shown = 0usize;
                let mut unknown_hidden = 0usize;
                for row in &observations.unknown_key_operations {
                    let Some(line) = unknown_row_detail(row) else {
                        continue;
                    };
                    if unknown_shown < KEY_DETAIL_ROWS_SHOWN {
                        let _ = writeln!(out, "{line}");
                        unknown_shown += 1;
                    } else {
                        unknown_hidden += 1;
                    }
                }
                if unknown_hidden == 1 {
                    let _ = writeln!(out, "  and 1 more unknown key row (not shown)");
                } else if unknown_hidden > 1 {
                    let _ = writeln!(
                        out,
                        "  and {unknown_hidden} more unknown key rows (not shown)"
                    );
                }
            }
            // F16 (7.05 PQC): the PQC spotlight names proved uses per
            // parameter set on its own line; concise shows completions,
            // `-v` adds failed/active. Absent without PQC rows, so
            // older snapshots (and their pins) never see it. It precedes
            // the not-attributed and unknown-type lines.
            let pqc = pqc_key_breakdown(observations);
            if !pqc.is_empty() {
                let segments: Vec<String> = pqc
                    .iter()
                    .map(|segment| {
                        if verbose {
                            let failed_noun = if segment.failed == 1 {
                                "returned an error"
                            } else {
                                "returned errors"
                            };
                            format!(
                                "{} {}: {} completed, {} {}, {} active",
                                segment.display,
                                segment.category,
                                segment.completed,
                                segment.failed,
                                failed_noun,
                                segment.active
                            )
                        } else {
                            format!(
                                "{} {}: {}",
                                segment.display, segment.category, segment.completed
                            )
                        }
                    })
                    .collect();
                let _ = writeln!(out, "  pqc keys: {}", segments.join(", "));
            }
            // Not-attributed counters sit beside the exact rows, one
            // line per finite reason: counts only, never a guessed key.
            for row in &observations.unattributed {
                let _ = writeln!(out, "  not attributed: {} {}", row.reason, row.count);
            }
            // First-observed keys with unestablished type keep their
            // rows under the `unknown` metadata label (DEMO-4): say
            // so beside the tallies, counts only, never a guessed
            // label. Rows whose frozen evidence established a key
            // type without a combined label count separately as
            // size-unestablished: the same established-type truth the
            // per-row detail uses, never a merged never-established
            // count.
            let unknown_type_rows = observations
                .key_operations
                .iter()
                .filter(|row| !has_established_type(row))
                .count();
            if unknown_type_rows > 0 {
                let _ = writeln!(
                    out,
                    "  type unknown (not established while observed) ({unknown_type_rows} key row{})",
                    if unknown_type_rows == 1 { "" } else { "s" }
                );
            }
            let type_only_rows = observations
                .key_operations
                .iter()
                .filter(|row| !has_established_combined(row) && has_established_type(row))
                .count();
            if type_only_rows > 0 {
                let _ = writeln!(
                    out,
                    "  size unknown (key type established while observed) ({type_only_rows} key row{})",
                    if type_only_rows == 1 { "" } else { "s" }
                );
            }
            // Controller KEYMETA-T1 rulings 2026-11-16, ruling 2:
            // objects created from templates beyond eight slots name
            // the truncation here (verbose only; concise stays quiet)
            // with the same reason string the unseen fields carry in
            // JSON. Counts only — never object detail in text.
            let truncated_objects = observations
                .objects
                .iter()
                .filter(|row| row.creation_truncated)
                .count();
            if verbose && truncated_objects > 0 {
                let _ = writeln!(
                    out,
                    "  {} ({} object{})",
                    crate::key_operation_projection::TRUNCATED_TEMPLATE_REASON,
                    truncated_objects,
                    if truncated_objects == 1 { "" } else { "s" },
                );
            }
            // Fix round 3, ruling 1: Edwards/Montgomery objects whose
            // curve is mismatched or unestablished name the curve
            // reason here (verbose only) with the same string the
            // curve field carries in JSON. Counts only.
            let unusable_curve_objects = observations
                .objects
                .iter()
                .filter(|row| {
                    row.established.ec_params.reason
                        == Some(crate::key_operation_projection::CURVE_UNUSABLE_REASON)
                })
                .count();
            if verbose && unusable_curve_objects > 0 {
                let _ = writeln!(
                    out,
                    "  {} ({} object{})",
                    crate::key_operation_projection::CURVE_UNUSABLE_REASON,
                    unusable_curve_objects,
                    if unusable_curve_objects == 1 { "" } else { "s" },
                );
            }
            // Fix round 4: objects with a partly-read creation
            // template name the partly-read reason here (verbose
            // only) with the same string the unseen fields carry in
            // JSON. Counts only.
            let partly_read_objects = observations
                .objects
                .iter()
                .filter(|row| {
                    [&row.requested, &row.established].iter().any(|block| {
                        [
                            &block.class,
                            &block.key_type,
                            &block.token,
                            &block.value_len,
                            &block.modulus_bits,
                            &block.ec_params,
                            &block.parameter_set,
                        ]
                        .iter()
                        .any(|field| {
                            field.reason
                                == Some(
                                    crate::key_operation_projection::PARTLY_READ_TEMPLATE_REASON,
                                )
                        })
                    })
                })
                .count();
            if verbose && partly_read_objects > 0 {
                let _ = writeln!(
                    out,
                    "  {} ({} object{})",
                    crate::key_operation_projection::PARTLY_READ_TEMPLATE_REASON,
                    partly_read_objects,
                    if partly_read_objects == 1 { "" } else { "s" },
                );
            }
        }
    }
    // Task 7 (§17.5): one concise provider line per module with
    // completed `C_GetInfo` facts, verbose-only per-slot token and
    // per-mechanism limit lines — or one `requested, but none
    // observed` line when the run asked but saw nothing. Absent
    // without Task 7 content or a request, and never in the quiet
    // head.
    if !summary_only {
        render_provider_info_lines(&mut out, presentation, verbose);
    }
    {
        let layers = forwarding_entry_layers(presentation);
        if !layers.is_empty() {
            let parts: Vec<String> = layers
                .iter()
                .map(|(path, entries)| {
                    format!(
                        "{} recorded {} forwarding-layer {}",
                        escape_controls(path),
                        entries,
                        if *entries == 1 { "entry" } else { "entries" }
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "Forwarding-layer entries counted separately (not independent calls): {}. \
                 Provider edges, plus the layer edges of callers that entered no watched provider, are the logical totals; \
                 entries a layer answered itself appear only here, \
                 and a layer entry that reaches several providers counts at each.",
                parts.join("; ")
            );
        }
    }
    if let Some(hint) = forwarding_suggestion(presentation) {
        let _ = writeln!(out, "{hint}");
    }
    // Verbose keeps one line per edge with internal ids; concise and
    // quiet group per provider (see `render_concise_edges`) with one
    // folded line per departed module beside the live groups. Concise
    // adds one scope line per labeled caller when the cgroup metadata
    // opt-in is on; quiet stays a bare summary.
    if verbose {
        for edge in &presentation.edges {
            render_verbose_edge(&mut out, presentation, edge);
        }
    } else {
        render_concise_edges(&mut out, presentation);
        render_concise_departed(&mut out, presentation);
        if verbosity == crate::cli::TextVerbosity::Concise {
            render_concise_caller_scope_lines(&mut out, presentation);
        }
    }
    // The absence block speaks only for a truly empty view: folded
    // modules above already name their associations, and replaced
    // files keep their named gaps in the gaps block below (the same
    // split the live-edges view uses).
    let any_departed = presentation
        .modules
        .iter()
        .any(|module| module.departed_use.is_some());
    if presentation.edges.is_empty() && !any_departed {
        // An empty view with replaced files names the loss instead of
        // the bare absence line: one not-counted notice per distinct
        // (program, file) pair with restart advice. Text only; JSON
        // keeps the gap rows verbatim.
        let replaced = replaced_file_notices(presentation);
        if replaced.is_empty() {
            let _ = writeln!(
                out,
                "No application/module associations observed; this does not prove that no PKCS#11 activity occurred."
            );
        } else {
            let programs: std::collections::BTreeSet<&str> = replaced
                .iter()
                .map(|(program, _)| program.as_str())
                .collect();
            let count = programs.len();
            let _ = writeln!(
                out,
                "No counted associations; {count} {} {} files replaced on disk (below).",
                if count == 1 { "program" } else { "programs" },
                if count == 1 { "runs" } else { "run" }
            );
            for (program, file) in replaced.iter().take(REPLACED_NOTICES_SHOWN) {
                let _ = writeln!(
                    out,
                    "not counted: {program} runs {}, a file replaced on disk while it runs; restart it to count its calls",
                    escape_controls(file)
                );
            }
            let rest = replaced.len().saturating_sub(REPLACED_NOTICES_SHOWN);
            if rest == 1 {
                let _ = writeln!(out, "  and 1 more replaced file (--json has every item)");
            } else if rest > 1 {
                let _ = writeln!(
                    out,
                    "  and {rest} more replaced files (--json has every item)"
                );
            }
        }
    }
    render_excluded_lines(
        &mut out,
        &presentation.excluded_modules,
        &presentation.unmatched_excludes,
        &presentation.unmatched_forwarding,
        &presentation.unmatched_modules,
    );
    if summary_only {
        return out;
    }
    if verbosity == crate::cli::TextVerbosity::Concise {
        render_limits_line(&mut out, budgets, &presentation.edges);
        for line in concise_gap_summary_block(&presentation.gaps, &presentation.modules) {
            let _ = writeln!(out, "{line}");
        }
        if let Some(line) = concise_short_lived_pointer(&presentation.gaps) {
            let _ = writeln!(out, "{line}");
        }
        if let Some(line) = concise_deferred_pointer(&presentation.gaps) {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(out, "{}", crate::cli::VERBOSE_HINT);
        return out;
    }
    let _ = writeln!(
        out,
        "Details: retained paths, identities, states and coverage follow."
    );
    let _ = writeln!(
        out,
        "budgets: callers {}/{} refused {} retired {} with_calls {} late {} | modules {}/{} refused {} | edges {}/{} refused {} folded {} entries {} | endpoints {}/{} refused {} | counters observed {} saturated {} | semantic_state {} held {}/{} unknown {} refused {} | retained_history {}/{} suppressed {} | inventory_endpoints {}/{} refused {} | inventory_attach_modules {}/{} refused {} | native_departed pair_rows {} pair_base {} pair_overflow {} exec_overflow {} | departed_use mech_overflow {} identities_dropped {} | {}",
        budgets.callers_occupied,
        budgets.callers_limit,
        budgets.callers_refused,
        budgets.callers_retired,
        budgets.callers_retired_with_calls,
        budgets.callers_late_refused,
        budgets.modules_occupied,
        budgets.modules_limit,
        budgets.modules_refused,
        budgets.edges_occupied,
        budgets.edges_limit,
        budgets.edges_refused,
        budgets.edges_folded,
        budgets.edges_folded_entries,
        budgets.endpoints_occupied,
        budgets.endpoints_limit,
        budgets.endpoints_refused,
        budgets.counters_observed,
        budgets.counters_saturated,
        semantic_status(budgets),
        budgets.semantic_occupied,
        budgets.semantic_limit,
        budgets.semantic_unknown_edges,
        budgets.semantic_refused,
        budgets.retained,
        budgets.retained_limit,
        budgets.retained_suppressed,
        budgets.inventory_endpoints_occupied,
        budgets.inventory_endpoints_limit,
        budgets.inventory_endpoints_refused,
        budgets.inventory_modules_occupied,
        budgets.inventory_modules_limit,
        budgets.inventory_modules_refused,
        budgets.native_pair_dropped_rows,
        budgets.native_pair_dropped_base,
        budgets.native_pair_prune_overflow,
        budgets.native_exec_prune_overflow,
        budgets.departed_mech_overflow,
        budgets.departed_identities_dropped,
        semantic_resource_line(&budgets.instance_semantic_resources),
    );
    if presentation.caller_metadata.summary.enabled {
        let summary = presentation.caller_metadata.summary;
        let _ = writeln!(
            out,
            "caller context: {} sampled / {} pending / {} unknown / {} stale / {} historical",
            summary.sampled, summary.pending, summary.unknown, summary.stale, summary.historical
        );
    }
    for caller in &presentation.callers {
        let exe = caller
            .exe
            .as_ref()
            .and_then(|exe| exe.path.as_deref())
            .unwrap_or("?");
        let metadata = presentation.caller_metadata.metadata(caller.id);
        let mut caller_line = format!(
            "caller {} pid {} incarnation {} {} ({})",
            caller.id.label(),
            caller.pid,
            caller.incarnation,
            caller.lifecycle.label(),
            escape_controls(exe)
        );
        if let Some(label) = metadata
            .as_ref()
            .and_then(|m| crate::caller_metadata::presentation::concise_scope_label(m, true))
        {
            caller_line.push_str(", ");
            caller_line.push_str(&label);
        }
        // This detail block is verbose-only by position (concise and
        // quiet return above), so the source rides `-v` text only.
        if let Some(hint) = caller.app_hint.as_ref() {
            caller_line.push_str(&format!(
                ", app hint \"{}\" via {}",
                escape_controls(&hint.value),
                hint.source.label()
            ));
        }
        let _ = writeln!(out, "{caller_line}");
        if let Some(chain) = launcher_chain_text(presentation, caller.id) {
            let _ = writeln!(out, "  {chain}");
        }
        if let Some(metadata) = metadata {
            let _ = writeln!(
                out,
                "  {}",
                crate::caller_metadata::consumer::detail(metadata, presentation.ended_ns)
            );
        }
    }
    for module in &presentation.modules {
        let path = module.paths.first().map(String::as_str).unwrap_or("?");
        let history = if module.admission_history.is_empty() {
            String::new()
        } else {
            format!(
                " admission history {}",
                admission_history_label_at(&module.admission_history, presentation.ended_ns)
            )
        };
        let _ = writeln!(
            out,
            "module {} {} {} ({}){history}",
            module.id.label(),
            escape_controls(path),
            module.lifecycle.label(),
            module.admission.label()
        );
        // A refused module names its admission reason in plain words, on its
        // own detail line. Admitted modules carry no such line; unresolved
        // admission is pending evidence, not a refusal.
        if module.admission == AdmissionState::Refused && !module.admission_reasons.is_empty() {
            let _ = writeln!(
                out,
                "  admission: {}",
                escape_controls(&module.admission_reasons[0])
            );
            let more = module.admission_reasons.len() - 1;
            if more > 0 {
                let _ = writeln!(out, "  (+{more} more admission reasons)");
            }
        }
        // A module with unidentified use names its folded lower bound in
        // plain words, on its own detail line: every decided-unbound row
        // counts once with the entries it held at drop. Rows bound to an
        // identified caller (`no_mapping_edge`) are not unidentified use,
        // and a zero lower bound carries no information, so neither prints
        // the line; JSON keeps the full record either way.
        if let Some(unbound) = &module.unbound_use {
            let unidentified = unbound.reasons.keys().any(|code| *code != NO_MAPPING_EDGE);
            if unidentified && unbound.entries > 0 {
                let _ = writeln!(
                    out,
                    "  unidentified use: at least {} entries observed ({} caller image{})",
                    unbound.entries,
                    unbound.rows,
                    if unbound.rows == 1 { "" } else { "s" }
                );
                // Part C: every collected host pid with its first-call
                // time, oldest first. Historical host numbers, never
                // re-read through `/proc`, hence always qualified.
                let pids = unbound.pids_sorted();
                if !pids.is_empty() {
                    let list = pids
                        .iter()
                        .map(|pid| {
                            format!(
                                "{} (first call {} ago)",
                                pid.pid_host,
                                crate::render::fmt_ns(Some(
                                    presentation.ended_ns.saturating_sub(pid.first_call_ns)
                                ))
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    if unbound.pids_dropped > 0 {
                        let _ = writeln!(
                            out,
                            "    host pids: {list} (+{} more; not running now or never scanned)",
                            unbound.pids_dropped
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "    host pids: {list} (not running now or never scanned)"
                        );
                    }
                    // Every collected executable with its pid,
                    // dev:ino, resolution source, and first-call
                    // time, oldest first.
                    let exes = pids
                        .iter()
                        .map(|pid| {
                            let name = match &pid.exe.path {
                                Some(path) => escape_controls(path).into_owned(),
                                None => unknown_exe_label(&pid.exe),
                            };
                            let device = p11scope_manifest::maps::Device::from_kdev(pid.exe.dev);
                            // Verbose lists every candidate: the shown
                            // path plus each other spelling that
                            // verified to the same pair.
                            let ambiguity = if pid.exe.identity_ambiguous() {
                                let shown = pid.exe.path.as_deref().unwrap_or_default();
                                let others: Vec<String> = pid
                                    .exe
                                    .identity_candidates
                                    .iter()
                                    .filter(|candidate| candidate.as_str() != shown)
                                    .map(|candidate| escape_controls(candidate).into_owned())
                                    .collect();
                                format!(
                                    "; ambiguous: same identity as {} other file{}: {}",
                                    others.len(),
                                    if others.len() == 1 { "" } else { "s" },
                                    others.join(", "),
                                )
                            } else {
                                String::new()
                            };
                            format!(
                                "{} host pid {} (first call {} ago; dev {}:{} ino {}; {}{})",
                                name,
                                pid.pid_host,
                                crate::render::fmt_ns(Some(
                                    presentation.ended_ns.saturating_sub(pid.first_call_ns)
                                )),
                                device.major,
                                device.minor,
                                pid.exe.ino,
                                exe_source_label(pid.exe.resolution),
                                ambiguity,
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    if unbound.pids_dropped > 0 {
                        let _ = writeln!(
                            out,
                            "    unidentified executables: {exes} (+{} more)",
                            unbound.pids_dropped
                        );
                    } else {
                        let _ = writeln!(out, "    unidentified executables: {exes}");
                    }
                }
            }
        }
        // A module with folded departed callers names the aggregate
        // in plain words: every folded edge and entry counts once.
        // Identities past the bound stay counted, never named; JSON
        // keeps the full record either way.
        if let Some(departed) = &module.departed_use {
            let mut tail = String::new();
            if departed.identities_dropped > 0 {
                tail.push_str(&format!(
                    " (+{} identities past the bound)",
                    departed.identities_dropped
                ));
            }
            if departed.folded_instances_dropped > 0 {
                tail.push_str(&format!(
                    " (+{} instances past the bound)",
                    departed.folded_instances_dropped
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
                "  departed use: {} caller{} folded with {} entr{} ({} edge{}){tail}",
                departed.callers,
                if departed.callers == 1 { "" } else { "s" },
                departed.entries,
                if departed.entries == 1 { "y" } else { "ies" },
                departed.edges,
                if departed.edges == 1 { "" } else { "s" },
            );
        }
        // A module with observed `C_Initialize` evidence names its
        // init verdict on its own detail line. Quiet modules print
        // nothing here; JSON keeps the per-module record either way.
        if module.init.calls > 0 {
            let _ = writeln!(
                out,
                "  init: {} ({} call{})",
                module.init.detail,
                module.init.calls,
                if module.init.calls == 1 { "" } else { "s" }
            );
        }
    }
    for edge in &presentation.edges {
        // "Active now" keeps the historical observation-window meaning:
        // snapshots capture with (ended_ns, ended_ns - started_ns), so
        // recent-or-in-flight activity IS the historical active flag.
        // The dashboard's trailing window is a different view over the
        // same model, not a second computation.
        let active = matches!(
            edge.activity,
            Activity::RecentlyObserved | Activity::InFlight
        );
        let _ = writeln!(
            out,
            "edge {} -> {} mapping {} entries {} ({}{}) presence {} capture {} activity {} semantics {} coverage {}",
            edge.caller.label(),
            edge.module.label(),
            edge.mapping.label(),
            edge.entry_count,
            edge.entry_observation,
            if active { ", active" } else { "" },
            edge.presence.label(),
            edge.capture.label(),
            edge.activity.label(),
            snapshot_semantics_at(edge, presentation.ended_ns),
            escape_controls(&coverage_label_for_edge_at(edge, presentation.ended_ns)),
        );
        for child in presentation.semantic_children(edge.caller, edge.module) {
            let instance = child.instance;
            let child = child.semantic;
            let _ = writeln!(
                out,
                "  instance {} {} api_returns={}{} historical_only_returns={} semantics {} coverage lossy={} reasons=[{}]",
                child.instance.label(),
                instance.state.label(),
                child
                    .api_returns
                    .map_or_else(|| "unknown".into(), |n| n.to_string()),
                if child.saturated { " (saturated)" } else { "" },
                child.historical_only_returns,
                snapshot_semantics_view_at(&child.semantics, presentation.ended_ns),
                child.lossy,
                child.reasons.join(","),
            );
        }
    }
    // Folded noise families render as one named counted line per
    // subject with the summed repeats: a slow host files one ceiling
    // trip per pass per caller, and the operator needs the total, not
    // ninety lines. The shared fold lands each line where its first
    // row stood, so order is preserved; JSON keeps every record.
    // (Budget rows never fold.)
    let folded = fold_ceiling_for_text(&presentation.gaps);
    // Every row renders on its own line below; no size wording
    // remains to fold.
    for gap in &folded {
        // Subjects and reasons carry target-controlled strings (paths,
        // error text): escaped like every other snapshot field (DR-11).
        // Known machine subjects/reasons render in plain words with the
        // machine token beside them (JSON keeps the stored strings).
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
        // The re-arm gap merges every continuation into one row: show
        // its count in text, so a long run cannot hide hundreds of
        // interruptions behind one line. The retained-S1 claim gaps
        // merge per caller and cause, so their repeats stand for lost
        // calls; capture-wide void rows repeat for that many voids. (JSON
        // carries `repeats` for every row.)
        let merged_rearms =
            gap.subject == crate::inventory_semantics::RUNNING_REARM_SUBJECT && gap.repeats > 1;
        let merged_retained_s1 = gap.subject == JOINT_RETAINED_S1_SUBJECT
            && (gap.reason.strip_prefix("joint_void_").is_some()
                || gap.reason.strip_prefix("joint_unretained_").is_some()
                || gap.reason.strip_prefix("joint_unclaimable_").is_some())
            && gap.repeats > 1;
        // A folded noise row counts its whole family once, at its
        // first row; a lone folded row renders bare, like any other
        // single row. The shared fold above already summed each
        // family, so every row here renders exactly once.
        let folded_family = gap.budget.is_none() && gap.reason == SCAN_BUDGET_EXHAUSTED_REASON;
        let repeats = gap.repeats;
        let merged_folded = folded_family && repeats > 1;
        match gap.budget {
            Some(refusal) => {
                let _ = writeln!(
                    out,
                    "gap [{subject}] {reason} (budget {}: limit {}, requested {})",
                    refusal.resource, refusal.limit, refusal.requested,
                );
            }
            None if merged_rearms || merged_retained_s1 || merged_folded => {
                let _ = writeln!(out, "gap [{subject}] {reason} ({} times)", repeats);
            }
            None => {
                let _ = writeln!(out, "gap [{subject}] {reason}");
            }
        }
    }
    if presentation.gaps_suppressed > 0 {
        let _ = writeln!(out, "more gaps not shown: {}", presentation.gaps_suppressed);
    }
    // Typed non-loss rows: listed for the record, never counted in the
    // coverage line.
    for note in &presentation.notes {
        let _ = writeln!(
            out,
            "note [{}] {} (no data lost)",
            escape_controls(&note.subject),
            escape_controls(&note.reason),
        );
    }
    if presentation.notes_suppressed > 0 {
        let _ = writeln!(
            out,
            "more notes not shown: {}",
            presentation.notes_suppressed
        );
    }
    out
}
