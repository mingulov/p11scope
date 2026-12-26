//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present/rows.rs

use super::*;

/// One verbose edge line with internal caller/module ids, lifecycle and
/// coverage: the full per-edge detail `-v` promises. Concise groups by
/// provider instead (see `render_concise_edges`).
pub(in crate::inventory_present) fn render_verbose_edge(
    out: &mut String,
    presentation: &Presentation,
    edge: &EdgeView,
) {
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
            escape_controls(&coverage_label_at(
                &edge.coverage,
                edge.counted_until_ns,
                presentation.ended_ns
            ))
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
pub(in crate::inventory_present) fn unknown_exe_label(
    exe: &crate::discovery::caller_registry::UnboundExe,
) -> String {
    match exe.resolution {
        ExeResolution::PathUnknown => {
            let device = exe.id.device();
            format!(
                "unknown executable (dev {}:{}, ino {})",
                device.major,
                device.minor,
                exe.id.ino()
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
pub(in crate::inventory_present) fn exe_source_label(resolution: ExeResolution) -> &'static str {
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
pub(in crate::inventory_present) struct RankedExeGroup<'a> {
    /// Resolved path when the group keys by path (basename
    /// collision needs it); `None` for unknown groups.
    pub(in crate::inventory_present) path: Option<&'a str>,
    /// Representative executable (unknown-group label source).
    pub(in crate::inventory_present) exe: &'a UnboundExe,
    pub(in crate::inventory_present) calls: u64,
    pub(in crate::inventory_present) first_ns: u64,
    /// Exact image count (the member-list length on the pid-slice
    /// path, the folded total on the merged path).
    pub(in crate::inventory_present) images: u64,
    /// Oldest-first pid sample (every member on the pid-slice path,
    /// the five oldest on the merged path).
    pub(in crate::inventory_present) sample: Vec<&'a UnboundPid>,
    /// Richest identity-candidate list, if any member is ambiguous.
    pub(in crate::inventory_present) ambiguous: Option<&'a [String]>,
}

/// The concise executable line from ranked groups: busiest five with
/// call counts and oldest pids, the rest counted. `overflow` names
/// the folded past-the-bound counts (merged path only): images
/// with their call bound, or — when refreshes of folded images
/// added calls with no new image — the calls alone; `dropped`
/// counts saturation-dropped images. `None` when there is nothing
/// to name.
pub(in crate::inventory_present) fn render_ranked_exe_groups(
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
pub(in crate::inventory_present) fn render_unidentified_executables(
    pids: &[UnboundPid],
    dropped: u64,
) -> Option<String> {
    if pids.is_empty() {
        return None;
    }
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum GroupKey<'a> {
        Path(&'a str),
        Unknown(ExeResolution, scopekit_identity::KernelExeId),
    }
    let mut members: std::collections::HashMap<GroupKey<'_>, Vec<&UnboundPid>> =
        std::collections::HashMap::new();
    for pid in pids {
        let key = match (&pid.exe.path, pid.exe.resolution) {
            (Some(path), resolution) if resolution.is_resolved() => GroupKey::Path(path),
            _ => GroupKey::Unknown(pid.exe.resolution, pid.exe.id),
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
pub(in crate::inventory_present) fn render_merged_exe_groups(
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

pub(in crate::inventory_present) fn render_concise_edges(
    out: &mut String,
    presentation: &Presentation,
) {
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
