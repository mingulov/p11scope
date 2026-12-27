//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/coverage.rs

use super::*;

/// One gap reason in plain words (text only; JSON keeps the stored
/// reason). Unknown reasons pass through verbatim so a new gap lane
/// always surfaces. The subject disambiguates causes a bare reason
/// cannot name (a replaced file's unlinked path is never an exit).
pub(in crate::inventory_present) fn gap_plain_reason<'a>(
    subject: &str,
    reason: &'a str,
) -> &'a str {
    // A replaced file's open failure names its unlinked path: the file
    // is gone because it was replaced on disk, never an exit race and
    // never a foreign root, whatever the open half reads. Name the
    // replaced cause with the uncounted consequence; verbose keeps the
    // machine error beside the plain words, JSON verbatim. Only a full
    // ` (deleted)` subject with the retained-root prefix matches.
    if scopekit_procfs::maps::deleted_name_str(subject).is_some()
        && reason.starts_with("opening object within retained target root:")
    {
        return "replaced file unavailable for pinning; calls not counted";
    }
    // One call that could not be turned into a key detail, by why.
    if subject == SEMANTIC_INPUT_REFUSED_SUBJECT {
        return match reason {
            "slot" => "the function it called gives no key details (C_GetFunctionList is one)",
            "custody" => "the program that made it could not be confirmed",
            "module" => "the provider library it used could not be identified",
            "coverage" => "it was not proven that the library was watched at that time",
            "position" => "its place among the program's calls is not known",
            "domain" => "it came from another recording than the program's",
            _ => reason,
        };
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
    if reason == "joint_birth_registration_CallsBeforeStart" {
        return "calls came before per-key tracking could start";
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
    if reason == "joint_birth_deferred_registration_CallsBeforeStart" {
        return "per-key tracking for this process was deferred (calls came before it could start)";
    }
    if reason == "joint_birth_deferred_registration_RowHeld" {
        return "per-key tracking for this process was deferred";
    }
    // A deferred birth is a counted delay (capacity), never a refusal:
    // the re-offered birth still installs. Name the deferral ahead of
    // the generic refusal fallback below; verbose keeps each token
    // beside the words.
    if reason
        .strip_prefix("joint_birth_deferred_native_")
        .is_some()
    {
        return "per-key tracking for this process was deferred";
    }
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
    // files; word them as the race, not a missing library. Only "no such
    // process" says that the process ended: a missing file may have other
    // causes. Verbose keeps the machine error beside the plain words, JSON
    // verbatim.
    if reason.starts_with("opening object within retained target root: No such process") {
        return "process exited during scan (file gone before it could be read)";
    }
    if reason.starts_with("opening object within retained target root: No such file or directory") {
        return "file gone before it could be read (the process may have exited)";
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
    // The PID auto-fallback gap carries the full host summary (JSON and
    // verbose keep it); concise folds it to one short clause with the
    // summary's own verdict. Only a Denied refusal with capabilities
    // actually missing carries the grant tail, so its presence is the
    // privilege signal.
    if reason.starts_with("live capture refused") {
        if reason.ends_with(
            "; grant the minimal capability set for full capture (see 'p11scope doctor')",
        ) {
            return "live capture refused (missing capabilities); run 'p11scope doctor'";
        }
        return "live capture refused (see 'p11scope doctor')";
    }
    if reason.starts_with("live capture did not start: ") {
        return "live capture did not start (see 'p11scope doctor')";
    }
    if reason.starts_with("live capture unavailable: ") {
        return "live capture unavailable (see 'p11scope doctor')";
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
pub(in crate::inventory_present) fn concise_module_status(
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
    // Calls missed before the watch stand beside both a number and "no use".
    // A single edge names its exact window; several name their count, with the
    // exact windows in -v and JSON.
    let with_early_calls = |status: String| {
        let early = match edges {
            [edge] => early_window_label(edge),
            _ => {
                let count = |before: fn(EarlierCalls) -> Option<u64>| {
                    edges
                        .iter()
                        .filter(|edge| edge.earlier_calls.and_then(before).is_some())
                        .count() as u64
                };
                early_windows_label(
                    count(EarlierCalls::missing_before_ns),
                    count(EarlierCalls::may_be_missing_before_ns),
                    edges.len() as u64,
                )
            }
        };
        let watch_ns = edges
            .iter()
            .filter_map(|edge| edge.earlier_calls?.missing_before_ns())
            .max();
        let began = watch_ns.map_or_else(String::new, |at_ns| {
            let after = at_ns.saturating_sub(presentation.started_ns);
            let after = crate::render::fmt_ns(Some(after));
            format!(" (all functions watched from {after} after the start)")
        });
        match early {
            Some(early) => format!("{status}; {early}{began}"),
            None => status,
        }
    };
    let total: u64 = edges.iter().map(|edge| edge.entry_count).sum();
    if total > 0 {
        let noun = if total == 1 { "entry" } else { "entries" };
        // The total says nothing about a program whose use is unknown: no
        // count and no reading that proves there was none.
        let unknown = edges
            .iter()
            .filter(|edge| edge.entry_count == 0)
            .filter(|edge| {
                matches!(
                    edge.coverage,
                    UseCoverage::Unknown(_) | UseCoverage::Counted { lossy: true, .. }
                )
            })
            .count();
        let mut status = format!("{total} {noun} observed");
        if unknown > 0 {
            let programs = edges.len();
            status.push_str(&format!("; unknown for {unknown} of {programs} programs"));
        }
        return with_early_calls(status);
    }
    if edges
        .iter()
        .all(|edge| matches!(edge.coverage, UseCoverage::WatchedNoUse { .. }))
        && !edges.is_empty()
    {
        return with_early_calls("no use in the covered interval".to_string());
    }
    if edges
        .iter()
        .all(|edge| matches!(edge.coverage, UseCoverage::Unknown(UnknownReason::ScanOnly)))
    {
        return "activity not captured".to_string();
    }
    "activity unknown".to_string()
}

/// Provider lines for ended programs shown in verbose text; the rest is
/// one sum.
const ENDED_LINES_SHOWN: usize = 5;

/// Verbose lines for the programs that ended, in the form of the running
/// ones, most entries first. The fold keeps one count per provider file,
/// so programs folded together share a line with their sum, never a
/// guessed split.
pub(in crate::inventory_present) fn render_verbose_departed(
    out: &mut String,
    presentation: &Presentation,
) {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    let mut ended: Vec<_> = presentation
        .modules
        .iter()
        .filter_map(|module| Some((module.id, module.departed_use.as_ref()?)))
        .filter(|(_, departed)| departed.entries > 0)
        .collect();
    ended.sort_by_key(|(module, departed)| {
        (
            std::cmp::Reverse(departed.entries),
            module_display_name(presentation, *module),
        )
    });
    for (module, departed) in ended.iter().take(ENDED_LINES_SHOWN) {
        // Only programs that had entries here are named beside the sum.
        let called = || departed.identities.values().filter(|id| id.made_calls);
        let names: BTreeSet<String> = called()
            .map(|identity| {
                retained_path_label(
                    identity.exe.as_ref().and_then(|exe| exe.path.as_deref()),
                    UNKNOWN_EXECUTABLE,
                )
            })
            .collect();
        let mut shown: Vec<String> = names.iter().take(5).cloned().collect();
        if names.len() > 5 {
            shown.push("...".to_string());
        }
        if shown.is_empty() {
            shown.push(UNKNOWN_EXECUTABLE.to_string());
        }
        let dropped = departed.identities_dropped;
        // With no name kept for the entries, the count is all folded callers.
        let programs = match called().count() as u64 {
            0 => departed.callers.saturating_sub(dropped),
            named => named,
        };
        let one = programs == 1 && dropped == 0;
        let unnamed = if dropped == 1 { "" } else { "s" };
        let folded = match (one, dropped) {
            (true, _) => String::new(),
            (false, 0) => format!(", {programs} folded"),
            // Every program left is past the name limit.
            (false, _) if programs == 0 => format!(", {dropped} ended program{unnamed} not named"),
            (false, _) => {
                format!(", {programs} folded; {dropped} more ended program{unnamed} not named")
            }
        };
        let mut label = format!("At least {} entries observed", departed.entries);
        if !one {
            label.push_str(" in total");
        }
        if departed.entries_saturated > 0 {
            label.push_str(" (counter saturated)");
        }
        if departed.coverage_lossy > 0 {
            label.push_str(" (capture incomplete)");
        }
        if let Some(early) = departed_early_label(departed) {
            label.push_str("; ");
            label.push_str(&early);
        }
        let _ = writeln!(
            out,
            "application{} {} (ended{folded}) -> module {} [{}]: {label}",
            if one { "" } else { "s" },
            shown.join(", "),
            module_display_name(presentation, *module),
            module.label(),
        );
    }
    let rest = ended.len().saturating_sub(ENDED_LINES_SHOWN);
    if rest > 0 {
        let entries = ended
            .iter()
            .skip(ENDED_LINES_SHOWN)
            .fold(0u64, |sum, (_, departed)| {
                sum.saturating_add(departed.entries)
            });
        let _ = writeln!(
            out,
            "ended programs at {rest} more provider file{}: at least {entries} entries",
            if rest == 1 { "" } else { "s" },
        );
    }
}

/// One concise line per module with folded departed callers: the
/// module name, the exact folded counts, up to three folded caller
/// paths, and any past-the-bound tails. Concise and quiet only;
/// verbose names the same aggregate on its module detail lines.
pub(in crate::inventory_present) fn render_concise_departed(
    out: &mut String,
    presentation: &Presentation,
) {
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
                UNKNOWN_EXECUTABLE,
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
        if let Some(early) = departed_early_label(departed) {
            tail.push_str("; ");
            tail.push_str(&early);
        }
        let _ = writeln!(
            out,
            "{}: {} departed caller{} folded with at least {} entr{} in {} edge{}{paths}{tail}",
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
pub(in crate::inventory_present) fn concise_caller_scope_line(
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
pub(in crate::inventory_present) const CONCISE_SCOPE_LINES_SHOWN: usize = 8;

/// Concise per-caller scope lines, in caller order, only when the
/// `--caller-metadata cgroup` opt-in frame is on. A caller's total is over every
/// provider it entered. At most eight lines print, then
/// an overflow line; a caller-context count line (nonzero parts only)
/// names labeled, unknown and pending callers with edges, so missing
/// observations never vanish silently. Callers without an edge print
/// nothing; the view degrades to the provider lines alone.
pub(in crate::inventory_present) fn render_concise_caller_scope_lines(
    out: &mut String,
    presentation: &Presentation,
) {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    if !presentation.caller_metadata.summary.enabled {
        return;
    }
    let mut totals: BTreeMap<CallerId, u64> = BTreeMap::new();
    for edge in &presentation.edges {
        let total = totals.entry(edge.caller).or_default();
        *total = total.saturating_add(edge.entry_count);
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
pub(in crate::inventory_present) fn provider_info_absence_cause(
    presentation: &Presentation,
) -> &'static str {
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
pub(in crate::inventory_present) fn render_provider_info_lines(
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
pub(in crate::inventory_present) fn render_provider_info_rows(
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
