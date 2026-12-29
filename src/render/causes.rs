//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/render.rs

use super::*;
use crate::discovery::engine::{UNPAID_SKIP_REASON, UNPAID_SKIP_SUBJECT};
use crate::manifest_input::walk_read_the_table;

/// One `TABLE-NAME: reason xN, …` line per function row with errors, in
/// table order. Verbose lists every distinct failure code; concise
/// keeps the top three by count plus an `and N more` tail. Success
/// (`CKR_OK`) and pending returns are never reasons. Names come from
/// the shared `CKR_*` lookup; unregistered (vendor) codes render as
/// verbatim hex, never guessed. A row with errors but no error
/// breakdown in `rv_counts` — the return-value table read failed —
/// names that gap instead of stopping the view.
pub(super) fn error_reason_lines(rendered: &[(String, &SlotReport)], verbose: bool) -> Vec<String> {
    let mut lines = Vec::new();
    for (name, r) in rendered {
        if r.errors == 0 {
            continue;
        }
        let mut reasons: Vec<(u64, u64)> = r
            .rv_counts
            .iter()
            .filter_map(|(&rv, &count)| {
                (count > 0 && rv != pkcs11_types::CkRv::OK.0 && rv != pkcs11_types::CkRv::PENDING.0)
                    .then_some((rv, count))
            })
            .collect();
        // Count descending, then code ascending: the concise top-N is
        // deterministic, and ties read in numeric order.
        reasons.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        if reasons.is_empty() {
            let noun = if r.errors == 1 { "error" } else { "errors" };
            lines.push(format!(
                "{name}: {} {noun} (return-code breakdown unavailable)",
                r.errors
            ));
            continue;
        }
        let shown = if verbose {
            reasons.len()
        } else {
            reasons.len().min(CONCISE_REASONS_PER_FUNCTION)
        };
        let mut line = format!("{name}: ");
        for (i, &(rv, count)) in reasons[..shown].iter().enumerate() {
            if i > 0 {
                line.push_str(", ");
            }
            let reason = crate::semantics_edge::rv_label(rv);
            line.push_str(&format!("{reason} x{count}"));
        }
        if shown < reasons.len() {
            line.push_str(&format!(", and {} more", reasons.len() - shown));
        }
        lines.push(line);
    }
    lines
}

/// One human fragment per verdict cause, stating the count behind it.
/// Concise text is plain words only; verbose pairs the machine cause
/// name beside each plain fragment. A cause without a phrase folds
/// into "other gaps" in concise text and renders as its own field name
/// in verbose, so a new gate always surfaces.
pub(super) fn cause_fragments(
    ev: &Evidence,
    causes: &[&'static str],
    verbose: bool,
) -> Vec<String> {
    let count = |n: u64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    // The backstop-folded row, taken by whichever of its two causes
    // renders first; the other then skips. `None` unless the fold
    // holds, so single rows never touch it.
    let backstop_fold = pause_loader_backstop_fold(ev);
    let mut backstop_fold_fragment: Option<String> = backstop_fold.then(|| {
        // The fold's proof is per capture, not per load: claim only the
        // holds `member_stop_attached` proves, out of the partial loads
        // ("1 of 3"), never all N on one proven hold (run-path R5).
        let held = ev.member_stop_attached.min(ev.pause_partial);
        let plain = if held == ev.pause_partial {
            count(
                ev.pause_partial,
                "load held only by the member-stop backstop",
                "loads held only by the member-stop backstop",
            )
        } else {
            format!(
                "{held} of {} loads held only by the member-stop backstop",
                ev.pause_partial
            )
        };
        if verbose {
            format!("{plain} (pause_partial, loader_discovery)")
        } else {
            plain
        }
    });
    let mut fragments = Vec::new();
    let mut state_gaps = 0u64;
    let mut state_causes: Vec<&str> = Vec::new();
    let mut unknown = 0u64;
    for &cause in causes {
        if let Some(value) = semantic_state_counter(ev, cause) {
            state_gaps = state_gaps.saturating_add(value);
            if value > 0 {
                state_causes.push(cause);
            }
            continue;
        }
        // Pairs the machine cause name beside its plain fragment.
        let tag = |plain: String| {
            if verbose {
                format!("{plain} ({cause})")
            } else {
                plain
            }
        };
        let fragment = match cause {
            "discovery" => {
                // Excluded files were found (the report lists them with
                // identity), so "no provider files found" would contradict
                // the exclusion lines beside it.
                let excluded = ev.discovery.excluded_modules.len();
                if excluded > 0 {
                    format!("no provider files attached ({excluded} excluded by you)")
                } else {
                    "no provider files found".to_string()
                }
            }
            "slots" => "no functions watched".to_string(),
            "scan_unavailable" => format!(
                "memory scan unavailable ({})",
                ev.discovery
                    .scan_unavailable
                    .as_deref()
                    .unwrap_or("unknown")
            ),
            "modules_skipped" => {
                // A module still attached on the endpoints it had when its
                // growth did not fit is partially covered, not refused (G-03).
                // A Part 0 prefix-admitted closure array is likewise partial.
                // One file can hold two records (an omission or refusal
                // beside a capacity lowering): the coverage line counts
                // distinct files per class, and a file in both classes
                // counts once, as not watched — the worse gap wins, the
                // way a whole refusal outranks a growth omission in the
                // engine's own high-water entry. The gaps listing still
                // shows every record verbatim.
                let mut partial_files: std::collections::BTreeSet<&str> =
                    std::collections::BTreeSet::new();
                let mut refused_files: std::collections::BTreeSet<&str> =
                    std::collections::BTreeSet::new();
                for module in &ev.discovery.modules_skipped {
                    if is_partly_watched(&module.reason) {
                        partial_files.insert(module.name.as_str());
                    } else {
                        refused_files.insert(module.name.as_str());
                    }
                }
                let partially_covered = partial_files.difference(&refused_files).count() as u64;
                // A file hooked after its refusal has counted calls: it was
                // watched late, not left unwatched.
                let late = refused_files
                    .iter()
                    .filter(|file| ev.watched_late.iter().any(|path| path == *file))
                    .count() as u64;
                let refused = refused_files.len() as u64 - late;
                for (n, one, many) in [
                    (
                        late,
                        "provider file watched late",
                        "provider files watched late",
                    ),
                    (
                        refused,
                        "provider file not watched",
                        "provider files not watched",
                    ),
                    (
                        partially_covered,
                        "provider file partially covered",
                        "provider files partially covered",
                    ),
                ] {
                    if n > 0 {
                        fragments.push(tag(count(n, one, many)));
                    }
                }
                continue;
            }
            "attach_failures" => count(
                ev.attach_failures.len() as u64,
                "function could not be watched",
                "functions could not be watched",
            ),
            "kept_hooks" => count(
                ev.kept_hooks.len() as u64,
                "function that should have left may still count",
                "functions that should have left may still count",
            ),
            "skipped" => {
                // Discovery-subject entries are unavailable discovery
                // steps, not skipped functions; only named function
                // entries keep the "skipped" wording. Folded rows
                // render as their own named histogram lines below,
                // never in the generic bucket.
                let mut subjects = 0u64;
                let mut functions = 0u64;
                for skip in ev
                    .skipped
                    .iter()
                    .filter(|skip| skip.reason != NULL_POINTER_REASON)
                {
                    if skip.name == DISCOVERY_SUBJECT {
                        if skip.reason != MID_FLIGHT_REASON
                            && skip.reason != SCAN_BUDGET_REASON
                            && skip.reason != LOADER_CONTEXT_REASON
                            && skip.reason != EXIT_RESCAN_PUBLIC_REASON
                            && skip.reason != EXIT_RESCAN_UNPROVEN_PUBLIC_REASON
                            && skip.reason != LOADER_HOOK_UNSET_REASON
                        {
                            subjects += 1;
                        }
                    } else if skip.name == LEARNED_SKIP_SUBJECT
                        || skip.name == COVERAGE_RETIRED_SUBJECT
                        || skip.name == PAUSE_SKIP_SUBJECT
                        || skip.name == MEMBER_STOP_SKIP_SUBJECT
                        || skip.name == METRICS_SHORT_LIVED_SUBJECT
                    {
                        // Named by the histogram below with its count,
                        // not as a skipped function.
                    } else {
                        functions += 1;
                    }
                }
                if subjects > 0 {
                    fragments.push(tag(count(
                        subjects,
                        "discovery step unavailable",
                        "discovery steps unavailable",
                    )));
                }
                if functions > 0 {
                    fragments.push(tag(count(
                        functions,
                        "function skipped",
                        "functions skipped",
                    )));
                }
                // One histogram line per named limit present, in canonical
                // order; the labels are the finite public reasons, never
                // raw skip text, so no target data can reach this line.
                for reason in [
                    LOADER_HOOK_UNSET_REASON,
                    PROCESS_VIEW_CAPACITY_EXHAUSTED,
                    DEEP_SCAN_SELECTION_CAPPED,
                    LOADER_CONTEXT_CAPACITY_EXHAUSTED,
                    LOADER_CONTEXT_CHILD_RESERVE,
                    LOADER_SCAN_LEDGER_EXCEEDED,
                    LOADER_ARM_LEDGER_FULL,
                    DISCOVERY_WORK_CEILING_DEFERRED,
                    MID_FLIGHT_REASON,
                    EXIT_RESCAN_UNPROVEN_PUBLIC_REASON,
                    SCAN_BUDGET_REASON,
                    LOADER_CONTEXT_REASON,
                    LEARNED_FIRST_RUN_REASON,
                    LEARNED_OVERFLOW_REASON,
                    LEARNED_CAP_REASON,
                    LEARNED_TABLE_CAP_REASON,
                    LEARNED_TABLE_UNBOUND_REASON,
                    LEARNED_TABLE_LATE_REASON,
                    LEARNED_TABLE_FILE_ONLY_REASON,
                    LEARNED_TABLE_SEARCH_ENDED_REASON,
                    LEARNED_TABLE_TOO_MANY_REASON,
                    LEARNED_TABLE_CUT_SHORT_REASON,
                    LEARNED_UNAVAILABLE_REASON,
                    LEARNED_REPLACED_DELETED_REASON,
                    LEARNED_UNNAMED_FILE_REASON,
                    LEARNED_DISABLED_REASON,
                    LEARNED_MOUNT_NAMESPACE_REASON,
                    LEARNED_UNMARKED_REASON,
                    LEARNED_PROOF_PAST_RETENTION_REASON,
                    LEARNED_PROOF_SCATTERED_REASON,
                    LEARNED_PROOF_WITNESS_REASON,
                    LEARNED_PROOF_REFUSED_REASON,
                    METRICS_SHORT_LIVED_REASON,
                    COVERAGE_RETIRED_REASON,
                    PAUSE_ARM_FAILED_REASON,
                    PAUSE_RELEASE_UNPROVEN_REASON,
                    PAUSE_STOP_DOUBT_SEEN_REASON,
                    PAUSE_STOP_DOUBT_UNREAD_REASON,
                    PAUSE_STOP_DOUBT_HOOKS_REASON,
                    PAUSE_STOP_DOUBT_REMOVAL_REASON,
                    PAUSE_STOP_DOUBT_KEY_REASON,
                    PAUSE_STOP_DOUBT_ARM_REASON,
                    MEMBER_STOP_UNAVAILABLE_REASON,
                ] {
                    let hits = ev
                        .skipped
                        .iter()
                        .filter(|skip| skip.reason == reason)
                        .count() as u64;
                    // The rows do not say how many programs lack the hook.
                    if hits > 0 && reason == LOADER_HOOK_UNSET_REASON {
                        fragments.push(tag(reason.into()));
                    } else if hits > 0 {
                        fragments.push(tag(format!("{reason}: {hits}")));
                    }
                }
                // One coverage line for processes that exited under
                // their memory re-scan, then the listed entries' lines.
                if ev.exit_rescans.processes > 0 {
                    let calls = ev.exit_rescans.calls.map_or_else(
                        || "captured calls unknown".to_string(),
                        |calls| count(calls, "captured call", "captured calls"),
                    );
                    fragments.push(tag(format!(
                        "{} ({calls})",
                        count(
                            ev.exit_rescans.processes,
                            "process exited during its memory re-scan",
                            "processes exited during their memory re-scan",
                        )
                    )));
                    let shown = if verbose {
                        ev.exit_rescans.list.len()
                    } else {
                        EXIT_RESCAN_CONCISE_LIMIT
                    };
                    for entry in ev.exit_rescans.list.iter().take(shown) {
                        fragments.push(exit_rescan_entry_line(entry));
                    }
                    let more = ev
                        .exit_rescans
                        .processes
                        .saturating_sub(ev.exit_rescans.list.len().min(shown) as u64);
                    if more > 0 {
                        fragments.push(format!("+{more} more"));
                    }
                }
                // One retry total in the default text, the per-class
                // counts under -v: a folded row count no longer hides
                // its multiplicity either way.
                if let Some(retries) = retry_breakdown_fragment(ev, verbose) {
                    fragments.push(tag(retries));
                }
                // Deep-scan selection over the cap: the counted gap. User
                // processes only (kernel threads excluded); the same
                // counts ride in `evidence.deep_scan_selection`.
                if let Some(selection) = ev.discovery.deep_scan_selection {
                    let noun = if selection.processes == 1 {
                        "process"
                    } else {
                        "processes"
                    };
                    fragments.push(tag(format!(
                        "discovery: {} {}, {} examined in detail (limit {} total); same-library processes share one examination",
                        selection.processes, noun, selection.deep_scanned, selection.scan_cap
                    )));
                }
                if verbose {
                    let items = skipped_item_list(ev);
                    if !items.is_empty() {
                        fragments.push(format!("skipped: {}", items.join(", ")));
                    }
                }
                continue;
            }
            "in_flight_at_end" => count(
                ev.in_flight_at_end,
                "call still running at capture end",
                "calls still running at capture end",
            ),
            "surfaces" => count(
                ev.surfaces
                    .iter()
                    .filter(|s| !walk_read_the_table(&s.walk) || s.acquisition != "ok")
                    .count() as u64,
                "provider table incompletely read",
                "provider tables incompletely read",
            ),
            "vendor_interfaces" => count(
                ev.vendor_interfaces as u64,
                "vendor-specific interface not decoded",
                "vendor-specific interfaces not decoded",
            ),
            "interface_list" => "could not list interfaces".to_string(),
            "event_loss" => count(ev.event_loss, "call record lost", "call records lost"),
            "coverage_retired_slots" => count(
                ev.coverage_retired_slots,
                "live counting slot retired mid-capture",
                "live counting slots retired mid-capture",
            ),
            "start_insert_failures" => count(
                ev.start_insert_failures,
                "call start not recorded",
                "call starts not recorded",
            ),
            "unmatched_returns" => count(
                ev.unmatched_returns,
                "return without a recorded start",
                "returns without a recorded start",
            ),
            "rv_update_failures" => count(
                ev.rv_update_failures,
                "return value not recorded",
                "return values not recorded",
            ),
            "cgroup_scope_failures" => count(
                ev.cgroup_scope_failures,
                "cgroup membership check failed",
                "cgroup membership checks failed",
            ),
            "abi_refusals" => count(
                ev.abi_refusals,
                "unexpected probe hit refused",
                "unexpected probe hits refused",
            ),
            "nest_untracked" => count(
                ev.nest_untracked,
                "untracked nesting gap",
                "untracked nesting gaps",
            ),
            "malformed_records" => count(
                ev.malformed_records,
                "unreadable kernel record",
                "unreadable kernel records",
            ),
            "provider_changed" => "provider file changed during capture".to_string(),
            "trace_truncated" => "trace truncated at its event cap".to_string(),
            "counter_collection" => "final counter read incomplete".to_string(),
            "legacy_collection" => ev.legacy_gaps().unread_text(),
            "snapshot_failure" => format!(
                "aggregate snapshot unavailable ({}): function counts unknown",
                ev.snapshot_failure.unwrap_or("unavailable")
            ),
            "proc_namespace_mismatch" => {
                "process numbering is foreign: kernel PIDs unresolvable".to_string()
            }
            "pid_namespace" => {
                let base = format!(
                    "observer PID namespace {}: kernel PIDs unresolvable",
                    ev.pid_namespace.observer
                );
                // `docker run` without `--pid=host`: the evidence saw
                // only this container, so the gap names it and its
                // remedy in the same plain words as the start warning.
                if ev.container_only_view {
                    format!(
                        "{base}; only this container is visible; run with --pid=host to see the host"
                    )
                } else {
                    base
                }
            }
            "unprotected_live_windows" => {
                "calls made while probes were being attached may be missing".to_string()
            }
            "discovery_ring_loss" => count(
                ev.discovery_ring_loss,
                "discovery record lost",
                "discovery records lost",
            ),
            "discovery_state_failures" => count(
                ev.discovery_state_failures,
                "discovery update failed",
                "discovery updates failed",
            ),
            "discovery_read_failures" => count(
                ev.discovery_read_failures,
                "discovery read failed",
                "discovery reads failed",
            ),
            "discovery_truncated" => count(
                ev.discovery_truncated,
                "discovery record truncated",
                "discovery records truncated",
            ),
            "discovery_ring_unexplained" => count(
                ring_unexplained(&ev.ring_accounting.discovery),
                "submitted discovery record unaccounted for",
                "submitted discovery records unaccounted for",
            ),
            "events_ring_unexplained" => count(
                ring_unexplained(&ev.ring_accounting.events),
                "submitted call record unaccounted for",
                "submitted call records unaccounted for",
            ),
            "task_uprobe_link_losses" => count(
                ev.task_uprobe_link_losses,
                "probe link lost",
                "probe links lost",
            ),
            "pause_partial" => {
                if let Some(folded) = backstop_fold_fragment.take() {
                    fragments.push(folded);
                    continue;
                } else if backstop_fold {
                    continue;
                }
                count(
                    ev.pause_partial,
                    "load only partly paused",
                    "loads only partly paused",
                )
            }
            "pause_unavailable" => count(
                ev.pause_unavailable,
                "load could not be paused (collected unpaused)",
                "loads could not be paused (collected unpaused)",
            ),
            "loader_discovery" => {
                if let Some(folded) = backstop_fold_fragment.take() {
                    fragments.push(folded);
                    continue;
                } else if backstop_fold {
                    continue;
                }
                let loader = &ev.loader_discovery;
                if loader.hits == 0 && loader.strategies.debug_state_every_hit == 1 {
                    "library-load tracking received nothing from the kernel \
                     (loads may be missing)"
                        .to_string()
                } else if loader.hits == 0 && loader.strategies.debug_state_every_hit >= 2 {
                    "library-load tracking missed loads it should have seen".to_string()
                } else {
                    "library-load tracking could not be confirmed".to_string()
                }
            }
            "scheduling.terminal_drain_truncated" => {
                "final drain cut short (last calls may be missing)".to_string()
            }
            "scheduling.sink_dropped_bytes" => count(
                ev.scheduling.sink_dropped_bytes,
                "output byte dropped",
                "output bytes dropped",
            ),
            "interface_selection" => "function list not fully identified".to_string(),
            "pid_descendant_gaps" => {
                let late = (ev.read_late > 0).then(|| {
                    format!(
                        "{} read only after {} started",
                        count(ev.read_late, "program", "programs"),
                        if ev.read_late == 1 { "it" } else { "they" }
                    )
                });
                let parts: Vec<String> = ev.unseen.text().into_iter().chain(late).collect();
                parts.join("; ")
            }
            "multi_rebuild_gaps" => count(
                ev.multi_rebuild_gaps,
                "probe re-attach gap",
                "probe re-attach gaps",
            ),
            "semantic_unverified_slots" => {
                // The names render from the standard table by position, but
                // the layout was not verified from scan (unknown, vendor or
                // ambiguous tables stay count-only); a manifest confirms the
                // positions for mechanism decoding. Verbose keeps the slot
                // count with the machine cause name. Standard-layout tables
                // (interface-linked, sole-complete) verify without a manifest
                // and never reach this hint.
                const PLAIN: &str = "function names follow the standard PKCS#11 table but their \
                     layout was not verified from scan (a --manifest that agrees with the tables of the file confirms positions for mechanism decoding)";
                if verbose {
                    fragments.push(format!(
                        "{PLAIN} ({} slots; {cause})",
                        ev.semantic_unverified_slots
                    ));
                } else {
                    fragments.push(PLAIN.to_string());
                }
                continue;
            }
            "aliased" => count(
                ev.aliased.len() as u64,
                "function sharing an address",
                "functions sharing an address",
            ),
            "module_ambiguous" => count(
                ev.discovery.module_ambiguous,
                "function claimed by two provider files",
                "functions claimed by two provider files",
            ),
            "module_unresolved_slots" => count(
                ev.counted_unresolved_slots() as u64,
                "function with no proven provider file",
                "functions with no proven provider file",
            ),
            "unregistered_mechanisms" => count(
                ev.unregistered_mechanisms,
                "unregistered mechanism",
                "unregistered mechanisms",
            ),
            "unpublished_mechanisms" => count(
                ev.unpublished_mechanisms,
                "vendor mechanism not listed by name",
                "vendor mechanisms not listed by name",
            ),
            "discovery_conflicts" => format!(
                "manifest and scan disagree on {} provider file{}",
                ev.discovery.conflicts,
                if ev.discovery.conflicts == 1 { "" } else { "s" }
            ),
            "discovery_uncorroborated" => count(
                ev.discovery.uncorroborated,
                "provider file not confirmed from a second source",
                "provider files not confirmed from a second source",
            ),
            "interface_selection.selection_count_only" => {
                "function list counted without names".to_string()
            }
            "semantic_capture_failures" => count(
                ev.semantic_capture_failures,
                "mechanism detail not recorded",
                "mechanism details not recorded",
            ),
            "template_tail_failures" => count(
                ev.template_tail_failures,
                "attribute-list read not recorded",
                "attribute-list reads not recorded",
            ),
            "mechanism_id_overflow" => count(
                ev.mechanism_id_overflow,
                "mechanism observation beyond the 256-id table",
                "mechanism observations beyond the 256-id table",
            ),
            "semantic_history_drops" => count(
                ev.semantic_history_drops,
                "mechanism history dropped",
                "mechanism histories dropped",
            ),
            "templates_truncated" => "attribute lists cut short".to_string(),
            "shape_decode_total_failures" => count(
                ev.shape_decode_total_failures,
                "mechanism never decoded",
                "mechanisms never decoded",
            ),
            "kernel_control" => {
                // One fragment per active kernel-control part, so the
                // cause never folds into "other gaps": identity
                // refusals with the spent budget, a halted kernel with
                // its poison names, refused ownership admissions and
                // root-affiliation failures. The verdict fires this
                // cause exactly when one part is active, so at least
                // one fragment always lands. A spent budget with zero
                // refusals stays COMPLETE and is named on the longrun
                // line instead (rv-v070-identity-reuse F1).
                let control = &ev.kernel_control;
                if control.capture_halted {
                    fragments.push(tag(if control.owner_poison.is_empty() {
                        "kernel capture halted".to_string()
                    } else {
                        format!(
                            "kernel capture halted ({})",
                            control.owner_poison.join(", ")
                        )
                    }));
                } else {
                    for reason in &control.owner_poison {
                        fragments.push(tag(format!("kernel owner refusal: {reason}")));
                    }
                }
                if control.owner_admission_failures > 0 {
                    fragments.push(tag(count(
                        control.owner_admission_failures,
                        "kernel ownership admission refused",
                        "kernel ownership admissions refused",
                    )));
                }
                if let Some(fragment) = identity_refusal_fragment(control) {
                    fragments.push(tag(fragment));
                }
                for reason in &control.root_affiliation_failures {
                    fragments.push(tag(format!("kernel root affiliation failure: {reason}")));
                }
                continue;
            }
            other => {
                if verbose {
                    fragments.push(other.to_string());
                } else {
                    unknown += 1;
                }
                continue;
            }
        };
        fragments.push(tag(fragment));
    }
    if state_gaps > 0 {
        let plain = count(state_gaps, "session-tracking gap", "session-tracking gaps");
        fragments.push(if verbose && !state_causes.is_empty() {
            let mut detail = state_causes.join(", ");
            // Drops exist only once the monotonic budget is spent, so a
            // nonzero count names the spent budget beside the causes.
            if ev.semantic_state_drops > 0 {
                detail.push_str(&format!(
                    "; key budget of {} spent",
                    crate::semantics::MAX_STATE_KEYS
                ));
            }
            format!("{plain} ({detail})")
        } else {
            plain
        });
    }
    if unknown > 0 {
        fragments.push(format!(
            "{} other gap{} (see --json evidence)",
            unknown,
            if unknown == 1 { "" } else { "s" }
        ));
    }
    fragments
}

/// Verbose `-v` listing of the skipped entries behind the `skipped`
/// cause: each distinct `{name} ({reason})` in first-seen order with
/// a repeat count, capped like the module gaps. The coverage line
/// already escapes the whole reasons string, so categorical names and
/// reasons render as-is.
pub(super) fn skipped_item_list(ev: &Evidence) -> Vec<String> {
    const SHOWN: usize = 5;
    let mut distinct: Vec<(&str, &str, u64)> = Vec::new();
    for skip in ev
        .skipped
        .iter()
        .filter(|skip| skip.reason != NULL_POINTER_REASON)
    {
        if let Some(entry) = distinct
            .iter_mut()
            .find(|(name, reason, _)| *name == skip.name && *reason == skip.reason)
        {
            entry.2 += 1;
        } else {
            distinct.push((skip.name.as_str(), skip.reason.as_str(), 1));
        }
    }
    let mut items: Vec<String> = distinct
        .iter()
        .take(SHOWN)
        .map(|(name, reason, n)| {
            if *n > 1 {
                format!("{name} ({reason}) x{n}")
            } else {
                format!("{name} ({reason})")
            }
        })
        .collect();
    if distinct.len() > SHOWN {
        items.push(format!("and {} more", distinct.len() - SHOWN));
    }
    items
}

/// One text line per listed process: `pid N (executable): K captured
/// calls`, the executable as its basename when known.
pub(super) fn exit_rescan_entry_line(entry: &ExitRescanEntry) -> String {
    let executable = entry
        .executable
        .as_deref()
        .map_or(UNKNOWN_EXECUTABLE, path_basename);
    let calls = entry.calls.map_or_else(
        || "captured calls unknown".to_string(),
        |calls| format!("{calls} captured call{}", if calls == 1 { "" } else { "s" }),
    );
    let unscanned = if entry.unscanned_mapping {
        "; a provider mapping was not scanned"
    } else {
        ""
    };
    format!(
        "pid {} ({}): {calls}{unscanned}",
        entry.pid,
        escape_controls(executable)
    )
}

/// User words for a discovery retry label in the coverage
/// fragment. The `process-view` accumulator label is internal jargon
/// for a scope member the capture could not retain or scan, so it
/// renders with the same words the `skipped` rows use. Every other
/// label reads as-is. The JSON breakdown keeps the stable labels
/// untouched.
pub(super) fn retry_class_user_words(label: &str) -> &str {
    if label == "process-view" {
        "process view"
    } else {
        label
    }
}

/// The discovery retry fragment for the coverage line: one total in
/// the default text, the per-class breakdown under `-v` (owner rule:
/// details under -v). Either way a folded row count no longer hides
/// its multiplicity. Labels render in user words (see
/// `retry_class_user_words`); the JSON breakdown keeps the stable
/// labels untouched. Empty when discovery never retried.
pub(super) fn retry_breakdown_fragment(ev: &Evidence, verbose: bool) -> Option<String> {
    let mut parts = Vec::new();
    let mut total = 0u64;
    for (label, count) in &ev.discovery_retry_classes {
        if *count == 0 {
            continue;
        }
        total = total.saturating_add(*count);
        parts.push(format!("{} x{count}", retry_class_user_words(label)));
    }
    if parts.is_empty() {
        return None;
    }
    if verbose {
        return Some(format!("discovery retries: {}", parts.join(", ")));
    }
    Some(format!("discovery retries: {total}"))
}

/// True for an owned run that never paused while its command ran
/// ahead of probe attachment: nothing was watched, a live load went
/// unpaused, and a refused loader context or repeated discovery
/// misses corroborate the missed provider. A bare command with no
/// missed load (one subject skip, no refused context) stays generic.
pub(super) fn missed_provider_load(ev: &Evidence) -> bool {
    ev.child_still_running.is_some()
        && ev.pause == "none"
        && ev.pause_attempts == 0
        && ev.unprotected_live_windows > 0
        && ev.slots == 0
        && (ev.discovery_truncated > 0
            || ev
                .skipped
                .iter()
                .filter(|skip| skip.name == DISCOVERY_SUBJECT)
                .count()
                > 1)
}

/// The totals line shared by the profile summary and the trace tail.
pub(crate) fn totals_line(calls: u64, errors: u64, open: u64) -> String {
    let call_noun = if calls == 1 { "call" } else { "calls" };
    let error_noun = if errors == 1 { "error" } else { "errors" };
    let entry_noun = if open == 1 { "entry" } else { "entries" };
    format!(
        "{calls} completed {call_noun}; {errors} returned {error_noun}; {open} {entry_noun} \
         without an observed return."
    )
}

impl DiscoveryEvidence {
    pub(crate) fn with_export_gap(self, skips: &[Skipped]) -> Self {
        self.with_export_gap_from_pairs(
            skips
                .iter()
                .map(|skip| (skip.subject.as_str(), skip.reason.as_str())),
        )
    }

    fn with_export_gap_from_pairs<'a>(
        mut self,
        rows: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        self.unpaid_export_hook_skip = rows.into_iter().any(|(subject, reason)| {
            subject == UNPAID_SKIP_SUBJECT && reason == UNPAID_SKIP_REASON
        });
        self
    }
}

/// Nothing lost since the hooks were placed. Calls made before that (a
/// table fetch of a program that was already running, say) are not seen,
/// so the words never claim more.
const COUNTS_COMPLETE: &str = "counts complete since probes attached";

/// The one coverage line shared by the profile summary and the trace
/// tail: `coverage: complete since the probes attached`; `coverage: partial — counts complete since
/// probes attached; …` when names are the only gap (the text states the same PARTIAL verdict
/// as JSON, with counts complete in plain words); the owned-run
/// missed-load remedy, with an active identity-refusal fragment
/// appended at default verbosity; or `coverage: partial — <reasons>`.
/// Verbose keeps the full grouped reasons beside the special cases.
pub(crate) fn coverage_line(ev: &Evidence, verbose: bool) -> String {
    let mut line = coverage_line_base(ev, verbose);
    if ev.completeness == "PARTIAL" && ev.discovery.unpaid_export_hook_skip {
        line.push_str("; ");
        line.push_str(UNPAID_SKIP_SUBJECT);
        line.push_str(": ");
        line.push_str(UNPAID_SKIP_REASON);
    }
    line.push_str(&super::counted_note(
        ev.counted_until_ns,
        ev.scheduling.phase_mono_ns.attach_mono_ns,
        ev.sealed_ns,
        verbose,
        "after the probes attached",
    ));
    line
}

fn coverage_line_base(ev: &Evidence, verbose: bool) -> String {
    if ev.completeness == "COMPLETE" {
        // Whatever ran before the hooks may have called: say from when.
        return "coverage: complete since the probes attached".to_string();
    }
    if missed_provider_load(ev) {
        let mut line = "coverage: partial - the command loaded its provider before probes \
             attached; rerun with --pause auto"
            .to_string();
        if verbose {
            if let Some(reasons) = verdict_reason_body(ev, true) {
                line.push_str("; ");
                line.push_str(&escape_controls(&reasons));
            }
        } else if let Some(fragment) = identity_refusal_fragment(&ev.kernel_control) {
            line.push_str("; ");
            line.push_str(&escape_controls(&fragment));
        }
        return line;
    }
    let classes = &ev.gap_classes;
    if classes.observation.causes.is_empty()
        && classes.semantics.causes.is_empty()
        && !classes.attribution.causes.is_empty()
    {
        let fragments = cause_fragments(ev, &classes.attribution.causes, verbose);
        if fragments.is_empty() {
            return format!("coverage: partial - {COUNTS_COMPLETE}");
        }
        return format!(
            "coverage: partial - {COUNTS_COMPLETE}; {}",
            escape_controls(&fragments.join("; "))
        );
    }
    match verdict_reason_body(ev, verbose) {
        Some(body) => format!("coverage: partial - {}", escape_controls(&body)),
        None => "coverage: partial".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;

    /// The concise histogram names every learned-proof gap with its
    /// count: an operator reading the line sees the drain's unproven
    /// proofs instead of silence.
    #[test]
    fn proof_gap_histogram_names_every_reason_with_its_count() {
        let mut ev = tests::evidence();
        ev.skipped = [
            LEARNED_PROOF_PAST_RETENTION_REASON,
            LEARNED_PROOF_SCATTERED_REASON,
            LEARNED_PROOF_WITNESS_REASON,
            LEARNED_PROOF_REFUSED_REASON,
        ]
        .iter()
        .map(|reason| SkippedOut {
            name: LEARNED_SKIP_SUBJECT.into(),
            reason: (*reason).into(),
        })
        .collect();
        ev.verdict();
        let fragments = cause_fragments(&ev, &["skipped"], false);
        for reason in [
            LEARNED_PROOF_PAST_RETENTION_REASON,
            LEARNED_PROOF_SCATTERED_REASON,
            LEARNED_PROOF_WITNESS_REASON,
            LEARNED_PROOF_REFUSED_REASON,
        ] {
            assert!(
                fragments
                    .iter()
                    .any(|fragment| fragment == &format!("{reason}: 1")),
                "{fragments:?}"
            );
        }
    }

    /// A table whose functions are all there is read, even when its version is
    /// not: `run`, `profile` and `trace` say nothing is missing for it.
    #[test]
    fn a_table_without_a_version_is_not_incompletely_read() {
        let with = |walk: &str| {
            let mut ev = tests::evidence();
            ev.surfaces[0].walk = walk.into();
            ev.verdict();
            coverage_line(&ev, false)
        };
        assert_eq!(with("full; version metadata unavailable"), with("full"));
        for walk in ["known_prefix", "known_prefix; version metadata unavailable"] {
            let line = with(walk);
            assert!(line.contains("incompletely read"), "{walk}: {line}");
        }
    }
}

#[cfg(test)]
#[path = "ki54_tests.rs"]
mod ki54_tests;
