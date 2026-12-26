//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/rows.rs

use super::*;

pub(in crate::inventory_present) fn render_snapshot_inner(
    presentation: &Presentation,
    summary_only: bool,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    use std::fmt::Write as _;
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    let mut out = String::new();
    let budgets = &presentation.budgets;
    for (_, line) in &presentation.unused_module_notes {
        let _ = writeln!(out, "{line}");
    }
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
            "{} departed callers folded with at least {} calls",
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
    let counted = crate::render::counted_note(
        presentation.counted_until_ns,
        Some(presentation.started_ns),
        Some(presentation.ended_ns),
        verbose,
        "into the run",
    );
    if gaps == 0
        && budgets.refusals() == 0
        && presentation.gaps_suppressed == 0
        && provider_gaps == 0
        && pending == 0
    {
        let _ = writeln!(out, "coverage: complete{counted}");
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
        let _ = writeln!(out, "coverage: partial - {}{counted}", segments.join(", "));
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
        if entries > 0
            && let Some(sentence) = entry_sum(presentation).entries_sentence()
        {
            let _ = writeln!(out, "{sentence}");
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
    render_key_operation_lines(&mut out, presentation, verbose);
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
        let sum = entry_sum(presentation);
        if let Some(sentence) = sum.entries_sentence() {
            let _ = writeln!(out, "Entries at all providers: {}. {sentence}", sum.calls);
        }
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
        render_verbose_departed(&mut out, presentation);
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
        &crate::discovery::module_input::not_named(
            &presentation.unmatched_modules,
            &presentation.unused_module_notes,
        ),
    );
    if summary_only {
        return out;
    }
    let hidden: u64 = presentation
        .notes
        .iter()
        .filter(|note| note.kind == crate::discovery::caller_registry::NoteKind::MechanismNotShown)
        .map(|note| note.repeats)
        .sum();
    if hidden > 0 {
        let line = crate::mechanism_names::hidden_mechanisms_line(hidden);
        let _ = writeln!(out, "{line}");
    }
    if verbosity == crate::cli::TextVerbosity::Concise {
        render_limits_line(&mut out, budgets, presentation.hooks_set);
        for line in concise_gap_summary_block(&presentation.gaps, &presentation.modules) {
            let _ = writeln!(out, "{line}");
        }
        if let Some(line) = concise_short_lived_pointer(&presentation.gaps) {
            let _ = writeln!(out, "{line}");
        }
        for line in concise_unset_hook_lines(presentation) {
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
                    "  unidentified use: at least {} entries observed",
                    unbound.entries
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
                            let device = pid.exe.id.device();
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
                                pid.exe.id.ino(),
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
            if let Some(early) = departed_early_label(departed) {
                tail.push_str("; ");
                tail.push_str(&early);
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
