//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
                            let device =
                                scopekit_identity::dev::KernelDev::from_word(pid.exe.dev).decode();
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
