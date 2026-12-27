//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present/rows.rs
//! The key-operation section of the text snapshot.
use super::*;

/// Key-operation summary: revision, status, row counts and
/// per-category terminal counts from the shared projection.
/// Counts and the fixed category/unit/status vocabulary only —
/// never object handles, labels, metadata or instances.
pub(super) fn render_key_operation_lines(
    out: &mut String,
    presentation: &Presentation,
    verbose: bool,
) {
    use crate::key_operation_projection::ObsStatus;
    use std::fmt::Write as _;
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
            } else if !presentation.key_operations_requested {
                let _ = writeln!(out, "key operations: not recorded; add --key-operations");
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
            let cause = (observations.reason == "bootstrap_unavailable")
                .then(|| key_operations_refusal_cause(presentation))
                .flatten();
            let plain = (cause.as_deref())
                .unwrap_or_else(|| key_observation_plain_reason(observations.reason));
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
        if let Some(sentence) = key_operations_sentence(presentation, observations) {
            let _ = writeln!(out, "  {sentence}");
        }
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
                            == Some(crate::key_operation_projection::PARTLY_READ_TEMPLATE_REASON)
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
