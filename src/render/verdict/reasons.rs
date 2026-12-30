//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/render/verdict.rs

use super::*;

/// Why a report is partial when nothing proves that the last records were read.
pub(in crate::render) const UNPROVEN_END: &str =
    "end of capture not fully confirmed (last calls may be missing)";

/// Concise text shows at most this many failure reasons per function;
/// verbose lists every distinct code. Shared with the trace tail's
/// per-caller roll-up, so both views bound concise reasons the same way.
pub(crate) const CONCISE_REASONS_PER_FUNCTION: usize = 3;

/// `" — calls may be missing (12 call records lost); names unconfirmed
/// (…)"` — one group per class with a cause, from `ev.gap_classes` —
/// or the unproven-drain sentence when the terminal seal is the only
/// reason. Empty when `COMPLETE`. Concise text is plain words only;
/// verbose pairs each machine name beside its plain words.
pub(in crate::render) fn verdict_reasons(ev: &Evidence, verbose: bool) -> String {
    verdict_reason_body(ev, verbose).map_or_else(String::new, |body| format!(" - {body}"))
}

/// The [`verdict_reasons`] groups without the leading separator, so
/// the coverage line can reuse or replace them. `None` when `COMPLETE`
/// or when no reason renders at all.
pub(in crate::render) fn verdict_reason_body(ev: &Evidence, verbose: bool) -> Option<String> {
    if ev.completeness == "COMPLETE" {
        return None;
    }
    let classes = &ev.gap_classes;
    let mut groups: Vec<String> = [
        ("observation", &classes.observation),
        ("attribution", &classes.attribution),
        ("semantics", &classes.semantics),
    ]
    .into_iter()
    .filter_map(|(label, class)| {
        let fragments = cause_fragments(ev, &class.causes, verbose);
        (!fragments.is_empty()).then(|| {
            format!(
                "{} ({})",
                verdict_group_label(label, class.status, verbose),
                fragments.join(", ")
            )
        })
    })
    .collect();
    if ev.end_unproven() {
        groups.push(if verbose {
            "end of capture not fully confirmed - last calls may be missing \
             (terminal drain unproven)"
                .into()
        } else {
            UNPROVEN_END.into()
        });
    }
    if groups.is_empty() {
        None
    } else {
        Some(groups.join("; "))
    }
}

/// One verdict group's plain label: what the class means for the
/// counts. An unexpected label/status pair renders verbatim so it
/// always surfaces.
pub(in crate::render) fn verdict_group_label(label: &str, status: &str, verbose: bool) -> String {
    let plain = match (label, status) {
        ("observation", "lossy") => "calls may be missing",
        ("attribution", "withheld") => "names unconfirmed",
        ("semantics", "degraded") => "call details degraded",
        _ => return format!("{label} {status}"),
    };
    if verbose {
        format!("{plain} ({label} {status})")
    } else {
        plain.to_string()
    }
}

/// The reducer-state counters the live line aggregates into one
/// "semantic state gaps" fragment.
pub(in crate::render) fn semantic_state_counter(ev: &Evidence, cause: &str) -> Option<u64> {
    Some(match cause {
        "process_tracking_failures" => ev.process_tracking_failures,
        "process_tracking_evictions" => ev.process_tracking_evictions,
        "state_reconciliations" => ev.state_reconciliations,
        "session_cancel_ambiguities" => ev.session_cancel_ambiguities,
        "session_cancel_unknown_flags" => ev.session_cancel_unknown_flags,
        "operation_state_imports" => ev.operation_state_imports,
        "auth_state_ambiguities" => ev.auth_state_ambiguities,
        "async_target_failures" => ev.async_target_failures,
        "async_orphans" => ev.async_orphans,
        "async_duplicates" => ev.async_duplicates,
        "async_evictions" => ev.async_evictions,
        "fork_state_ambiguities" => ev.fork_state_ambiguities,
        "semantic_state_drops" => ev.semantic_state_drops,
        "pending_at_end" => ev.pending_at_end,
        _ => return None,
    })
}

/// The concise identity-refusal fragment: the counter counts refusal
/// attempts — including repeats for one leader — not distinct
/// processes. Shared by the kernel-control cause and the
/// missed-provider-load shortcut, so the shortcut never hides a spent
/// budget behind the pause remedy. `None` while nothing was refused.
pub(in crate::render) fn identity_refusal_fragment(
    control: &crate::metrics::KernelControlEvidence,
) -> Option<String> {
    if control.identity_unavailable == 0 {
        return None;
    }
    let plain = format!(
        "{} {}",
        control.identity_unavailable,
        if control.identity_unavailable == 1 {
            "process identity refusal"
        } else {
            "process identity refusals"
        }
    );
    Some(if control.identity_budget_exhausted {
        format!("{plain} (lifetime budget of {IMAGE_IDENTITY_TICKET_LIMIT} identities spent)")
    } else {
        plain
    })
}

/// One ring's measured unexplained remainder: records the kernel
/// submitted that userspace neither consumed nor finds queued. Zero
/// when the ring has no account or the remainder is unmeasured: an
/// unknown remainder is unknown, never a gap.
pub(in crate::render) fn ring_unexplained(account: &Option<RingAccountEvidence>) -> u64 {
    account
        .as_ref()
        .and_then(|account| account.unexplained)
        .unwrap_or(0)
}

/// Whether the pause-partial and loader-discovery rows fold into one:
/// every loader root is the unconfirmed hold's unproven timing (no
/// arming, strategy or state root), every recorded load resolved
/// benignly (covering the pause-exempt owned child), and the
/// member-stop backstop held at least one provider mapper until
/// attach with none resumed unattached and no learned-file row
/// anywhere. The backstop proof is at-least-one per capture, not per
/// counted load: the folded row's count rides `pause_partial` while
/// proven holds are counted separately in `member_stop_attached`. The
/// verdict and the JSON causes never fold, only the text rows.
pub(in crate::render) fn pause_loader_backstop_fold(ev: &Evidence) -> bool {
    if ev.pause_partial == 0 || ev.loader_discovery.complete() {
        return false;
    }
    let loader = &ev.loader_discovery;
    if loader.strategies.dlopen_return > 0 || loader.strategies.unavailable > 0 {
        return false;
    }
    if loader.state_read_failures > 0 {
        return false;
    }
    if loader.dlopen_timing.none > 0 || loader.dlopen_timing.known_pre_relocation > 0 {
        return false;
    }
    if loader.initial_set_timing.none > 0 || loader.initial_set_timing.known_pre_relocation > 0 {
        return false;
    }
    if loader.initial_set_capture.none == 0 && loader.initial_set_timing.unproven == 0 {
        return false;
    }
    if loader.benign_hits != loader.hits {
        return false;
    }
    if ev.member_stop_attached == 0 || ev.member_stop_unattached > 0 {
        return false;
    }
    if ev
        .skipped
        .iter()
        .any(|skip| skip.name == LEARNED_SKIP_SUBJECT)
    {
        return false;
    }
    true
}
