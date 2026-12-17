//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/records/skip.rs
//! Projection matchers (ports of private `render.rs` helpers), split
//! from `src/records/skip.rs`.
use super::*;

/// Split leading ASCII digits. Port of the private `split_leading_digits`
/// in `render.rs`.
pub(super) fn split_leading_digits(text: &str) -> Option<(&str, &str)> {
    let end = text.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    Some((&text[..end], &text[end..]))
}

/// The engine's view-capacity sentence with its configured limit value
/// still in place. Port of the private `is_view_capacity_exhaustion` in
/// `render.rs`: exact prefix, ASCII digits, exact suffix, whole string
/// consumed.
pub(super) fn is_view_capacity_exhaustion(reason: &str) -> bool {
    const PREFIX: &str = "capture process-view capacity ";
    const SUFFIX: &str = " was exhausted; remaining generations were not scanned";
    let Some(rest) = reason.strip_prefix(PREFIX) else {
        return false;
    };
    let Some(value) = rest.strip_suffix(SUFFIX) else {
        return false;
    };
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// The engine's three scan-cap sentences with their count values still in
/// place. Port of the private `is_scan_cap_selection` in `render.rs`.
pub(super) fn is_scan_cap_selection(reason: &str) -> bool {
    // All three open with "{total} processes in scope; ".
    let Some((_, rest)) = split_leading_digits(reason) else {
        return false;
    };
    let rest = match rest.strip_prefix(" processes in scope; ") {
        Some(rest) => rest,
        None => return false,
    };
    // Initial: "discovery selected {selected} for deep scanning by
    // provider rarity (limit {cap}); unselected processes may contain
    // undiscovered providers".
    if let Some(rest) = rest.strip_prefix("discovery selected ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest.strip_prefix(" for deep scanning by provider rarity (limit ") {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == "); unselected processes may contain undiscovered providers";
    }
    // Live: "live discovery selected {selected} new candidate(s) for
    // deep scanning by provider rarity (limit {cap})".
    if let Some(rest) = rest.strip_prefix("live discovery selected ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest.strip_prefix(" new candidate") {
            Some(rest) => rest,
            None => return false,
        };
        // Singular "candidate" or plural "candidates"; both are engine
        // forms (1 vs otherwise). Either suffix is fixed wording.
        let rest = rest.strip_prefix('s').unwrap_or(rest);
        let rest = match rest.strip_prefix(" for deep scanning by provider rarity (limit ") {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == ")";
    }
    // Deferred: "live discovery deferred {deferred} unscanned processes
    // to the periodic reconciliation sweep (limit {cap})".
    if let Some(rest) = rest.strip_prefix("live discovery deferred ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest
            .strip_prefix(" unscanned processes to the periodic reconciliation sweep (limit ")
        {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == ")";
    }
    false
}

/// The engine's newcomer-isolation sentence with its count values
/// still in place. Port of the private `is_newcomer_isolation_deferral`
/// in `render/verdict_matchers.rs`: exact fixed wording plus
/// ASCII-digit counts, whole string consumed.
pub(super) fn is_newcomer_isolation_deferral(reason: &str) -> bool {
    let Some((_, rest)) = split_leading_digits(reason) else {
        return false;
    };
    let rest = match rest.strip_prefix(" new process") {
        Some(rest) => rest,
        None => return false,
    };
    let rest = rest.strip_prefix("es").unwrap_or(rest);
    let rest = match rest.strip_prefix(" pending; tick admitted ") {
        Some(rest) => rest,
        None => return false,
    };
    let Some((_, rest)) = split_leading_digits(rest) else {
        return false;
    };
    let rest = match rest.strip_prefix(" for deep scanning (tick limit ") {
        Some(rest) => rest,
        None => return false,
    };
    let Some((_, rest)) = split_leading_digits(rest) else {
        return false;
    };
    rest == ")"
}

/// Closed allowlist of fixed product-limit skips. Port of the private
/// `limit_skip_reason` in `render.rs`: same arms, same order.
pub(super) fn limit_skip_reason(subject: &str, reason: &str) -> Option<&'static str> {
    if subject == "process view" && is_view_capacity_exhaustion(reason) {
        return Some(PROCESS_VIEW_CAPACITY_EXHAUSTED);
    }
    if (subject == "live loader arming" || subject == "owned initial-set discovery")
        && reason == LOADER_CONTEXT_CAPACITY_EXHAUSTED
    {
        return Some(LOADER_CONTEXT_CAPACITY_EXHAUSTED);
    }
    if subject == "live loader arming" && reason == LOADER_CONTEXT_CHILD_RESERVE {
        return Some(LOADER_CONTEXT_CHILD_RESERVE);
    }
    if subject == "live loader memory discovery" && reason == LOADER_SCAN_LEDGER_EXCEEDED {
        return Some(LOADER_SCAN_LEDGER_EXCEEDED);
    }
    if subject == "post-arm provider discovery" && reason == LOADER_ARM_LEDGER_FULL {
        return Some(LOADER_ARM_LEDGER_FULL);
    }
    if subject == "live discovery work budget"
        && reason == crate::records::deferral::WORK_INTERVAL_GAP_REASON
    {
        return Some(crate::records::deferral::WORK_INTERVAL_GAP_REASON);
    }
    if subject == "live discovery tick"
        && (matches!(
            reason,
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
                | "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick"
        ) || is_newcomer_isolation_deferral(reason))
    {
        return Some(TICK_QUANTUM_DEFERRED);
    }
    if subject == "live discovery tick"
        && reason
            == "new processes pending beyond the tick admission limit; deferred to the next tick"
    {
        return Some(ADMISSION_WINDOW_PENDING);
    }
    if is_scan_cap_selection(reason) {
        return Some(DEEP_SCAN_SELECTION_CAPPED);
    }
    None
}

/// Whether an internal skip is one of the six mid-flight generation
/// pairs. Port of the private `is_mid_flight_pair` in `render.rs`.
pub(super) fn is_mid_flight_pair(subject: &str, reason: &str) -> bool {
    matches!(
        (subject, reason),
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
        ) | (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during inventory preflight",
        ) | (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during post-retirement preflight",
        ) | (
            "live discovery generation",
            "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
        ) | (
            "live discovery record",
            "a structurally valid private terminal record failed exact live resolution",
        ) | (
            "process view",
            "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered",
        )
    )
}

/// Whether a subject names one pid's `/proc/<pid>/mem`. Port of the
/// private `is_mem_open_subject` in `render.rs`.
pub(super) fn is_mem_open_subject(subject: &str) -> bool {
    subject
        .strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/mem"))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether an internal skip is a proven-exit exit-rescan record. Port
/// of the private `is_exit_rescan_pair` in `render.rs`.
pub(super) fn is_exit_rescan_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject) && reason.starts_with(EXIT_RESCAN_ENGINE_REASON)
}

/// Whether an internal skip is a never-proven exit-rescan record. Port
/// of the private `is_exit_rescan_unproven_pair` in `render.rs`.
pub(super) fn is_exit_rescan_unproven_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject) && reason == EXIT_RESCAN_ENGINE_UNPROVEN_REASON
}

/// Whether an internal skip is one of the two no-unique-loader-context
/// pairs. Port of the private `is_loader_context_pair` in `render.rs`.
pub(super) fn is_loader_context_pair(subject: &str, reason: &str) -> bool {
    matches!(
        (subject, reason),
        (
            "live export hook",
            "a refreshed provider had no unique attached loader context",
        ) | (
            "live manifest getter hook",
            "a manifest getter's process had no unique attached loader context",
        )
    )
}
