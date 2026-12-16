//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/verdict.rs
//!
//! Reason-shape matchers for the verdict fold: count-bearing producer
//! sentences normalize to their finite public reasons here.

/// The tick deep-scan quantum's finite public reason: a tick that
/// exhausted its deep-scan budget deferred its remaining views
/// (refreshed views or still-unadmitted newcomers) to the next tick.
pub(super) const TICK_QUANTUM_DEFERRED: &str =
    "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick";
/// The tick admission window's finite public reason: newcomers
/// pending beyond the tick's admission budget, held at the window
/// and deferred to the next tick. Newcomer isolation is quantum-
/// caused and folds to the quantum reason, never here.
pub(super) const ADMISSION_WINDOW_PENDING: &str =
    "tick admission window exhausted; pending new processes were deferred to the next tick";

/// Split leading ASCII digits: `Some((digits, rest))` when non-empty,
/// else `None`. A path can never satisfy the digit prefix, so the
/// values that normalize out are counts alone, never target data.
pub(super) fn split_leading_digits(text: &str) -> Option<(&str, &str)> {
    let end = text.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    Some((&text[..end], &text[end..]))
}

/// The engine's three scan-cap sentences with their count values still
/// in place: initial discovery, live selection, and live deferral.
/// Each is exact fixed wording plus ASCII-digit counts, whole string
/// consumed. Anything appended, prepended or non-numeric fails.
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
/// still in place: "{pending} new process(es) pending; tick admitted
/// {admitted} for deep scanning (tick limit {limit})". Exact fixed
/// wording plus ASCII-digit counts, whole string consumed. Either
/// number suffix is fixed wording (the scan-cap precedent); anything
/// appended, prepended or non-numeric fails — a path can never
/// satisfy this, so the values that normalize out are counts alone,
/// never target data.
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
