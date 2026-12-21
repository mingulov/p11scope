//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// Which defer-whole tail a waited scan files (N1, controller 17:27,
/// I3 scope): unanimous pre-emptive stops keep their tails, any
/// real handle-exhaustion wait keeps the fd tail, and any other
/// waited scan names its typed wait cause instead of guessing
/// fd-exhaustion from the gap text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeferWholeTail {
    /// Every wait is a reserve stop: nothing filled, the guard
    /// tripped first.
    Reserve,
    /// Every wait is a library-handle budget stop.
    Budget,
    /// A handle-exhaustion wait (or no typed cause at all): the
    /// legacy fd-table-exhausted tail.
    Handles,
    /// Name this capture-budget cause.
    Cause(WaitCause),
}

/// Selects the defer-whole tail from the typed wait causes a scan
/// recorded, in scan order. Pre-emptive stops break the pin loop,
/// so they sort last; mixed capture-budget waits name the first
/// cause. Empty causes fall back to the legacy text decision at the
/// call site.
pub(super) fn defer_whole_tail(causes: &[WaitCause]) -> DeferWholeTail {
    if causes.is_empty() {
        return DeferWholeTail::Handles;
    }
    if causes
        .iter()
        .all(|cause| matches!(cause, WaitCause::ReserveStop))
    {
        return DeferWholeTail::Reserve;
    }
    if causes
        .iter()
        .all(|cause| matches!(cause, WaitCause::BudgetStop))
    {
        return DeferWholeTail::Budget;
    }
    if causes
        .iter()
        .any(|cause| matches!(cause, WaitCause::HandleExhaustion))
    {
        return DeferWholeTail::Handles;
    }
    match causes.iter().find(|cause| {
        !matches!(
            cause,
            WaitCause::HandleExhaustion | WaitCause::ReserveStop | WaitCause::BudgetStop
        )
    }) {
        Some(cause) => DeferWholeTail::Cause(*cause),
        // Mixed pre-emptive stops only: the legacy fd text, as today.
        None => DeferWholeTail::Handles,
    }
}

/// The defer-whole head text naming one wait cause. Handle-class
/// causes keep their dedicated tails and never reach here through
/// [`defer_whole_tail`]; their arms stay as the defensive mapping.
pub(super) fn defer_whole_cause_head(cause: WaitCause) -> &'static str {
    match cause {
        WaitCause::IoCeiling => "capture attempted-I/O ceiling reached while reading a library",
        WaitCause::WorkCeiling => "capture discovery work ceiling reached while scanning a library",
        WaitCause::Deadline => "capture discovery deadline reached while scanning a library",
        WaitCause::ClockUnavailable => "monotonic clock read failed while scanning a library",
        WaitCause::TableWindowCeiling => {
            "discovery window table decode allowance reached while scanning a library"
        }
        WaitCause::InterfaceWindowCeiling => {
            "discovery window interface decode allowance reached while scanning a library"
        }
        WaitCause::HandleExhaustion => "fd table exhausted while opening a library",
        WaitCause::ReserveStop => "capture file-descriptor reserve exhausted",
        WaitCause::BudgetStop => "capture library-handle budget exhausted",
        WaitCause::ParkRefused => "capture resource pool refused the mount-table park",
    }
}
