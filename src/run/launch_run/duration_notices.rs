//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/launch_run.rs
//!
//! No-duration notices. Lives outside the parent ratchet row;
//! included via `mod`.

use super::DEFAULT_TRACE_MAX_EVENTS;

/// The no-duration notice (SYSPLAN residual F-17): "until interrupted" is
/// only half the story — the event cap still applies, so the notice names
/// the effective default rather than promising unbounded streaming.
pub(in crate::run) fn no_duration_notice() -> String {
    format!(
        "p11scope: no --duration given; trace streams until interrupted (Ctrl-C) or the \
         process exits (event cap still applies: default {DEFAULT_TRACE_MAX_EVENTS} events, \
         --max-events to change)"
    )
}

/// The profile counterpart: no event cap applies to an aggregate
/// capture, so the notice only names the interrupt that ends it.
pub(in crate::run) fn no_profile_duration_notice() -> String {
    "p11scope: no --duration given; profile captures until interrupted (Ctrl-C) or the \
     process exits"
        .to_string()
}
