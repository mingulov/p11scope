//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/handoff.rs
//!
//! Terminal watch-close boundary. Lives outside the parent
//! ratchet row; included via `mod`.

/// The terminal watch-close boundary (packet 6.13 round-2, F3): the first
/// effective STOP when the gate recorded one, else the loop-end stamp. The
/// minimum wins, so a later publication sample never extends the published
/// interval past the earliest stop. A stop requested at an unknown instant
/// stays unknown (round-3 re-audit finding 2): the blind tail is never
/// backfilled with a later request or the loop-end sample.
pub(in crate::run) fn prearm_stop_ns(
    first_stop: crate::attach::FirstStop,
    loop_end_ns: Option<u64>,
) -> Option<u64> {
    use crate::attach::FirstStop;
    match (first_stop, loop_end_ns) {
        (FirstStop::Known(first), Some(loop_end)) => Some(first.min(loop_end)),
        (FirstStop::Known(first), None) => Some(first),
        (FirstStop::NotRequested, loop_end) => loop_end,
        (FirstStop::Unknown, _) => None,
    }
}
