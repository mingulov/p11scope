//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/handoff_seal.rs
//!
//! Quiesce-failure combiner. Lives outside the parent ratchet
//! row; included via `mod`.

use super::{Result, also_failed};

/// Settles a quiesce-block failure the way a capture-loop failure
/// settles: the owned child still gets pause cleanup and policy
/// settlement (with the loop's real end, so a `--duration` handoff
/// survives a quiesce failure), producers still detach, and every error
/// — quiesce, loop, settlement, detach — is retained. Settlement and
/// detach run through context callbacks (like `finish_capture_with`) so
/// ordinary tests drive the real combiner without an attach session.
/// Combines a quiesce failure with the settlement, publication and detach
/// outcomes behind it, in that order. A detached-abandon keeps its typed
/// outer layer through `also_failed`, so the exit stays 130.
pub(in crate::run) fn combine_quiesce_failure(
    quiesce: anyhow::Error,
    finish: Result<()>,
    published: Option<Result<()>>,
    detach: Result<()>,
) -> anyhow::Error {
    let mut capture = quiesce;
    if let Err(error) = finish {
        capture = also_failed(capture, error, "owned cleanup/settlement");
    }
    if let Some(Err(error)) = published {
        capture = also_failed(capture, error, "terminal publication");
    }
    if let Err(error) = detach {
        capture = also_failed(capture, error, "detaching capture producers");
    }
    capture
}
