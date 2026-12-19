//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/retire.rs
//!
//! Detach-quarantine admission predicates. Lives outside the
//! parent ratchet row; included via `mod`.

use super::{BTreeSet, DetachQuarantine, Result, bail};

pub(in crate::attach) fn is_quarantine_stopped(quarantine: &BTreeSet<DetachQuarantine>) -> bool {
    quarantine.contains(&DetachQuarantine::Global)
}

/// Refuse fresh attachment once the Session is stopping or detached: a
/// post-terminal link would silently extend capture past the joined
/// detach a saved completion attests. Refusal (never silent invalidation)
/// is the codebase semantic — static attach inlines the same check, the
/// group rebuild re-checks it after its baseline read, and a new Session
/// is the recovery. Every path that adds a link past static attach
/// funnels through here before touching BPF; idempotent no-ops
/// (already-attached dedup) still succeed.
pub(in crate::attach) fn stopped_attachment_admission(
    mutation_stopped: bool,
    path: &str,
) -> Result<()> {
    if mutation_stopped {
        bail!("{path} attachment refused while Session is stopping or detached");
    }
    Ok(())
}
