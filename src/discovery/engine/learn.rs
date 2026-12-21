//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

mod file_learning;
mod harvest;
mod learned_settlement;
mod learned_stats;
mod owned_learn;

/// The already-staged key for one owned-learn proof: the proving
/// file's digest plus the raw observation (mount namespace, maps
/// key, path). See `owned_learned_staged`.
pub(super) type OwnedLearnedKey = (String, crate::process::MountNamespaceId, ObjectKey, String);

/// What one [`Engine::stage_learned_file`] call did: terminal
/// (staged, refused past the cap, or settled through another path —
/// the key is noted either way) or failed duplicating/statting the
/// held file (nothing noted, so a later proof re-attempts).
/// Deferred callers refuse a failure loudly (the popped proof cannot
/// regenerate); fresh proofs regenerate next apply, so their caller
/// ignores it.
pub(super) enum LearnedStageOutcome {
    Terminal,
    CloneFailed,
    StatFailed,
}

/// The already-staged key for one proof, resolved in the proof's own
/// source store (the draining call's pins for fresh proofs, the
/// stashed proving pins for deferred ones): the proving file's
/// digest plus the raw observation. Store-local numeric ids never
/// enter the key (see `owned_learned_staged`). `None` when the
/// proving file carries no digest: an empty digest proves nothing
/// (two generations of one locus would share one `""` key), so
/// unhashed proofs bypass the staged set in both directions and pay
/// one duplicate/stat per attempt under the stride instead of ever
/// false-skipping.
pub(super) fn owned_learn_key(
    source: &PinnedObjects,
    proof: &OwnedLearnProof,
) -> Option<OwnedLearnedKey> {
    let digest = source
        .summary(proof.object)
        .map(|summary| summary.sha256.to_string())
        .filter(|digest| !digest.is_empty())?;
    Some((
        digest,
        proof.module.mount_namespace,
        proof.module.key,
        proof.module.path.clone(),
    ))
}

/// One paced-out owned-learn proof held past its scan (F4): the proof
/// shell plus the proving view's retained pin (shared `Arc`, no FD
/// dup) plus the proving scan's proof-scoped pins (shared `Rc`, no
/// new FDs; the engine is tick-synchronous, so a thread-share type
/// would lie). The pin keeps the pidfd open, so a later drain names
/// the exact proving generation under credit even after the member
/// exits — a recycled pid is never named, and an exited loader
/// resolves to the finite unknown exactly as a live naming would.
/// The stashed pins keep the proven file, so the drain stages and
/// harvests from the proving namespace no matter which store the
/// draining call passes (scan-local ids never cross stores). The
/// proving view's owned-child-ness and retention are snapshotted at
/// defer time: the numeric view id may recycle before the drain, and
/// a recycled id must never drop the proof or silence its first-use
/// row. Bounded by [`OWNED_LEARN_DEFERRED_CAP`]; past it excess
/// proofs refuse loudly with counted loss instead of queueing.
pub(super) struct DeferredOwnedLearn {
    pub(super) proof: OwnedLearnProof,
    pub(super) pin: std::sync::Arc<crate::process::PidPin>,
    pub(super) scan_pins: std::rc::Rc<PinnedObjects>,
    pub(super) is_direct_child: bool,
    pub(super) proving_retained: bool,
}

/// How many paced-out watch proofs wait past their scan (two
/// strides of backlog). Each holds one shared pidfd pin against
/// the member's exit; past this the excess refuses loudly with
/// counted loss (never silent).
pub(super) const OWNED_LEARN_DEFERRED_CAP: usize = 128;

/// Names the loader behind a run-tree proof through the proving
/// view's pidfd: the exe link is read only while the pinned
/// generation provably still lives, so an exited-and-recycled pid
/// is never named. A pin without a pidfd (start-time fallback
/// custody) or an exited loader resolves to the finite unknown.
pub(super) fn loader_name_for_proving_view(
    view: &ProcessView,
) -> (Option<String>, Option<&'static str>) {
    match view.retained_pin().pidfd() {
        Ok(pidfd) => crate::fanotify::loader_exe_for_pidfd(pidfd),
        Err(_) => (None, Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON)),
    }
}

mod small_helpers;
#[cfg(test)]
mod test_support;
pub(super) use self::small_helpers::exact_owned_string;
pub(super) use self::small_helpers::skipped_out;
