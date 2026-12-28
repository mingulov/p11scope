//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

/// One filed pin-omission gap awaiting capture-end settlement: the
/// provenance to re-identify the planned object, the identity baseline
/// to re-observe, the per-module loss surfaces snapshotted at omission,
/// and the commit-observed heal state below. The window proves healed
/// only when a canonical committed-state observation (live-candidate
/// commit, projection merge, or final settle — never an uncommitted
/// candidate store) saw the baseline identity pinned after the
/// omission, that identity never wavered, and no per-module loss
/// surface moved. Nothing here reads end-state plan rows: retired rows
/// leave the live plan while their rendered history and sticky loss
/// records persist.
#[derive(Debug, Clone)]
pub(super) struct PinOmissionWindow {
    pub(super) provenance: PinGapProvenance,
    pub(super) history_key: (String, String),
    pub(super) omitted_ns: u64,
    pub(super) baseline: OmissionBaseline,
    /// The module's entry-loss records at filing, as (subject, reason):
    /// full records, so a replacement masks nothing. Count-only in the
    /// note; the proof compares sets.
    pub(super) entries_skipped: BTreeSet<(String, String)>,
    /// The module's history-skip records at filing (occurrence to
    /// record). A skip is also taken back when a process shows the function
    /// that a file only names. It can go and come back between two looks, but
    /// it is the same record then: equal maps mean that nothing new is missing.
    pub(super) history_skips: BTreeMap<DecodedOccurrence, Skipped>,
    /// The module's refusal record at filing, if any: refusals replace
    /// (prefix over whole), so the boolean was unsound; the full record
    /// is compared.
    pub(super) refusal: Option<(Skipped, plan::RefusalKind)>,
    /// The module's lowering record at filing, if any: lowerings are a
    /// high-water mark, so the full record is compared.
    pub(super) lowering: Option<Skipped>,
    /// Latched once any sweep saw a loss surface differ from its filing
    /// snapshot, in any direction: a loss that arrives and withdraws
    /// mid-window still moved, so the skip stands.
    pub(super) loss_moved: bool,
    /// Latched once any sweep saw a pin with a baseline file's maps key
    /// but a different full identity (changed bytes, touch, bind-mount
    /// re-pin): the file was not stable across the window, so a
    /// recorded rejoin is stale and the skip stands. Absence never
    /// latches (retirement after a rejoin still proves the heal).
    pub(super) identity_diverged: bool,
    /// First committed-state observation that saw the baseline identity
    /// pinned after the omission, if any. None means the pin never
    /// came back.
    pub(super) rejoined: Option<PinRejoin>,
    /// Dropped-slot windows only: the first committed-state observation
    /// that saw the publisher module's baseline pinned after the omission.
    pub(super) module_rejoined: Option<PinRejoin>,
    /// Entry-loss records from the last committed state that still carried
    /// the row (the omission snapshot while the row was never seen
    /// again): entry losses land on live plan rows, so the last
    /// sighting bounds the window; the unobserved tail past retirement
    /// carries no live claimant to lose entries for.
    pub(super) last_seen_entries_skipped: BTreeSet<(String, String)>,
    /// False once any committed-state observation saw the module row
    /// re-keyed to a different file. Slots carry no key baseline, so
    /// only module rows move this.
    pub(super) key_stable: bool,
}
