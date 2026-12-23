//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! When coverage began: the session, each slot and each attach point. First
//! wins; nothing is ever removed.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct AttachTimes {
        /// CLOCK_MONOTONIC reading when the session became fully attached
        /// (T2, G-14): `None` until `note_attach_complete` runs at loop entry,
        /// so a session that never reached its loop reports no attach time —
        /// never 0, never an estimate.
        attach_mono_ns: Option<u64>,
        /// Per-slot attach-complete instants (packet 6.13, R2-D1-5): the first
        /// real per-slot completion stamp per slot, retained from every
        /// `attach_targets` call. First wins: re-attachment never rewrites the
        /// instant coverage began. Detach never removes these: they are
        /// historical facts, and capture-held ordering evidence reads them.
        slot_attached_at: BTreeMap<u32, u64>,
        /// The first real attach per attach point (object, file offset), across
        /// every slot that ever held it: the instant that `attach_targets` call
        /// began (no call entered before it can be counted) and its
        /// attach-complete stamp (every call entered after it is counted). A
        /// probe replaced mid-capture gets a new slot (and a new
        /// `slot_attached_at` entry) but keeps this first attach. First wins;
        /// detach never removes it.
        key_first_attach: BTreeMap<crate::plan::AttachKey, (Option<u64>, u64)>,
    }
}

impl AttachTimes {
    pub(super) fn note_complete(&mut self, now: Option<u64>) {
        self.attach_mono_ns = now;
    }

    pub(super) fn complete_ns(&self) -> Option<u64> {
        self.attach_mono_ns
    }

    pub(super) fn slot_attached(&mut self, slot: u32, stamp: u64) {
        self.slot_attached_at.entry(slot).or_insert(stamp);
    }

    pub(super) fn point_attached(
        &mut self,
        key: crate::plan::AttachKey,
        began: Option<u64>,
        stamp: u64,
    ) {
        self.key_first_attach.entry(key).or_insert((began, stamp));
    }

    pub(super) fn slot(&self, slot: u32) -> Option<u64> {
        self.slot_attached_at.get(&slot).copied()
    }

    pub(super) fn point(&self, key: &crate::plan::AttachKey) -> Option<(Option<u64>, u64)> {
        self.key_first_attach.get(key).copied()
    }
}
