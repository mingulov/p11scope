//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! Whether a slot may be narrowed to count-only in place.

use super::*;

owned_state! {
    pub(super) struct CountOnly {
        /// In-place downgrade slots whose latest refusal may have left a
        /// set `SLOT_COUNT_ONLY` cell under the unchanged semantic
        /// retained entry ([`InPlaceDowngradeRefusal::disputes_attestation`]):
        /// the identical-entry fast path in [`Session::count_only_switched`]
        /// would otherwise hide them from the switched-semantic refusal.
        /// Sticky and fail-closed: Packet 2's detach+replace owns clearing.
        count_only_disputed: BTreeSet<u32>,
        /// Whether this session armed in-place count-only narrowing at
        /// load (`FLAG_COUNT_ONLY_ARMED` in CONFIG): only armed sessions
        /// downgrade, and only their BPF entries read the switch cells.
        count_only_armed: bool,
    }
}

impl CountOnly {
    pub(super) fn new(armed: bool) -> Self {
        Self {
            count_only_disputed: BTreeSet::new(),
            count_only_armed: armed,
        }
    }

    pub(super) fn armed(&self) -> bool {
        self.count_only_armed
    }

    /// The disputed slots, for the switched-semantic refusal.
    pub(super) fn disputed_slots(&self) -> impl Iterator<Item = u32> + '_ {
        self.count_only_disputed.iter().copied()
    }

    pub(super) fn dispute(&mut self, slot: u32) {
        self.count_only_disputed.insert(slot);
    }
}
