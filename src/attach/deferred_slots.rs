//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! Whether every deferred group slot was terminally submitted.

use super::*;

owned_state! {
    #[derive(Default)]
    pub(super) struct DeferredSlots {
        /// Removed members of partially covered shared-Multi groups. Their
        /// links stay in `links` until the terminal detach closes them; every
        /// selective mutation guard refuses while this is nonempty, and the
        /// native mint requires these slots proven terminally submitted.
        deferred_group_slots: BTreeSet<u32>,
        /// Slots of the links the terminal detach actually submitted. The
        /// mint proves `deferred_group_slots` against this set.
        submitted_terminal_slots: BTreeSet<u32>,
    }
}

impl DeferredSlots {
    pub(super) fn is_empty(&self) -> bool {
        self.deferred_group_slots.is_empty()
    }

    pub(super) fn slots(&self) -> &BTreeSet<u32> {
        &self.deferred_group_slots
    }

    /// Lent to the collected group deferral, which adds the members it removes.
    pub(super) fn slots_mut(&mut self) -> &mut BTreeSet<u32> {
        &mut self.deferred_group_slots
    }

    pub(super) fn submitted(&mut self, slots: impl IntoIterator<Item = u32>) {
        self.submitted_terminal_slots.extend(slots);
    }

    pub(super) fn proven(&self) -> bool {
        deferred_slots_proven(&self.deferred_group_slots, &self.submitted_terminal_slots)
    }
}
