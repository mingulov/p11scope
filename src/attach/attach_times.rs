//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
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
        /// Attached, but every call is still thrown away: private counters are
        /// switched on together, some milliseconds after their hooks are set.
        /// Slot, attach point and when its attach began.
        not_counting: Vec<(u32, crate::plan::AttachKey, Option<u64>)>,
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

    pub(super) fn attached_not_counting(
        &mut self,
        slot: u32,
        key: crate::plan::AttachKey,
        began: Option<u64>,
    ) {
        self.not_counting.push((slot, key, began));
    }

    /// The counters of `slots` are on since before `now`: only from here on is
    /// every call counted. Others that waited were taken back and never count.
    pub(super) fn counting(&mut self, slots: std::ops::Range<u32>, now: Option<u64>) {
        let waited = std::mem::take(&mut self.not_counting);
        let Some(now) = now else { return };
        for (slot, key, began) in waited {
            if slots.contains(&slot) {
                self.slot_attached(slot, now);
                self.point_attached(key, began, now);
            }
        }
    }

    pub(super) fn slot(&self, slot: u32) -> Option<u64> {
        self.slot_attached_at.get(&slot).copied()
    }

    /// When the last function of this file got its first hook.
    pub(super) fn last_point_of(
        &self,
        object: crate::discovery::identity::PinnedObjectId,
    ) -> Option<u64> {
        let points = self.key_first_attach.iter();
        points
            .filter(|(key, _)| key.object == object)
            .map(|(_, (_, at))| *at)
            .max()
    }

    pub(super) fn point(&self, key: &crate::plan::AttachKey) -> Option<(Option<u64>, u64)> {
        self.key_first_attach.get(key).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Calls between the hook and the switch are not counted, so a report that
    /// gave the time of the hook would call them counted.
    #[test]
    fn a_private_counter_counts_from_its_switch_and_not_from_its_hook() {
        let mut times = AttachTimes::default();
        let point = |file_offset| crate::plan::AttachKey {
            object: crate::discovery::identity::PinnedObjectId(0),
            file_offset,
        };
        times.attached_not_counting(0, point(16), Some(5));
        times.attached_not_counting(1, point(32), Some(6));
        assert_eq!((times.slot(0), times.point(&point(16))), (None, None));
        times.counting(0..2, Some(40));
        assert_eq!(times.slot(0), Some(40));
        assert_eq!(times.point(&point(32)), Some((Some(6), 40)));
        times.attached_not_counting(2, point(48), Some(7));
        assert_eq!(times.slot(2), None, "its own switch comes later");
        times.counting(2..3, Some(90));
        assert_eq!((times.slot(1), times.slot(2)), (Some(40), Some(90)));
    }

    /// The hooks of a library whose switch was taken back never counted: the
    /// switch of the next library is not theirs.
    #[test]
    fn the_next_switch_says_nothing_of_hooks_that_were_taken_back() {
        let mut times = AttachTimes::default();
        let point = |file_offset| crate::plan::AttachKey {
            object: crate::discovery::identity::PinnedObjectId(0),
            file_offset,
        };
        times.attached_not_counting(0, point(16), Some(5));
        times.attached_not_counting(1, point(32), Some(6));
        times.counting(1..2, Some(40));
        assert_eq!((times.slot(0), times.point(&point(16))), (None, None));
        assert_eq!(times.slot(1), Some(40));
    }
}
