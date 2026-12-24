//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! May the links of a session change now? Every answer is given here, and
//! only an answer opens the list: the methods that change it ask for one.

use super::*;

/// Leave to put links of slots in.
pub(in crate::attach) struct MayComeIn(());
/// Leave to take links out.
pub(in crate::attach) struct MayLeave(());
/// Leave to take a whole attach group out and to put its healthy members
/// back at once.
pub(in crate::attach) struct MayRebuild {
    pub(in crate::attach) out: MayLeave,
    pub(in crate::attach) back: MayComeIn,
}
/// Leave to hand every link over at the end of the session.
pub(in crate::attach) struct MayHandOver(());

impl LinkBook {
    /// A hook that is still on its way out can count a call of the same slot
    /// a second time, so nothing comes in before the last one is off. A
    /// request without targets is never refused, and it opens nothing.
    pub(in crate::attach) fn may_come_in(
        &self,
        targets: &[Slot],
        stopped: bool,
    ) -> Result<Option<MayComeIn>> {
        if targets.is_empty() {
            return Ok(None);
        }
        refuse_stopped(stopped)?;
        anyhow::ensure!(
            !self.native.blocking(),
            "no hook comes in while a global retirement is pending or uncertain"
        );
        self.refuse_deferred()?;
        Ok(Some(MayComeIn(())))
    }

    /// An ordinary global retirement is no obstacle: its links have left the
    /// list already.
    pub(in crate::attach) fn may_leave(&self) -> Result<MayLeave> {
        self.refuse_collected()?;
        self.refuse_deferred()?;
        Ok(MayLeave(()))
    }

    /// The members that come back never left through the worker, so a global
    /// retirement of other slots is no obstacle here either.
    pub(in crate::attach) fn may_rebuild(&self, stopped: bool) -> Result<MayRebuild> {
        let out = self.may_leave()?;
        refuse_stopped(stopped)?;
        Ok(MayRebuild {
            out,
            back: MayComeIn(()),
        })
    }

    /// The worker holds one global retirement at a time.
    pub(in crate::attach) fn may_retire(&self) -> Result<MayLeave> {
        anyhow::ensure!(
            !self.native.blocking(),
            "an earlier global retirement is pending or uncertain"
        );
        self.may_leave()
    }

    /// Deferred members are no obstacle: this is what closes them.
    pub(in crate::attach) fn may_hand_over(&self) -> Result<MayHandOver> {
        self.refuse_collected()?;
        Ok(MayHandOver(()))
    }

    /// For a session that is dropped: gives a collected retirement up and
    /// leaves the rest to the caller. Nobody is left who could wait.
    pub(in crate::attach) fn abandon(
        &mut self,
        worker: Option<&CleanupWorker>,
        transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
    ) -> MayHandOver {
        self.native
            .abandon_collected_with(&self.links, worker, transfer);
        MayHandOver(())
    }

    fn refuse_collected(&self) -> Result<()> {
        anyhow::ensure!(
            !self.native.collected_blocking(),
            "a collected retirement owns the hooks"
        );
        Ok(())
    }

    fn refuse_deferred(&self) -> Result<()> {
        anyhow::ensure!(
            self.deferred.is_empty(),
            "a collected group deferral owns the removals"
        );
        Ok(())
    }
}

fn refuse_stopped(stopped: bool) -> Result<()> {
    anyhow::ensure!(
        !stopped,
        "no hook comes in while Session is stopping or detached"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot() -> Slot {
        Slot {
            index: 0,
            descriptor_index: 0,
            object: PinnedObjectId(0),
            object_path: "/owned-provider.so".into(),
            file_offset: 0x80,
            names: vec!["C_Initialize".into()],
            aliased: false,
            semantics: crate::kinds::DESCRIPTORS[0],
            semantic_authorized: false,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![],
        }
    }

    /// come in, leave, rebuild, retire through the worker, hand over
    fn answers(book: &LinkBook, stopped: bool) -> [bool; 5] {
        [
            book.may_come_in(&[slot()], stopped).is_ok(),
            book.may_leave().is_ok(),
            book.may_rebuild(stopped).is_ok(),
            book.may_retire().is_ok(),
            book.may_hand_over().is_ok(),
        ]
    }

    #[test]
    fn a_quiet_book_allows_every_change() {
        assert_eq!(answers(&LinkBook::new(), false), [true; 5]);
    }

    #[test]
    fn a_stopped_session_takes_no_hook_in() {
        let book = LinkBook::new();
        assert_eq!(answers(&book, true), [false, true, false, true, true]);
    }

    #[test]
    fn a_global_retirement_keeps_new_hooks_out_only() {
        let mut book = LinkBook::new();
        book.native = native_retirement::NativeRetirement::pending_for_test();
        assert_eq!(answers(&book, false), [false, true, true, false, true]);
    }

    #[test]
    fn a_collected_retirement_holds_the_list() {
        let mut book = LinkBook::new();
        let worker = CleanupWorker::pre_start();
        book.native = native_retirement::NativeRetirement::collecting_for_test(&worker);
        assert_eq!(answers(&book, false), [false; 5]);
    }

    #[test]
    fn deferred_members_wait_for_the_hand_over() {
        let mut book = LinkBook::new();
        book.deferred.slots_mut().insert(0);
        assert_eq!(answers(&book, false), [false, false, false, false, true]);
    }

    #[test]
    fn nothing_to_bring_in_is_never_refused_and_opens_nothing() {
        let mut book = LinkBook::new();
        book.native = native_retirement::NativeRetirement::pending_for_test();
        assert!(matches!(book.may_come_in(&[], true), Ok(None)));
        let quiet = LinkBook::new();
        assert!(matches!(quiet.may_come_in(&[], false), Ok(None)));
        assert!(matches!(quiet.may_come_in(&[slot()], false), Ok(Some(_))));
    }
}
