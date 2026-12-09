//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

use super::*;
use std::ops::Bound::{Excluded, Unbounded};

mod cursor_advance;
mod cursor_reclaim;
mod retire;
mod selection;
mod walker;

pub(crate) use self::retire::*;
pub(crate) use self::selection::*;
pub(crate) use self::walker::*;

impl PinnedConservativeCursor {
    #[cfg(test)]
    pub(super) fn retained_reclaim_file_for_test(
        &self,
        id: PinnedObjectId,
    ) -> Option<(u8, Option<RawFd>)> {
        let entry = self.reclaim_entry.as_ref().filter(|entry| entry.id == id)?;
        Some((
            entry.field,
            entry.file.as_ref().map(|file| file.as_raw_fd()),
        ))
    }

    #[cfg(test)]
    pub(super) fn retained_exports_for_test(&self, id: PinnedObjectId) -> Option<&[(String, u64)]> {
        if let Some(entry) = &self.reclaim_entry
            && entry.id == id
        {
            return entry.exports.as_deref();
        }
        self.output
            .as_ref()?
            .by_id
            .get(&id)
            .map(|entry| entry.exports.as_ref())
    }

    #[cfg(test)]
    pub(super) fn installed_state_for_test(&self) -> (bool, bool) {
        (self.phase == Phase::Installed, self.rebind_owner.is_none())
    }

    #[cfg(test)]
    pub(super) fn installed_output_for_test(&self) -> Option<&PinnedObjects> {
        (self.phase == Phase::Installed)
            .then_some(self.output.as_ref())
            .flatten()
    }
}

pub(crate) use scanned_rebind::{
    InstalledModulesBacking, RetainedScannedInputs, ScannedInputMeasure, ScannedRebindCursor,
};

mod scanned_rebind;

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn file_share_release_requires_actual_live_alias() {
        let (_dir, source, _) = super::super::tests::conservative_cursor_fixture();
        let (id, original) = source.by_id.first_key_value().unwrap();
        let id = *id;
        let actual_fd = original.file.as_raw_fd();
        let mut independent = source.clone();
        let reopened = std::fs::File::open(&original.path).unwrap();
        assert_ne!(reopened.as_raw_fd(), actual_fd);
        assert_eq!(pin_of(&reopened).unwrap(), original.pin);
        independent.by_id.get_mut(&id).unwrap().file = TableHandle::for_test(Arc::new(reopened));
        let mut wrong = source.clone();
        let different = source
            .by_id
            .range((Excluded(id), Unbounded))
            .next()
            .unwrap()
            .1;
        wrong.by_id.get_mut(&id).unwrap().file = different.file.clone();
        let mut entry = EntryReclaim::new(id, original.clone());
        for _ in 0..4 {
            assert!(!entry.advance(None).unwrap());
        }
        assert_eq!(
            entry.field, 4,
            "actual leaf progress reached the file share"
        );
        for borrowed in [None, Some(&independent), Some(&wrong)] {
            assert!(matches!(
                entry.advance(borrowed),
                Err(GraphRefusal::Identity)
            ));
            assert_eq!(entry.field, 4);
            assert!(
                entry
                    .file
                    .as_ref()
                    .is_some_and(|file| file.as_raw_fd() == actual_fd)
            );
            // SAFETY: F_GETFD observes this actual owned descriptor only.
            assert!(unsafe { libc::fcntl(actual_fd, libc::F_GETFD) } >= 0);
        }
        assert!(!entry.advance(Some(&source)).unwrap());
        assert_eq!(entry.field, 5);
        assert!(entry.file.is_none());
        // The borrowed SAME Arc remains live after releasing our share.
        assert!(unsafe { libc::fcntl(actual_fd, libc::F_GETFD) } >= 0);
    }
}
