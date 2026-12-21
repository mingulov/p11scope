//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/native_retirement.rs

use super::*;

// Process-local cache identity only: never Session/Q/pool/detach authority.
pub(super) static COLLECTED_INPUT_ISSUED: AtomicU64 = AtomicU64::new(0);

pub(crate) struct RetainedRetirementInput {
    pub(super) removed: Vec<Slot>,
    pub(super) storage: ResourceLease,
    pub(super) identity: NonZeroU64,
}

pub(crate) struct RetainedRetirementInputRefusal {
    pub(super) removed: Vec<Slot>,
    pub(super) storage: ResourceLease,
}

impl RetainedRetirementInput {
    pub(crate) fn from_reserved_removed(
        removed: Vec<Slot>,
        storage: ResourceLease,
    ) -> std::result::Result<Self, RetainedRetirementInputRefusal> {
        Self::from_reserved_removed_with_issuer(removed, storage, &COLLECTED_INPUT_ISSUED)
    }

    pub(super) fn from_reserved_removed_with_issuer(
        removed: Vec<Slot>,
        storage: ResourceLease,
        issuer: &AtomicU64,
    ) -> std::result::Result<Self, RetainedRetirementInputRefusal> {
        match issuer.try_update(Ordering::Relaxed, Ordering::Relaxed, |issued| {
            issued.checked_add(1)
        }) {
            Ok(previous) => Ok(Self {
                removed,
                storage,
                identity: NonZeroU64::new(previous + 1).expect("checked nonzero input identity"),
            }),
            Err(_) => Err(RetainedRetirementInputRefusal { removed, storage }),
        }
    }

    pub(crate) fn into_removed(self) -> (Vec<Slot>, ResourceLease) {
        (self.removed, self.storage)
    }

    pub(crate) fn removed_is_empty(&self) -> bool {
        self.removed.is_empty()
    }
}

impl RetainedRetirementInputRefusal {
    pub(crate) fn into_removed(self) -> (Vec<Slot>, ResourceLease) {
        (self.removed, self.storage)
    }
}

impl std::fmt::Debug for RetainedRetirementInputRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RetainedRetirementInputRefusal(<original owners retained>)")
    }
}
