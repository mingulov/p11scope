//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Programs whose calls a tick could not follow with a scan.

use super::*;
use crate::semantics_objects::journal::joint_driver::RawQuantumIdentity;

/// One library in one program: task, exec and file.
pub(super) type JoinedKey = (u64, u64, u32);
/// What a scan needs: image, endpoint, attachment slot and process.
pub(super) type JoinedInterest = (ImageIdentity, Endpoint, u32, u32);

owned_state! {
    /// Calls are counted under a key only with a scan in the same collection,
    /// and a key history starts only from a scan in the collection of the first
    /// call. A tick scans a few programs; the others are kept here for the next
    /// tick of that collection, which does not end before.
    pub(super) struct ScansLeft {
        quantum: Option<RawQuantumIdentity>,
        left: BTreeMap<JoinedKey, JoinedInterest>,
    }
}

impl ScansLeft {
    pub(super) fn new() -> Self {
        Self {
            quantum: None,
            left: BTreeMap::new(),
        }
    }

    /// The programs left over in this same collection. Those of another one
    /// are too late: a scan now would start their history with a wrong count.
    pub(super) fn take(
        &mut self,
        quantum: Option<RawQuantumIdentity>,
    ) -> BTreeMap<JoinedKey, JoinedInterest> {
        let left = std::mem::take(&mut self.left);
        if quantum.is_some() && self.quantum == quantum {
            left
        } else {
            BTreeMap::new()
        }
    }

    pub(super) fn keep(
        &mut self,
        quantum: Option<RawQuantumIdentity>,
        left: BTreeMap<JoinedKey, JoinedInterest>,
    ) {
        self.quantum = quantum;
        self.left = if quantum.is_some() {
            left
        } else {
            BTreeMap::new()
        };
    }

    pub(super) fn left(&self) -> usize {
        self.left.len()
    }
}
