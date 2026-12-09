//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity/conservative_copy.rs

use super::*;
use crate::discovery::scan::{ScannedEntry, ScannedInterface, ScannedTable};

mod cursor;
mod cursor_bind;
mod inputs;
mod rebind_drains;
mod rebind_reclaim;

pub(crate) use self::cursor::*;
pub(crate) use self::inputs::*;
pub(super) use self::rebind_drains::*;

impl ScannedRebindCursor {}

impl ScannedRebindCursor {
    #[cfg(test)]
    pub(crate) fn reference_current_unpinned_for_test(&self) -> Option<(usize, &[Skipped])> {
        let table = self.module.as_ref()?.tables.get(self.table_pos)?;
        Some((table.unpinned.capacity(), table.unpinned.as_slice()))
    }

    #[cfg(test)]
    pub(crate) fn reference_pending_exports_for_test(
        &self,
        object: PinnedObjectId,
    ) -> Option<&[(String, u64)]> {
        if let Some(module) = &self.reconciled_drain
            && module.object == object
        {
            return module.exports.as_deref();
        }
        self.modules
            .iter()
            .find(|module| module.object == object)
            .map(|module| module.exports.as_ref())
    }
}
