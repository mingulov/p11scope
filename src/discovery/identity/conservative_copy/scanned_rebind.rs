//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/identity/conservative_copy.rs

use super::*;
use crate::discovery::scan::{ScannedEntry, ScannedInterface, ScannedTable};

mod cursor;
mod cursor_bind;
mod inputs;
mod rebind_poll;
mod rebind_reclaim;

pub(crate) use self::cursor::*;
pub(crate) use self::inputs::*;

impl ScannedRebindCursor {
    #[cfg(test)]
    pub(crate) fn reference_current_unpinned_for_test(&self) -> Option<(usize, &[Skipped])> {
        let table = self.module.as_ref()?.tables.get(self.table_pos)?;
        Some((table.unpinned.capacity(), table.unpinned.as_slice()))
    }
}
