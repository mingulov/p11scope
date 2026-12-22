//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

#[cfg(test)]
use super::*;

#[cfg(test)]
impl Engine {
    pub(crate) fn view_log(&self) -> &[ViewLogEntry] {
        &self.view_table.view_log
    }

    pub(in crate::discovery::engine) fn view_log_owner(&self, view: ProcessViewId) -> ViewLogOwner {
        if self
            .publish
            .modules
            .iter()
            .any(|module| module.scanned.view == view)
        {
            ViewLogOwner::Owned
        } else {
            ViewLogOwner::Ambient
        }
    }

    pub(in crate::discovery::engine) fn view_log_armed(&self, view: ProcessViewId) -> ViewLogArmed {
        if self.loader_registry.ids_for_view(view).is_empty() {
            ViewLogArmed::Unarmed
        } else {
            ViewLogArmed::Armed
        }
    }
}
