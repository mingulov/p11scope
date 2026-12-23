//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! The operator's `--attach-backend` and why an `auto` session runs per-offset
//! links (DR-CLASSIC-PID0).

use super::*;

owned_state! {
    pub(super) struct BackendChoice {
        selection: BackendSelection,
        backend_fallback: Option<String>,
    }
}

impl BackendChoice {
    pub(super) fn new() -> Self {
        Self {
            selection: BackendSelection::Auto,
            backend_fallback: None,
        }
    }

    pub(super) fn selection(&self) -> BackendSelection {
        self.selection
    }

    pub(super) fn fallback(&self) -> Option<&str> {
        self.backend_fallback.as_deref()
    }

    pub(super) fn select(&mut self, selection: BackendSelection) {
        self.selection = selection;
    }

    pub(super) fn set_fallback(&mut self, fallback: Option<String>) {
        self.backend_fallback = fallback;
    }
}
