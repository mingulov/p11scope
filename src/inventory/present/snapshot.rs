//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present.rs

use super::*;

#[path = "snapshot/views.rs"]
mod views;
pub(crate) use views::*;
#[path = "snapshot/budget_view.rs"]
mod budget_view;
pub(crate) use budget_view::*;
#[path = "snapshot/presentation_capture.rs"]
mod presentation_capture;
#[path = "snapshot/semantics_view.rs"]
mod semantics_view;
pub(crate) use semantics_view::*;
#[path = "snapshot/render_lines.rs"]
mod render_lines;
pub(crate) use render_lines::*;

/// What an edge's activity label answers (Choice 3).
#[derive(Debug, Clone, Copy)]
pub(super) enum ActivityBasis {
    /// Per-pass ("rose since previous pass"): the recorded activity
    /// signal (JSON, JSONL, pager). Window-free.
    PerPass,
    /// Recency within `window_ns` of `now_ns`: the dashboard display's
    /// trailing "recently observed" only.
    Recency { now_ns: u64, window_ns: u64 },
}
