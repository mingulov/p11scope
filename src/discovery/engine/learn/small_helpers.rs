//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Small helpers for the learn path (exact-capacity strings,
//! skipped-row rendering), split out so `learn.rs` holds its cap.
use crate::discovery::scan::Skipped;
use crate::render;

/// Exact-capacity string clone: capacity always equals length.
pub(crate) fn exact_owned_string(source: &str) -> String {
    let mut owned = String::with_capacity(source.len());
    owned.push_str(source);
    owned
}

pub(crate) fn skipped_out(s: &Skipped) -> render::SkippedOut {
    render::SkippedOut {
        name: s.subject.clone(),
        reason: s.reason.clone(),
    }
}
