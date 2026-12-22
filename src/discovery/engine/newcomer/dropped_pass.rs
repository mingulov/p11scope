//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/newcomer.rs

use super::*;

/// Named gap for live newcomers held behind exhausted view capacity with no
/// evictable view anywhere: ordinary relief cannot free a slot, so the
/// waiters stay queued until a view exits. Fixed text, so the published
/// output keeps one entry however many newcomers wait; pending still counts
/// them every tick and the end-of-run sweep counts leftovers.
pub(in crate::discovery::engine) const CAPACITY_NO_VICTIM_SUBJECT: &str = "live process admission";

pub(in crate::discovery::engine) const CAPACITY_NO_VICTIM_REASON: &str = "capture process-view capacity was exhausted with no evictable view; a live newcomer waited for admission";

/// Internal dropped-pass aggregate for one error text: how many passes
/// dropped with it, and the first/last pass numbers (diagnostics only).
pub(in crate::discovery::engine) struct DroppedPassAggregate {
    pub(in crate::discovery::engine) count: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::discovery::engine) first_pass: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    pub(in crate::discovery::engine) last_pass: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::discovery::engine) struct InventorySurfaceBase {
    pub(in crate::discovery::engine) provider: PinnedTimingKey,
    pub(in crate::discovery::engine) table_file_offset: u64,
    pub(in crate::discovery::engine) kind: InventorySurfaceKind,
    pub(in crate::discovery::engine) name: PrivateSelectionName,
    pub(in crate::discovery::engine) version: SelectionVersionClass,
    pub(in crate::discovery::engine) flags: u64,
    /// Address-free source identity for offline surfaces. Scan surfaces use
    /// `None`; a manifest ordinal and surface index cannot collide with a
    /// different accepted manifest.
    pub(in crate::discovery::engine) manifest_identity: Option<(u32, u32)>,
}
