//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one lookup by name of each BPF map that more than one part of the
//! program uses. A map's name is private to its owner here, so every user
//! comes through the owner; `tests` refuses a second lookup by name. A map
//! used by one file only keeps its lookup in that file.
//!
//! The owners hand out the loaded map as the loader holds it. Each caller
//! keeps its own typed view and its own failure wording.

pub(crate) mod call_starts;
pub(crate) mod config;
pub(crate) mod count_only;
pub(crate) mod counter_banks;
pub(crate) mod counters;
pub(crate) mod descriptors;
pub(crate) mod identity_controls;
pub(crate) mod instance;
pub(crate) mod rings;
pub(crate) mod scope_bitmap;
pub(crate) mod scope_filter;

#[cfg(test)]
mod tests;
