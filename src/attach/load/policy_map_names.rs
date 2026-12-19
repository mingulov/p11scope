//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/load.rs
//!
//! Policy program-array map names. Lives outside the parent
//! ratchet row; included via `mod`.

pub(in crate::attach) const TAIL_POLICY_MAP: &str = "TAIL_CALLS";

pub(in crate::attach) const STACK_GUARD_MAP: &str = "STACK_GUARD";

pub(in crate::attach) const PAIR_POLICY_MAP: &str = "PAIR_CALLS";
