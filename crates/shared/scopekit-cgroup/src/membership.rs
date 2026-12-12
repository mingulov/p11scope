//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, private parsing of cgroup-v2 membership paths into display-only hints.
//!
//! Port of the membership-parser subset of `src/caller_metadata.rs` at base
//! `656260c35` (what `src/process/cgroup_context.rs` observes through the
//! endpoint engine). Performs no I/O. See `DIFFS.md` for the subset boundary.

#![forbid(unsafe_code)]
