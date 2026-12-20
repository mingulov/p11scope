//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded cgroup v2 walk, membership parsing and leaf sampling.
//!
//! Build-beside port of the observer's two cgroup owners at base
//! `656260c35` (`src/scope/inventory_cgroup.rs`, `src/process/cgroup_context.rs`
//! with its engine `src/caller_metadata/acquisition.rs` and membership parser
//! `src/caller_metadata.rs`). The app uses shared membership parsing and
//! endpoint acquisition. The inventory walk and the retained proc
//! backend stay in-app. See `README.md` for the layout,
//! `DIFFS.md` for every deliberate per-difference choice, and `ORACLE.md` for
//! the differential method.

pub mod acquire;
pub mod membership;
pub mod walk;
