//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, retained-root cgroup candidate discovery and fresh leaf sampling.
//!
//! Port of `src/scope/inventory_cgroup.rs` at base `656260c35`. Candidates
//! never authorize admission; samples are endpoints, never continuous
//! residency, process/image identity, scope absence, or caller's
//! call-time authority. See `DIFFS.md` for the per-difference choices.
//!
//! Skeleton: child modules land with the port.
