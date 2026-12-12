//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded two-read acquisition of cgroup membership for caller metadata.
//!
//! Port of `src/caller_metadata/acquisition.rs` at base `656260c35` (the
//! engine `src/process/cgroup_context.rs` drives). Performs no process I/O
//! itself: a narrow source trait supplies fixed-membership opens,
//! cancellation, a cooperative deadline and original-task liveness.
//!
//! Skeleton: items land with the port.

#![forbid(unsafe_code)]
