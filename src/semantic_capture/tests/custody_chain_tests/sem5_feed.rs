//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! sem-5: instance continuity across passes (E) and once-only call accounting (F).
//!
//! Live shape (system run, two providers callers, 17 passes): one still-mapped
//! caller accumulates roughly one new instance per discovery pass (11
//! instances for 2 processes, all but the last retired as `instance_retired`),
//! and the stop line counts 495 collected / 410 shed for 102 physical calls.
//! These tests pin the required behavior at the production H0 seam
//! (RealScene: real attested held files, real H0 decisions, substituted map
//! I/O): a still-mapped caller keeps ONE instance across passes, a real
//! remap or task turnover mints a new instance with the stated reason, and
//! every physical call is counted exactly once.

include!("sem5_feed/part_001.rs");
include!("sem5_feed/part_002.rs");
