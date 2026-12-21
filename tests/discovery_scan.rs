//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The scan's oracle is the offline helper: for the same provider loaded in this
//! process, every table entry the scan finds must have the offset
//! `p11scope-discover` computes. Both run in-process here; the helper dlopens the
//! fixture (test-only — the observer itself never does).
//!
use p11scope::discovery::hooks::HookRegistry;
include!("discovery_scan/part_001.rs");

mod support;
include!("discovery_scan/part_002.rs");
include!("discovery_scan/part_003.rs");
