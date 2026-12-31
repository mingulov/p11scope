//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The scan's oracle is a direct read of the same provider loaded in this
//! process: every table entry the scan finds must have the offset the
//! test reads itself at the table address the fixture's getter returned.
//! The scan finds tables by sweeping; the oracle reads known addresses.
//! Both run in-process here (test-only — the observer itself never does).
//!
use p11scope::discovery::hooks::HookRegistry;
include!("discovery_scan/part_001.rs");

mod support;
include!("discovery_scan/part_002.rs");
include!("discovery_scan/part_003.rs");
