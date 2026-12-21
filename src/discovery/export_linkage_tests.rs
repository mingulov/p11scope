//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Export linkage (GT-2): a provider loaded before attach has no interface,
//! live-return or manifest evidence, so its scan-decoded table used to be
//! named `unknown` throughout. Its own `.dynsym` is a second, independent
//! witness: when every standard name the object defines (non-IFUNC, in the
//! same object) sits exactly at the target its ordinal holds, the table's
//! ordinal names are presented. Presentation only — export linkage itself
//! never authorizes semantics. Owner 2026-11-11: sole-complete standard
//! shapes additionally carry authority via KO-SOLE, so those fixtures now
//! assert authorized slots; pure exports-only shapes without sole/linked
//! evidence stay count-only as before.
//!
//! Each case compiles a real 2.40 provider, loads it into an owned stopped
//! child, and drives the production scan → pin → reconcile → plan chain
//! over that child's stable memory.

use super::{CaptureWorkBudget, ScanLimits, ScanRequest, Skipped, scan_pid};
use crate::discovery::hooks::HookRegistry;
include!("export_linkage_tests/part_001.rs");
include!("export_linkage_tests/part_002.rs");
