//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! D4: the Births-reachable change tripwire plus a static scan
//! backstop. The runtime visit-meter twins are the gate of record
//! for per-pass boundedness; this list does not prove scale (it is
//! textually alias-blind by design). It holds two weaker,
//! still-useful properties:
//!
//! * `births_closure_lists_every_direct_callee` extracts every
//!   direct callee named in a pinned body and requires it pinned
//!   or [`ALLOW_NAMES`]-listed, so a new Births-reachable path
//!   forces a human to pin it (and twin it when it walks).
//!   Method calls match by bare name: receiver types are
//!   deliberately NOT resolved.
//! * `births_bodies_scan_no_growing_collection` parses each pinned
//!   body (via `split_sources::item_body`) with `syn` and flags a
//!   walk verb applied to a named registry/binding/negatives/
//!   claimant/router collection, or a `for` loop over one,
//!   catching a scan on a branch no twin drives. Receivers resolve
//!   through the expression tree, so chain layout and line breaks
//!   never hide a walk; locals bound from a watched collection
//!   (`let`, `if let`, `match`, `for` patterns, to fixpoint) are
//!   watched too. Macro bodies are walked as expressions, or by
//!   a layout-free token scan when they do not parse. Aliasing
//!   across a call (a map passed under a parameter name) stays
//!   covered by the meter twins and review;
//!   `births_walk_check_refuses_planted_walks` pins the layouts
//!   the old line-local text scan missed.
//!
//! Rules for extending: a new Births-reachable function gets a
//! pin (check 2 names it when a pinned body calls it); a pin's
//! body is then scanned by check 1. A call that text cannot name
//! (a fn parameter, dynamic dispatch) gets its known targets
//! pinned by hand with a comment, and the unnameable name goes
//! on [`ALLOW_NAMES`] with the reason. Never allowlist a crate
//! function that walks a collection: allowlisted names skip both
//! checks. The [`ALLOW_VERBS`] table holds check-1 exceptions,
//! one row per walked receiver with its bound; a row that matches
//! no walk fails as stale.
//!
//! Failure mode: both tests collect every violation before
//! failing, so one run names the whole gap.

use crate::test_support::split_sources::item_body;
use std::collections::{BTreeMap, BTreeSet};

#[path = "d4_callee_scan_tests.rs"]
mod callee_scan;
include!("d4_births_reach_tests/part_001.rs");
include!("d4_births_reach_tests/part_002.rs");
