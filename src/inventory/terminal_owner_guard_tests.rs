//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The terminal-owner guard: a syntactic, crate-wide census that fails
//! when a commit or a hold/abandon primitive can run on a terminal path
//! without the one terminal owner (`own_terminal_joint_publications`)
//! before it.
//!
//! The census parses every production file of the crate with `syn`,
//! following `mod` declarations from `src/lib.rs` and `src/main.rs`
//! (test-gated modules and items skipped by evaluating their `cfg`
//! with `test` false, so `cfg(not(test))` code is production). Comments
//! and string literals never count: only parsed call expressions do,
//! including calls inside macro arguments. Every function that calls a
//! commit entry point is a row of [`COMMIT_ROWS`] with its exact call
//! counts and its kind; every function that calls a hold/abandon
//! primitive is a row of [`PRIMITIVE_ROWS`]. A new caller, a vanished
//! caller or a changed count fails the census, and an owned row's
//! owner call must precede its terminal commits by source position.
//!
//! Bounds of the census (what it does not prove):
//! - Order is source span order within one function, not dominance:
//!   an owner call in one branch and a commit in a sibling branch
//!   passes. Every owned and dominated row today calls the owner on
//!   the straight-line path before the commits it covers.
//! - Calls produced by `macro_rules!` expansions are not seen (none of
//!   the entry points is called that way today). An `include!`, at
//!   item level or in a body, is refused, and a module file the walk
//!   cannot resolve is refused: the walk fails closed. The one
//!   exception is a generated `part_NNN.rs` of a test-gated module,
//!   which the walk follows.
//! - Completeness: every `.rs` under `src/` is a walked production
//!   file, a file behind a test-gated module, or a reasoned row of
//!   [`UNREACHED`] (`census_walk_reaches_every_source_file`).
//! - The driver commit names (`commit`, `poll_commit`,
//!   `poll_commit_with_acquisition`) and the wrapper rows match only in
//!   files under `src/inventory/` and with an argument: the pass driver
//!   is an inventory type, an invariant the census assumes and does
//!   not pin.
//! - The Joint coordinator's own publication entries (begin, finish,
//!   abandon) are not commit entry points here: the owner's arms and
//!   the total abandon cover them, and the hold/abandon primitives are
//!   pinned to their callers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::Visit;
include!("terminal_owner_guard_tests/part_001.rs");
include!("terminal_owner_guard_tests/part_002.rs");
