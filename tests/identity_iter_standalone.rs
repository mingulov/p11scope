//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! W3-1 (Stage 3 Wave D, D2a+b) standalone harness for the task_vma identity
//! object and its loader/parser.
//!
//! WIRING (W3-2): the module under test lives at
//! `p11scope::attach::identity_iter`, and its inline `#[cfg(test)]` unit
//! tests (parser tables, byte-flip, reader, uapi offsets, I6 grep) run
//! inside the lib test binary. The object-level tests in this file stay
//! valid unchanged.

#[path = "../build_support/clang_resolve.rs"]
mod clang_resolve;
#[allow(dead_code)]
mod support;
include!("identity_iter_standalone/part_001.rs");
include!("identity_iter_standalone/part_002.rs");
