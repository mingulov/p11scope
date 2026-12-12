//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed Rust call inventory for `scopekit-procfs/scripts/check-callers.py`.
//!
//! This crate parses one Rust file with `syn` and reports resolved calls:
//! path calls with `use`-alias expansion (including block-level imports),
//! method calls by receiver-agnostic name, per-argument source text with
//! referenced identifiers, per-function binding facts, function
//! definitions, unparsed macro bodies carrying interesting idents, and
//! per-site test/product attribution with test line spans.
//! The checker consumes only this JSON for API-call recognition and
//! test/product attribution; it performs no spelling matching of its
//! own.

pub mod extract;
pub mod model;
mod scope;

pub use extract::{extract_file, extract_source};
pub use model::{ArgDoc, CallDoc, DefDoc, ErrorDoc, FileDoc, FnDoc, LetDoc, MacroDoc, SpanDoc};
