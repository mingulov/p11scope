//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Actual private journal roots and their emitted native call graph.

#[path = "native_journal_roots/native.rs"]
mod native;
#[path = "native_journal_roots/records.rs"]
mod records;
#[path = "../crates/ebpf/src/journal_roots.rs"]
mod root_writers;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("native_journal_roots/part_001.rs");
include!("native_journal_roots/part_002.rs");
