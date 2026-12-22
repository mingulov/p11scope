//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H8 journal wire contracts: exact BEGIN/END/ABANDON layouts, finite
//! validators, compact/full equivalence and rejection of every malformed
//! combination. Drives only the public shared wire API; the producer that
//! mints these bytes is live only in journal-selected objects.

use p11scope::kinds;
use p11scope_ebpf_common::instance;
/// Shared by path with the BPF roots and other harnesses, which use the
/// entry/routing helpers this file does not call; the allowance covers
/// only that module.
#[allow(dead_code)]
#[path = "../crates/ebpf/src/journal_roots.rs"]
mod root_writers;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("object_journal_contracts/part_001.rs");
include!("object_journal_contracts/part_002.rs");
include!("object_journal_contracts/part_003.rs");
include!("object_journal_contracts/part_004.rs");
include!("object_journal_contracts/part_005.rs");
include!("object_journal_contracts/part_006.rs");
