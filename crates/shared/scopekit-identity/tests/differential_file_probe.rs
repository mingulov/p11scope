//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_identity::file::probe` against the
//! in-tree logic, and `rows` with fixed results. Frozen oracles
//! (verbatim copies of `crates/manifest/src/identity/mapping.rs` and
//! the file-identity homes at v0.8.1 (`dev/v0.8.2` base `aa0b9aaf8`),
//! pinned by `MIRRORS.toml`), the live manifest probe
//! functions where reachable, scripted probes and budgets for the
//! consultation order, and crafted maps inputs for the bounded reader.

use scopekit_identity::file::rows::{check_row_means, row_hint, row_means};
use scopekit_procfs::maps::ObjectKey;
include!("differential_file_probe/part_001.rs");

mod probe_fixtures;
include!("differential_file_probe/part_002.rs");
include!("differential_file_probe/part_003.rs");
