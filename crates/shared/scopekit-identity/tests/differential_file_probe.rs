//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_identity::file::probe` (plus the
//! `guard` key-check seams) against the in-tree logic. Frozen oracles
//! (verbatim copies of `crates/manifest/src/identity/mapping.rs` and
//! the file-identity homes at v0.8.1 (`dev/v0.8.2` base `aa0b9aaf8`),
//! pinned by `MIRRORS.toml`), the live manifest probe
//! functions where reachable, scripted probes and budgets for the
//! consultation order, and crafted maps inputs for the bounded reader.

use scopekit_identity::file::guard::{check_opened_key, check_unresolved_key, opened_key_mismatch};
use scopekit_identity::file::keys::MapsFileKey;
include!("differential_file_probe/part_001.rs");

mod probe_fixtures;
include!("differential_file_probe/part_002.rs");
include!("differential_file_probe/part_003.rs");
