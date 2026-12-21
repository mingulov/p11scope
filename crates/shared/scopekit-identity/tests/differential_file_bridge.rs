//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_identity::file::{allowlist, mapped,
//! map_files, guard}` against the in-tree logic on the same inputs.
//! Frozen oracles (verbatim copies of the file-identity homes at v0.8.1
//! (`dev/v0.8.2` base `aa0b9aaf8`), pinned by `MIRRORS.toml`), the live
//! manifest constants where reachable, and the recorded bridge corpus
//! (`corpus/file_bridge.txt`: the allowlist matrix, retain/overlay gates,
//! single-range verdicts, triggers).
//!
//! Two `crate::` stubs at this file's root exist only so the verbatim
//! oracle bodies compile: `caps` (the capability note is a no-op here;
//! the crate's `note_caps` callback is asserted directly) and
//! `discovery::scan` (the replaced-file reason, transcribed from four
//! agreeing in-tree witnesses, plus re-exports of the oracle proof
//! items the pin oracle names by its in-tree paths).

use scopekit_identity::dev::StatDev;
include!("differential_file_bridge/part_001.rs");
include!("differential_file_bridge/part_002.rs");
