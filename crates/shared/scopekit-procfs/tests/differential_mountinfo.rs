//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: `scopekit_procfs::mountinfo` against frozen
//! copies of the in-tree logic at base `656260c35` (`scan/acquire.rs`
//! and `scan/witness.rs` table readers, overlay resolution, the
//! `identity/file_proofs_mounts.rs` super-option
//! lookups, and the `fanotify.rs` mount-identity pair).

use scopekit_procfs::mountinfo as procfs;
use std::io::Read;
include!("differential_mountinfo/part_001.rs");
include!("differential_mountinfo/part_002.rs");

#[path = "differential_mountinfo/bounded_read.rs"]
mod bounded_read;
