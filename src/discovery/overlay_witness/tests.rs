//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/overlay_witness.rs

use super::*;
use scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC;
use scopekit_identity::file::guard::original_file_witness_required;
use scopekit_identity::file::keys::StatFileId;
include!("tests/part_001.rs");
include!("tests/part_002.rs");
