//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! H7 slice B: bounded object-call custody in the native owner.
//!
//! The native owner allocates, binds, scrubs and deletes one 432-byte
//! subordinate row per required object call; exec/exit roots report cleanup
//! failure to the checked fault cell before lifecycle bookkeeping. These
//! tests drive the real native fixture plus the real compiled object; no
//! model stands in for either.

use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "support/object_owner_fixture.rs"]
mod owner_fixture;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("object_producer_owner_store/part_001.rs");
include!("object_producer_owner_store/part_002.rs");
include!("object_producer_owner_store/part_003.rs");
