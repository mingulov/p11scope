//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use object::elf;
include!("elf/part_001.rs");

#[path = "elf/bounded.rs"]
mod bounded;
#[path = "elf/hash_proof.rs"]
mod hash_proof;
#[path = "elf/needed_views.rs"]
mod needed_views;
#[path = "elf/tables.rs"]
mod tables;
include!("elf/part_002.rs");
include!("elf/part_003.rs");
include!("elf/part_004.rs");
