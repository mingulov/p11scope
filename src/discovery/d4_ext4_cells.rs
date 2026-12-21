//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! D4 ext4 cells: a recycled inode number never joins a stale holder to
//! the new file. The recycled row exits the original holder, deletes and
//! re-creates the path (different bytes, same number), maps the new file
//! in a new holder, and refuses the stale sweep on both backends; the
//! equal-bytes twin proves identical content still refuses. The live-copy
//! row maps a byte-identical copy under a fresh number while the holder
//! lives and refuses it on both backends. A separate
//! deleted-mapping row pins the live ` (deleted)` refusal (temp+rename
//! takes a fresh number, so that row is not inode reuse). Most ext4 rows
//! are identity-keyed (no per-range proof) and classify "no kernel proof
//! (identity key)"; the deleted-mapping row binds the replacement under
//! the stale key, so its key stays per-range and the leg classifies "no
//! kernel proof (unusable line)" — the unusable line refuses before any
//! proof runs. Every leg runs zero targets — never kernel parity. Each
//! privileged row also records its BRSV (stat-vs-map_files
//! pair) and fails closed when the rendering changes. Where the BTF
//! gate refuses (5.15 included) the cell fails closed at that check;
//! no shutdown leg runs there.

use super::*;
use std::time::{Duration, Instant};
include!("d4_ext4_cells/part_001.rs");
include!("d4_ext4_cells/part_002.rs");
include!("d4_ext4_cells/part_003.rs");
