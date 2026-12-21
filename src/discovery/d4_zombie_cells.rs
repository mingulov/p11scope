//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! D4 zombie cells: leader-zombie groups with live survivors. Ordinary
//! twins pin the sweep-seam classification (a group without a live member
//! stays exited; a live survivor prepares through retained-member custody
//! without disturbing the shared census; two survivors mint no member);
//! the ignored twin asserts backend parity for collision/data-only zombie
//! mappings on Btrfs.

use super::*;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::time::{Duration, Instant};
include!("d4_zombie_cells/part_001.rs");
include!("d4_zombie_cells/part_002.rs");
include!("d4_zombie_cells/part_003.rs");
include!("d4_zombie_cells/part_004.rs");
include!("d4_zombie_cells/part_005.rs");
