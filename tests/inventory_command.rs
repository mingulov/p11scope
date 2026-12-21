//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public-command inventory tests (module/caller inventory behaviors).
//!
//! Every behavior is asserted through the public `p11scope inventory`
//! command over owned fixtures, reading the public JSON with the same
//! independent reader as the contract test: multi-caller/multi-module/
//! multi-user edges, fork/exec incarnations, unload/reload history,
//! SIGKILL evidence freezing, and `-o`/stdout document identity.

#[path = "support/multi_host.rs"]
mod multi_host;
#[allow(dead_code)]
mod support;
include!("inventory_command/part_001.rs");
include!("inventory_command/part_002.rs");
include!("inventory_command/part_003.rs");
include!("inventory_command/part_004.rs");
