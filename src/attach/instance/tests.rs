//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/instance.rs

use super::{exec_release_proto_is_exact, hooks_disabled_by_env_value, lto_enabled_in_config};
include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
