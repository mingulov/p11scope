//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Runtime controls use real scoped collection/commit over an owned provider.
//! Scripted capture service does not qualify a kernel capture or public cgroupfs.

use super::*;
use crate::discovery::engine::inventory_coordinator::tests::cgroup_provider_scene;
use crate::inventory_capture::{CgroupCollectJob, worker_spawn_test};
include!("cgroup_runtime_tests/part_001.rs");
include!("cgroup_runtime_tests/part_002.rs");
include!("cgroup_runtime_tests/part_003.rs");
include!("cgroup_runtime_tests/part_004.rs");
