//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

pub(in crate::discovery::engine) fn read_cold_maps_snapshot(
    pid: u32,
    budget: &mut CaptureWorkBudget,
    deadline: std::time::Instant,
) -> Result<Vec<MapEntry>, String> {
    process::with_cold_snapshot_filesystem(pid, budget, deadline, |filesystem, budget| {
        read_settled_maps(|| {
            let maps = filesystem.open_maps().map_err(|error| error.to_string())?;
            read_maps_or_refuse(maps, budget, crate::attach::monotonic_ns)
                .map_err(|error| error.to_string())
        })
        .and_then(settled_or_refused)
    })
}
