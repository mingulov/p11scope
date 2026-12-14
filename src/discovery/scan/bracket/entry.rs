//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bracket entry wrappers.
use super::*;

/// Enumerates and pins the current module/export surface while deliberately
/// postponing target-memory table reads. The maps-A/maps-B and final-generation
/// bracket remains authoritative for the inventory returned here.
pub(crate) fn scan_process_view_without_memory(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> Result<ScanOutcome, String> {
    let result =
        scan_process_view_with_io_mode(request, view, budget, &mut ProcScanIo::new(), false);
    #[cfg(test)]
    crate::first_use_probe::scan_returned(view, false, budget, &result);
    result
}

pub(crate) fn scan_process_view_with_io(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Result<ScanOutcome, String> {
    scan_process_view_with_io_mode(request, view, budget, io, true)
}
