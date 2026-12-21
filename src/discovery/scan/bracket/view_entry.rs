//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/bracket.rs
//!
//! Entry points that scan one process view.

use super::*;

/// [`scan_process_view`] plus the objects this scan examined: opened,
/// identified, and found to export nothing wanted, read from this scan's
/// own maps snapshot (never an earlier sweep's). Empty when the scan's
/// final bracket failed. C1b uses them to call a key examined. The flag
/// reports whether the scan reached its `--module` hint loop; kernel
/// threads and refused-initial scans never do. The trailing shape is the
/// provider `.so`-set of this scan's own initial maps snapshot, for
/// view-collapse shape coverage (empty unless the scan read its maps).
pub(crate) fn scan_process_view_examined(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    let result = scan_view_with_examined(request, view, budget, &mut ProcScanIo::new(), true);
    #[cfg(test)]
    {
        let probe = result
            .as_ref()
            .map(|(outcome, _, _, _)| outcome.clone())
            .map_err(Clone::clone);
        crate::first_use_probe::scan_returned(view, true, budget, &probe);
    }
    result
}

pub(in crate::discovery::scan) fn scan_process_view_with_io_mode(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
) -> Result<ScanOutcome, String> {
    scan_view_with_examined(request, view, budget, io, scan_memory)
        .map(|(outcome, _, _, _)| outcome)
}

/// Opt-in inventory identity scan. Custody receives the already opened file,
/// never a pathname to reconstruct after the scan has completed.
#[allow(dead_code)]
pub(crate) fn scan_process_view_held(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    custody: &mut super::super::kernel_identity::ExaminedCustody,
    scan: u64,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    scan_view_with_custody(
        request,
        view,
        budget,
        &mut ProcScanIo::new(),
        true,
        custody,
        scan,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn scan_view_with_custody(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
    custody: &mut super::super::kernel_identity::ExaminedCustody,
    scan: u64,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    let result = scan_view_examined_mode(
        request,
        view,
        budget,
        io,
        scan_memory,
        Some((&mut *custody, scan)),
    );
    if !result
        .as_ref()
        .is_ok_and(|(outcome, _, _, _)| outcome.mapping_scan_completed())
        || budget.stopped_reason().is_some()
    {
        custody.discard_scan(scan);
    }
    result
}

pub(in crate::discovery::scan) fn scan_view_with_examined(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    scan_view_examined_mode(request, view, budget, io, scan_memory, None)
}

/// Indices of `--module` hints naming a still-mapped copy of a replaced
/// file: the kernel renders the group's raw path as "<path> (deleted)",
/// so the suffix is stripped before the verbatim comparison. The stripped
/// bytes are compared as `OsStr`, never through `str`: a deleted mapping
/// is classified before the UTF-8 check, so non-UTF-8 hints match here.
/// Empty when the raw path carries no parseable hint spelling.
pub(in crate::discovery::scan) fn stripped_deleted_hint_matches(
    raw_path: &[u8],
    hints: &[PathBuf],
) -> Vec<usize> {
    let Some(prefix) = raw_path.strip_suffix(b" (deleted)".as_slice()) else {
        return Vec::new();
    };
    let stripped = std::ffi::OsStr::from_bytes(prefix);
    hints
        .iter()
        .enumerate()
        .filter_map(|(index, hint)| {
            if hint.as_os_str() == stripped {
                Some(index)
            } else {
                None
            }
        })
        .collect()
}
