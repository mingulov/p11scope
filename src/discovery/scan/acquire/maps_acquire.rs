//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/acquire.rs
//!
//! Acquiring the maps a scan works on.

use super::*;
use scopekit_procfs::maps_read::{
    MAX_MAP_ENTRIES, MAX_MAPS_BYTES, read_maps_with_limits, read_settled_maps,
};

/// Failure of [`acquire_scan_maps`]: the refusal reason plus whether the
/// snapshot itself read successfully but carried no mappings — the shape a
/// kernel thread (and a zombie) always presents, classified at the initial
/// call site instead of refused outright.
pub(in crate::discovery::scan) struct AcquireMapsError {
    pub(in crate::discovery::scan) reason: String,
    pub(in crate::discovery::scan) empty_snapshot: bool,
}

impl AcquireMapsError {
    pub(in crate::discovery::scan) fn refused(reason: String) -> Self {
        Self {
            reason,
            empty_snapshot: false,
        }
    }

    pub(in crate::discovery::scan) fn empty(reason: String) -> Self {
        Self {
            reason,
            empty_snapshot: true,
        }
    }
}

pub(in crate::discovery::scan) fn acquire_scan_maps(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Result<Vec<MapEntry>, AcquireMapsError> {
    if let Some(reason) = budget.stopped_now() {
        return Err(AcquireMapsError::refused(reason.into()));
    }
    open_and_read_maps(view, budget, io)
}

/// One settled listing of the maps `io` opens for `view`. Every read is
/// charged, so a torn listing is read again only within the pass's allowance.
fn open_and_read_maps(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Result<Vec<MapEntry>, AcquireMapsError> {
    read_settled_maps(|| {
        let reader = view
            .run_while_same(|| io.open_maps(view, budget))
            .map_err(AcquireMapsError::refused)?
            .map_err(|error| AcquireMapsError::refused(error.to_string()))?;
        budget
            .spend(1)
            .map_err(|error| AcquireMapsError::refused(error.to_owned()))?;
        read_and_parse_maps(reader, budget, || io.maps_now())
    })
}

/// Read, limit-check and parse one maps snapshot: shared by the leader
/// maps read and the cold survivor-maps read, so both charge and
/// classify identically.
pub(in crate::discovery::scan) fn read_and_parse_maps(
    reader: Box<dyn Read>,
    budget: &mut CaptureWorkBudget,
    maps_now: impl FnMut() -> Option<u64>,
) -> Result<Vec<MapEntry>, AcquireMapsError> {
    let (bytes, reasons) = read_maps_with_limits(
        reader,
        budget,
        MAX_MAPS_BYTES,
        MAX_MAP_ENTRIES,
        64 * 1024,
        maps_now,
    )
    .map_err(|error| AcquireMapsError::refused(error.to_string()))?;
    if let Some(reason) = reasons
        .first()
        .map(|stop| stop.reason())
        .or(budget.stopped_now())
    {
        return Err(AcquireMapsError::refused(reason.into()));
    }
    if bytes.is_empty() {
        // A successful 0-byte read: the kernel-thread/zombie shape, which
        // the initial call site classifies — never conflated with a
        // truncated snapshot.
        return Err(AcquireMapsError::empty(
            "empty or truncated /proc maps snapshot".into(),
        ));
    }
    if !bytes.ends_with(b"\n") {
        return Err(AcquireMapsError::refused(
            "empty or truncated /proc maps snapshot".into(),
        ));
    }
    // Parsing is charged independently of the single charged index construction.
    budget
        .spend(bytes.iter().filter(|byte| **byte == b'\n').count() as u64)
        .map_err(|error| AcquireMapsError::refused(error.to_owned()))?;
    let maps = parse_maps(&bytes).map_err(|error| AcquireMapsError::refused(error.to_string()))?;
    if maps.is_empty() {
        return Err(AcquireMapsError::refused(
            "empty /proc maps snapshot".into(),
        ));
    }
    Ok(maps)
}

/// Cold survivor maps for a zombie leader with one live survivor: mint
/// the survivor from the view's own pin (duplicated, never reopened by
/// number), stash it in the scan IO for this scan's later range proofs,
/// and return the survivor's maps. `None` on ANY refusal — dead group,
/// ambiguity, races, budget — so the caller falls through to the
/// existing exited path unchanged.
pub(in crate::discovery::scan) fn acquire_cold_survivor_maps(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Option<Vec<MapEntry>> {
    if !crate::process::process_is_zombie(view.pid()) {
        return None;
    }
    // Scripted IOs never take the stash, so never mint a real member
    // for them: no real capture budget, no live-mint slot, and the
    // exited outcome stands. Production `ProcScanIo` is unaffected.
    if !io.accepts_cold_member() {
        return None;
    }
    let original = Arc::new(view.retained_pin().try_clone().ok()?);
    let minted = cold_admit_member(&original, budget).ok()?;
    io.note_cold_member(view.pid(), minted.member, minted.minter);
    io.cold_member_for(view.pid())?;
    open_and_read_maps(view, budget, io).ok()
}
