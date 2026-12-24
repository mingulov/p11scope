//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/cache.rs
//!
//! Pending decode cursors and provider facts.

use super::*;

/// The decode-cursor file key for one opened file under its current
/// pin: `None` when the pass does not resume, an admission is refused,
/// the pin cannot be read or the filesystem cannot name one file (the
/// same cacheability rule as the export facts) — the object then scans
/// fresh this pass and its carried cursor stays as it was, never worse
/// than no cursor. Every syscall is admitted first: the inode
/// classification (`fstatfs`, and on tmpfs the fdinfo and mount-table
/// reads in bounded chunks) and one `fstat` that yields both the pin and
/// the held fd's device. A pin read here that races the facts read
/// simply misses next pass (a changed file is re-read, never trusted
/// stale).
pub(in crate::discovery::scan) fn cursor_file_key_for(
    file: &File,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Option<InspectedFileKey> {
    if !budget.resume_armed() {
        return None;
    }
    let unique = crate::discovery::identity::file_inodes_are_unique_metered(file, &mut || {
        budget.admit_resume_syscall()
    })?;
    if !unique {
        return None;
    }
    let stat = metered::fstat(std::os::fd::AsRawFd::as_raw_fd(file), &mut || {
        budget.admit_resume_syscall()
    })?
    .ok()?;
    Some(InspectedFileKey::of_stat(&stat, key.device, key.inode))
}

/// One module's decode-cursor write waiting on the bracket: the scan
/// stages its frontier, rows and completeness here and records them
/// only after the mapping and generation validation accepts the
/// module, so a rejected decode never rides the bundle into the next
/// pass (its frontier is not a resume point for unvalidated bytes).
pub(in crate::discovery::scan) struct PendingCursor {
    pub(in crate::discovery::scan) key: Option<DecodeCursorKey>,
    pub(in crate::discovery::scan) module_key: ObjectKey,
    pub(in crate::discovery::scan) fingerprint: Vec<MappingFingerprintEntry>,
    pub(in crate::discovery::scan) tables: SweepFrontier,
    pub(in crate::discovery::scan) ifaces: SweepFrontier,
    pub(in crate::discovery::scan) tables_reprove_below: Option<SweepFrontier>,
    pub(in crate::discovery::scan) relocations_refused: bool,
    pub(in crate::discovery::scan) anchors: Option<BTreeMap<u64, Vec<usize>>>,
    pub(in crate::discovery::scan) decoded_tables: Vec<ScannedTable>,
    pub(in crate::discovery::scan) decoded_ifaces: Vec<ScannedInterface>,
    pub(in crate::discovery::scan) targets: Vec<MapEntry>,
    pub(in crate::discovery::scan) swept_tables: u64,
    pub(in crate::discovery::scan) swept_ifaces: u64,
    pub(in crate::discovery::scan) data_len: usize,
    pub(in crate::discovery::scan) complete: bool,
    /// Unlinked triple addresses still awaiting their table: carried
    /// hints the link step could not resolve this pass.
    pub(in crate::discovery::scan) unlinked: Vec<u64>,
}

/// Whether every mapping the cached decode depended on still
/// resolves to the identical mapping: dependency ranges revalidate on
/// use (the same whole-entry equality the bracket applies), so a
/// table whose external target moved never replays past the move.
pub(in crate::discovery::scan) fn cursor_targets_match(
    targets: &[MapEntry],
    maps: &MapIndex<'_>,
) -> bool {
    targets.iter().all(|target| {
        maps.containing(target.start)
            .is_some_and(|current| current == target)
    })
}

/// Record the staged cursor for one bracket-accepted module, if the
/// module staged one (modules that never swept stage nothing).
pub(in crate::discovery::scan) fn record_pending_cursor(
    budget: &mut CaptureWorkBudget,
    pending: &[PendingCursor],
    module_key: &ObjectKey,
) {
    if let Some(staged) = pending
        .iter()
        .find(|staged| staged.module_key == *module_key)
    {
        record_module_cursor(
            budget,
            staged.key.clone(),
            &staged.fingerprint,
            staged.tables,
            staged.ifaces,
            staged.tables_reprove_below,
            staged.relocations_refused,
            &staged.anchors,
            &staged.decoded_tables,
            &staged.decoded_ifaces,
            &staged.targets,
            staged.swept_tables,
            staged.swept_ifaces,
            staged.data_len,
            staged.complete,
            &staged.unlinked,
            true,
        );
    }
}

/// Record the staged cursor for one budget-starved-bracket module whose
/// rows ride for count-only resume but never complete: the unproven
/// generation withholds completion either way, and `validated` records
/// whether the bracket proved the mappings before starving (`Some(true)`
/// verdict) or never ran (`None`: the next use re-proves bytes and
/// re-collects targets instead of replaying).
pub(in crate::discovery::scan) fn record_pending_cursor_uncompleted(
    budget: &mut CaptureWorkBudget,
    pending: &[PendingCursor],
    module_key: &ObjectKey,
    validated: bool,
) {
    if let Some(staged) = pending
        .iter()
        .find(|staged| staged.module_key == *module_key)
    {
        record_module_cursor(
            budget,
            staged.key.clone(),
            &staged.fingerprint,
            staged.tables,
            staged.ifaces,
            staged.tables_reprove_below,
            staged.relocations_refused,
            &staged.anchors,
            &staged.decoded_tables,
            &staged.decoded_ifaces,
            &staged.targets,
            staged.swept_tables,
            staged.swept_ifaces,
            staged.data_len,
            false,
            &staged.unlinked,
            validated,
        );
    }
}

/// Record one module's decode cursor after its sweeps (when armed and
/// keyed): progress (or a fully acquired, decoded and validated object)
/// records; a pass that swept nothing new keeps the older cursor.
/// Called both when the scan stops mid-module (the stop is exactly what
/// the next pass resumes from, never complete) and on the normal path
/// (complete only when the finished-scan gate below proved the whole
/// acquisition, decoding and validation).
#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn record_module_cursor(
    budget: &mut CaptureWorkBudget,
    cursor_key: Option<DecodeCursorKey>,
    fingerprint: &[MappingFingerprintEntry],
    frontier_tables: SweepFrontier,
    frontier_ifaces: SweepFrontier,
    tables_reprove_below: Option<SweepFrontier>,
    relocations_refused: bool,
    anchors: &Option<BTreeMap<u64, Vec<usize>>>,
    tables: &[ScannedTable],
    interfaces: &[ScannedInterface],
    targets: &[MapEntry],
    swept_tables: u64,
    swept_ifaces: u64,
    data_len: usize,
    complete: bool,
    unlinked: &[u64],
    validated: bool,
) {
    let tables_at_end = frontier_tables.snapshot >= data_len;
    let ifaces_at_end = frontier_ifaces.snapshot >= data_len;
    if !budget.resume_armed()
        || cursor_key.is_none()
        || !(swept_tables > 0 || swept_ifaces > 0 || (tables_at_end && ifaces_at_end))
    {
        return;
    }
    let key = cursor_key.expect("cursor key checked");
    // Creation order survives advances: progress must not move a valid
    // cursor to the tail, or oldest-first resume order churns every
    // pass. Only genuinely new cursors take the next sequence.
    let seq = budget
        .decode_cursor(&key)
        .map_or_else(|| budget.decode_cursors_seq_next(), |cursor| cursor.seq);
    budget.record_decode_cursor(
        key,
        DecodeCursor {
            fingerprint: fingerprint.to_vec(),
            tables: frontier_tables,
            interfaces: frontier_ifaces,
            tables_reprove_below,
            relocations_refused,
            anchors: anchors.clone(),
            cached_tables: tables.to_vec(),
            cached_interfaces: interfaces.to_vec(),
            // Completed tables never match a carried hint, so a
            // completed object drops its unlinked list.
            unlinked: if complete {
                Vec::new()
            } else {
                unlinked.to_vec()
            },
            targets: targets.to_vec(),
            complete,
            validated: validated || complete,
            seq,
        },
    );
}

/// Read (or reuse the cached) ELF export facts for one opened file
/// under its pin bracket. `key` is the group's maps identity. A repeat
/// scan of the unchanged file reuses the cached facts — or the cached
/// gate refusal (table-cap or pre-parse format) — with zero reads. On
/// filesystems without unique inode numbers the key cannot name one
/// file, so neither is ever cached there: always read, never store.
pub(in crate::discovery::scan) fn provider_facts_for(
    file: &File,
    key: ObjectKey,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<ElfExportFacts, String> {
    let before = pin_of(file)?;
    // Neither policy gates this bounded export check on whole size;
    // both charge the header tables before the parse and the remainder
    // after.
    let cache_key = InspectedFileKey::for_open_file(file, key.device, key.inode, before)?;
    // On filesystems without unique inode numbers the key cannot name
    // one file, so the facts are never cached there: always read, never
    // store.
    let cacheable = file_inodes_are_unique(file);
    // Nothing is read for this hit, but the file may have changed since
    // `before`; only the still-unchanged file may reuse the cached facts.
    let cached = if cacheable {
        budget
            .elf_export_facts_for(&cache_key)
            .filter(|_| pin_of(file).is_ok_and(|after| after == before))
    } else {
        None
    };
    // A cached gate refusal reuses the same pin discipline: only
    // the still-unchanged file may skip its header re-probe.
    if cacheable
        && let Some(reason) = budget
            .table_cap_refusal_for(&cache_key)
            .filter(|_| pin_of(file).is_ok_and(|after| after == before))
    {
        return Err(reason);
    }
    match cached {
        Some(facts) => Ok(facts),
        None => {
            let facts = match read_raw_scan_facts_budgeted(file, wanted, budget) {
                Ok(facts) => facts,
                Err(reason) => {
                    // Cache the gate refusal (table-cap, pre-parse
                    // format, or walked-table flood) under the stable
                    // pin bracket, like the facts below; every other
                    // refusal (ceilings, deadlines, corrupt bytes)
                    // re-reads.
                    if cacheable
                        && scopekit_elf::is_gate_refusal_reason(&reason)
                        && check_pin_after_read(pin_of(file), &before).is_ok()
                    {
                        budget.note_table_cap_refusal(cache_key, reason.clone());
                    }
                    return Err(reason);
                }
            };
            // File-derived anchor exclusions share the export pin bracket.
            check_pin_after_read(pin_of(file), &before)?;
            if cacheable {
                budget.note_elf_export_facts(cache_key, facts.clone());
            }
            Ok(facts)
        }
    }
}
