//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/bracket.rs
//! The saved decode cursor of one mapped object: find it, prove its bytes
//! again, and replay a complete one.
use super::*;

/// What the saved cursor leaves for this pass to do.
// Built once per module and taken apart at once: boxing would only add a step.
#[allow(clippy::large_enum_variant)]
pub(super) enum SavedCursor {
    /// A refused re-read: the object waits for a later pass, already named.
    Wait,
    /// The complete decode was proved again and now stands in the module.
    Replayed,
    /// Decode from memory, continuing the cursor when there is one.
    Decode {
        key: Option<DecodeCursorKey>,
        fingerprint: Vec<MappingFingerprintEntry>,
        resumed: Option<DecodeCursor>,
    },
}

#[allow(clippy::too_many_arguments)]
pub(super) fn take_saved_cursor<'maps>(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    pid: u32,
    key: ObjectKey,
    cursor_file_key: Option<InspectedFileKey>,
    view_exec: &mut Option<Option<Vec<u8>>>,
    data: &[&MapEntry],
    map_index: &MapIndex<'maps>,
    dependency: &mut ScanDependencies<'maps>,
    layout: LinuxLayout,
    mem: &impl ScanMemory,
    module: &mut ScannedModule,
    skipped: &mut Vec<Skipped>,
    hinted: bool,
    getter_object: bool,
    witness_unproven: bool,
) -> SavedCursor {
    // Resume: this object's installed decode cursor, validated
    // against the current process image, file pin, mapping layout
    // and dependency ranges. A miss scans fresh (and supersedes
    // older state for this object); a validated complete cursor
    // re-emits its decode at ~zero work; a validated partial
    // cursor resumes its sweeps from their frontiers.
    let cursor_key = match (view.start_time(), cursor_file_key) {
        (Some(start_time), Some(file)) => {
            // The executable image disambiguates an in-place exec
            // (same pid and start time, new address space); read
            // once per view, only for scans that resume. A refused
            // read leaves the object without a key this pass.
            let exec = if budget.resume_armed() {
                if view_exec.is_none() {
                    *view_exec = resume_view_exec(
                        budget,
                        |admit| view.metered_generation(admit),
                        |admit| io.exe_link(view, admit),
                    );
                }
                view_exec.clone()
            } else {
                Some(None)
            };
            exec.map(|exec| DecodeCursorKey {
                pid,
                start_time,
                file,
                exec,
            })
        }
        _ => None,
    };
    let fingerprint: Vec<MappingFingerprintEntry> = data
        .iter()
        .map(|entry| MappingFingerprintEntry {
            start: entry.start,
            end: entry.end,
            file_offset: entry.file_offset,
            permissions: entry.permissions,
        })
        .collect();
    let mut resumed = cursor_key.clone().and_then(|key| {
        budget
            .decode_cursor(&key)
            .filter(|cursor| {
                // Unvalidated rows (staged after a bracket that never
                // ran) carry a possibly partial target map: matching it
                // would bless omitted targets, so admission compares the
                // fingerprint only and the use-time proof below
                // re-collects targets from re-proven bytes.
                cursor.fingerprint == fingerprint
                    && (!cursor.validated || cursor_targets_match(&cursor.targets, map_index))
            })
            .cloned()
    });
    if cursor_key.is_some() && resumed.is_none() && budget.resume_armed() {
        // Reached and missed: the fresh scan below supersedes any
        // older state for this object (reused pid, rewritten file,
        // remapped layout, moved dependency, new image).
        budget.drop_stale_decode_cursors(pid, key.device, key.inode);
    }
    if let Some(cursor) = resumed.as_ref().filter(|cursor| cursor.validated) {
        // Replayed rows rejoin the bracket: re-retain their
        // dependency targets' current resolutions (proven identical
        // above), so the closing validation re-proves them against
        // its own snapshot exactly like freshly decoded rows.
        for target in &cursor.targets {
            if let Some(current) = map_index.containing(target.start) {
                dependency.targets.insert(current.start, current);
            }
        }
    }
    if resumed.as_ref().is_some_and(|cursor| !cursor.validated) {
        // Use-time proof for unvalidated rows: re-read every cached
        // table's extent from current memory, re-decode and re-prove,
        // and re-collect targets from the re-proven bytes. A stale
        // refutation proof is invalidated (or rescanned beside
        // changed entries); a mid-pass flap the unrun bracket cannot
        // see fails here into a fresh rescan instead of poisoning
        // the resume.
        let mut proven = true;
        // A refused or unavailable read or re-proof checked no
        // bytes: the cursor stays installed and does not resume.
        let mut refused = false;
        let mut recollected = ScanDependencies {
            inventory: dependency.inventory.clone(),
            ..ScanDependencies::default()
        };
        let mut carried_tables: Vec<ScannedTable> = Vec::new();
        if let Some(cursor) = &resumed {
            carried_tables.reserve(cursor.cached_tables.len());
            for table in &cursor.cached_tables {
                let extent = match reread_table_extent(layout, table, mem, budget) {
                    ReplayRead::Bytes(extent) => extent,
                    ReplayRead::Divergent => {
                        proven = false;
                        break;
                    }
                    ReplayRead::Unavailable | ReplayRead::Refused => {
                        refused = true;
                        break;
                    }
                };
                let carried = match reprove_cached_table(layout, table, &extent, map_index, budget)
                {
                    ReplayProof::Carried(carried) => carried,
                    ReplayProof::Divergent => {
                        proven = false;
                        break;
                    }
                    ReplayProof::Refused => {
                        refused = true;
                        break;
                    }
                };
                recollected.retain_tables(
                    std::slice::from_ref(&carried),
                    &extent,
                    carried.address,
                    layout,
                    map_index,
                    budget,
                );
                carried_tables.push(carried);
            }
        }
        if !refused && recollected.refused.is_some() {
            // A refused target charge checked no span: the cursor
            // stays installed, like a refused read.
            refused = true;
        }
        if proven && recollected.invalid_span {
            proven = false;
        }
        if refused && budget.stopped_reason().is_none() {
            // A running pass: a fresh rescan would overwrite the
            // carried progress with its own unproven result, so the
            // object waits for a later pass, named.
            skipped.push(scan_skip(&module.path, REPLAY_UNPROVEN_REASON.into()));
            return SavedCursor::Wait;
        }
        if refused {
            dependency.targets.clear();
            resumed = None;
        } else if proven {
            dependency.targets = std::mem::take(&mut recollected.targets);
            if let Some(cursor) = resumed.as_mut() {
                cursor.cached_tables = carried_tables;
            }
        } else {
            budget.drop_stale_decode_cursors(pid, key.device, key.inode);
            dependency.targets.clear();
            resumed = None;
        }
    }
    if let Some(cursor) = resumed.as_ref().filter(|cursor| cursor.complete) {
        // Validated complete: re-emit the cached decode after
        // re-proving its bytes against current memory. Identity
        // (pin, fingerprint, dependencies, process generation)
        // cannot see a same-path exec or a writable-byte mutation
        // under an unchanged layout, so every cached table's full
        // declared extent is re-read from current memory and
        // re-decoded; a stale refutation proof is invalidated (or
        // rescanned beside changed entries), while any short read,
        // or decode divergence discards the cursor and rescans
        // fresh, while a refused read or stop keeps it installed
        // (no bytes were checked). The fingerprint proves the own layout
        // frozen and the use check above re-proved every dependency
        // range; the bracket below still re-validates the
        // re-retained targets and the generation before this
        // re-emit can publish.
        //
        // Residual (narrowed): a completed object with no tables
        // replays its absence on identity alone — there are no
        // rows to re-prove. Completion now implies a confirmed,
        // unheld empty (a held or first-sighting empty never
        // completes), so the replay trusts a twice-read absence; a
        // loader still relocating across both passes, and brand-new
        // runtime-built tables beside verified rows, stay out of
        // reach here. Both close with read-only/writable acquisition
        // split (writable ranges re-acquired every pass);
        // read-only bytes are pin-proven throughout.
        for table in &cursor.cached_tables {
            if let Some(file_offset) = table.file_offset {
                budget.note_resumed_table_admitted(TableIdentity {
                    device: key.device,
                    inode: key.inode,
                    file_offset,
                    version_word: u64::from(table.version.0) | (u64::from(table.version.1) << 8),
                    usable: table.decoded_slot_count(),
                });
            }
        }
        let mut carried_tables: Vec<ScannedTable> = Vec::with_capacity(cursor.cached_tables.len());
        let mut replay_verified = true;
        let mut replay_refused = false;
        for table in &cursor.cached_tables {
            let extent = match reread_table_extent(layout, table, mem, budget) {
                ReplayRead::Bytes(extent) => extent,
                ReplayRead::Divergent => {
                    replay_verified = false;
                    break;
                }
                ReplayRead::Unavailable | ReplayRead::Refused => {
                    replay_refused = true;
                    break;
                }
            };
            let carried = match reprove_cached_table(layout, table, &extent, map_index, budget) {
                ReplayProof::Carried(carried) => carried,
                ReplayProof::Divergent => {
                    replay_verified = false;
                    break;
                }
                ReplayProof::Refused => {
                    replay_refused = true;
                    break;
                }
            };
            carried_tables.push(carried);
        }
        if replay_refused && budget.stopped_reason().is_none() {
            // A running pass: keep the carried cursor and its rows;
            // the object waits for a later pass, named.
            skipped.push(scan_skip(&module.path, REPLAY_UNPROVEN_REASON.into()));
            return SavedCursor::Wait;
        }
        if replay_refused {
            // A refused re-read checked no bytes: the cursor stays
            // installed and the fresh (stopped) path below runs.
            dependency.targets.clear();
            resumed = None;
        } else if !replay_verified {
            // Divergent bytes under a matching identity (same-path
            // exec, runtime mutation): the cursor is discarded and
            // the fresh scan below supersedes it. Stale re-retained
            // targets are cleared so they cannot poison the fresh
            // bracket.
            budget.drop_stale_decode_cursors(pid, key.device, key.inode);
            dependency.targets.clear();
            resumed = None;
        } else if let Some(cursor) = resumed.as_mut() {
            cursor.cached_tables = carried_tables;
        }
    }
    if let Some(cursor) = resumed.as_ref().filter(|cursor| cursor.complete) {
        // ATTEMPT-RESTORE: a validated complete cursor proves a past
        // memory-backed decode (only sweep-entered passes complete),
        // so the re-emit carries the attempt it replays.
        module.table_decode_attempted = true;
        module.tables = cursor.cached_tables.clone();
        module.interfaces = cursor.cached_interfaces.clone();
        for (index, interface) in module.interfaces.iter_mut().enumerate() {
            interface.index = index;
        }
        if module.tables.is_empty() && !(getter_object && !hinted) {
            // Proven empty on an earlier pass (validated unchanged
            // since): the absence row stands, like a fresh complete
            // scan's.
            let refused = cursor.relocations_refused;
            skipped.push(no_table_row(&module.path, hinted, refused, false));
        }
        // Fully decoded (validated), regardless of pass stops: the
        // re-emit is complete even when the pass stopped elsewhere.
        // An unproven witness still withholds finished-ness.
        module.tables_scan_finished = !witness_unproven;
        // A completed decode proved unstopped on an earlier pass: the
        // replay carries it clear, witness or not.
        module.tables_decode_stopped = false;
        return SavedCursor::Replayed;
    }
    SavedCursor::Decode {
        key: cursor_key,
        fingerprint,
        resumed,
    }
}
