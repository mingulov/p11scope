//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/decode.rs
//!
//! Decoding one table candidate from observed words.

use super::*;

/// Decodes one candidate at `offset` inside `snapshot` (whose first byte is at
/// `base_address` in the target). Returns the table only when every published slot
/// is either NULL or points into a file-backed executable mapping — the criterion
/// that makes a run of pointers a function table rather than data that looks like one.
/// A 3.x table whose extension is unavailable or fails validation after a
/// complete validated 68-slot prefix decodes as that prefix, labelled with
/// its declared version and a `known_prefix` walk. An incomplete or invalid
/// legacy prefix is still rejected.
/// `ctx` carries the caller's runtime view and mislabelled-tail bar.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::scan) struct DecodeContext {
    /// Scopes the cardinality identity for tables without a stable file
    /// owner (heap/anonymous exact reads): `None` keeps the memory
    /// sweep's file-identity-only charging bit for bit.
    pub(in crate::discovery::scan) runtime_view: Option<ProcessViewId>,
    /// Applies the sweep's mislabelled-tail bar (at least two validated
    /// prefix entries); exact-address callers pass `false` for the
    /// provider-provenanced accept.
    pub(in crate::discovery::scan) strict_tail: bool,
}

pub(in crate::discovery::scan) fn decode_candidate(
    layout: LinuxLayout,
    snapshot: &[u8],
    offset: usize,
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    ctx: DecodeContext,
) -> Result<Option<(ScannedTable, usize)>, ()> {
    let width = layout.word_bytes();
    let Some(raw_word) = offset
        .checked_add(width)
        .and_then(|end| snapshot.get(offset..end))
    else {
        return Ok(None);
    };
    let word = read_word_le(raw_word, layout, 0).expect("one target word");
    let Some((version, spans, walk)) = spans_for(word) else {
        return Ok(None);
    };
    let Some(len) = span_bytes(layout, spans) else {
        return Ok(None);
    };
    let Some(address) = base_address.checked_add(offset as u64) else {
        return Ok(None);
    };
    let mut deleted_owner = None;
    let table_owner = match maps.resolve(address) {
        Resolved::File {
            device,
            inode,
            file_offset,
            raw_path,
            ..
        } => {
            deleted_owner = (inode != 0
                && scopekit_procfs::maps::deleted_name(&raw_path).is_some())
            .then_some((device, inode, raw_path));
            Some((device, inode, file_offset))
        }
        _ => None,
    };
    let file_offset = table_owner.map(|(_, _, file_offset)| file_offset);
    let available = &snapshot[offset..];
    let (bytes, mut short_prefix) = if let Some(bytes) = available.get(..len) {
        (bytes, false)
    } else {
        let Some(prefix_len) = exact_legacy_prefix_bytes(raw_word, layout) else {
            return Ok(None);
        };
        let Some(bytes) = available.get(..prefix_len) else {
            return Ok(None);
        };
        (bytes, true)
    };
    let full_extent_readable = !short_prefix;
    let mut refuting_ordinal: Option<usize> = None;

    // Validate the readable candidate before reserving decoded records.
    // Each validated slot is retained: file-backed entries as their normalized
    // (device, inode, file offset), NULLs as holes. The entry builder below
    // consumes this instead of re-resolving, and the runtime identity hashes it.
    // A 3.x candidate that fails past a complete validated 68-slot prefix
    // stops there and decodes as that prefix. When the extension is not
    // completely available, only the complete legacy prefix is walked.
    let mut non_null = 0usize;
    let mut prefix_non_null = 0usize;
    let field_count = if short_prefix {
        LEGACY_PREFIX_SLOTS
    } else {
        spans.iter().map(|span| span.fields().len()).sum()
    };
    let mut slots: Vec<Option<(String, Device, u64, u64)>> = Vec::with_capacity(field_count);
    let mut names: Vec<&'static str> = Vec::with_capacity(field_count);
    for ordinal in 0..field_count {
        if !budget.charge(1) {
            return Err(());
        }
        // The target's version word selects the layout. A pinned name catalog
        // that cannot name one of its ordinals refuses the candidate here,
        // before any table budget is admitted, instead of panicking later.
        let Some(name) = function_name(ordinal) else {
            return Ok(None);
        };
        names.push(name);
        let Ok(value) = read_function_pointer(bytes, layout, ordinal) else {
            return Ok(None);
        };
        if value == 0 {
            slots.push(None);
            continue;
        }
        non_null += 1;
        if ordinal < LEGACY_PREFIX_SLOTS {
            prefix_non_null += 1;
        }
        let Resolved::File {
            permissions,
            path,
            raw_path,
            device,
            inode,
            file_offset,
        } = maps.resolve(value)
        else {
            // Anonymous or unmapped ⇒ not a function table, unless the
            // failure is a mislabelled tail past a complete legacy prefix.
            if !mislabelled_tail_ordinal(version, ordinal, prefix_non_null, ctx.strict_tail) {
                return Ok(None);
            }
            // Only a structural failure refutes the wider layouts: unmapped
            // memory, or anonymous memory without execute permission (which
            // cannot hold code). Executable anonymous memory (JIT code,
            // trampolines) may hold a real extension the scanner cannot
            // attach, so it proves nothing.
            let refutes = match maps.containing(value) {
                None => true,
                Some(entry) => entry.permissions[2] != b'x',
            };
            if refutes {
                refuting_ordinal = Some(ordinal);
            }
            short_prefix = true;
            break;
        };
        if permissions[2] != b'x' {
            // A file-backed pointer into data ⇒ not a function table,
            // unless the failure is a mislabelled tail past a complete
            // legacy prefix. Data cannot hold the extension, so the
            // failure refutes the wider layouts.
            if !mislabelled_tail_ordinal(version, ordinal, prefix_non_null, ctx.strict_tail) {
                return Ok(None);
            }
            refuting_ordinal = Some(ordinal);
            short_prefix = true;
            break;
        }
        // A library that was replaced on disk is scanned through its own
        // mapping. Its functions are named as the library is, and the pin
        // decides whether this deleted file is held.
        let own_file = deleted_owner.as_ref().is_some_and(|(owner, number, name)| {
            (*owner, *number) == (device, inode) && *name == raw_path
        });
        let path = match path {
            MappedPath::Usable(path) => Some(path.display().to_string()),
            MappedPath::Unusable { .. } if own_file => {
                Some(String::from_utf8_lossy(&raw_path).into_owned())
            }
            MappedPath::Unusable { .. } => None,
        };
        let Some(path) = path else {
            // Deleted/ambiguous pathname ⇒ cannot become an attach target,
            // unless the failure is a mislabelled tail past a complete
            // legacy prefix. The mapping is executable (a non-executable
            // one failed above), so it may hold real code reached through
            // a path the scanner cannot use: no refutation.
            if !mislabelled_tail_ordinal(version, ordinal, prefix_non_null, ctx.strict_tail) {
                return Ok(None);
            }
            short_prefix = true;
            break;
        };
        slots.push(Some((path, device, inode, file_offset)));
    }
    // A short accept walked a known prefix, never the declared layout:
    // the `known_prefix` label carries that quirk into surfaces and the
    // existing surface-gap verdict, with the declared version untouched.
    let (walk, decoded_entries) = if short_prefix {
        slots.truncate(LEGACY_PREFIX_SLOTS);
        names.truncate(LEGACY_PREFIX_SLOTS);
        non_null = prefix_non_null;
        ("known_prefix", LEGACY_PREFIX_SLOTS)
    } else {
        (walk, field_count)
    };
    if non_null == 0 {
        return Ok(None);
    }
    let len = if short_prefix {
        let Ok(prefix_len) = table_bytes(layout, LEGACY_PREFIX_SLOTS) else {
            return Ok(None);
        };
        prefix_len
    } else {
        len
    };
    // Byte-identical repeats skip the candidate+entry charge but still decode
    // below. Without a stable file owner there is no file identity; a
    // view-scoped caller instead identifies the table by (view, address,
    // content), so a freed slot reallocated with different entries charges
    // again while a genuine repeat does not.
    let identity =
        table_owner
            .filter(|(_, inode, _)| *inode != 0)
            .map(|(device, inode, file_offset)| TableIdentity {
                device,
                inode,
                file_offset,
                version_word: word,
                usable: decoded_entries,
            });
    let runtime_identity = if identity.is_none() {
        ctx.runtime_view.map(|view| RuntimeTableIdentity {
            view,
            address,
            version_word: word,
            usable: decoded_entries,
            content: runtime_content_hash(
                word,
                decoded_entries,
                &slots
                    .iter()
                    .map(|slot| {
                        slot.as_ref()
                            .map(|(_, device, inode, file_offset)| (*device, *inode, *file_offset))
                    })
                    .collect::<Vec<_>>(),
            ),
        })
    } else {
        None
    };
    let repeat = identity
        .as_ref()
        .is_some_and(|id| budget.table_already_admitted(id))
        || runtime_identity
            .as_ref()
            .is_some_and(|id| budget.runtime_table_already_admitted(id));
    if !budget.admit_decoded_table(decoded_entries) {
        return Err(());
    }
    if !repeat {
        if !budget.admit_table(decoded_entries) {
            return Err(());
        }
        if let Some(id) = identity
            && !budget.note_table_admitted(id)
        {
            return Err(());
        }
        if let Some(id) = runtime_identity
            && !budget.note_runtime_table_admitted(id)
        {
            return Err(());
        }
    }

    let mut entries = Vec::with_capacity(non_null);
    let mut null_entries = Vec::with_capacity(decoded_entries - non_null);
    for (slot, &name) in slots.iter().zip(&names) {
        // Provisional ABI-positional label, not an attribution: presenting it
        // as the provider's function name requires linkage-or-manifest
        // authorization, applied where the table's evidence is complete (plan
        // lowering), where an unauthorized table is named `unknown`. Internal
        // same-ordinal matching (fallback proofs) keeps using these labels;
        // only the presented names are gated.
        let Some((object_path, device, inode, file_offset)) = slot else {
            null_entries.push(name);
            continue;
        };
        entries.push(ScannedEntry {
            name,
            object: ObjectKey {
                device: *device,
                inode: *inode,
            },
            object_path: object_path.clone(),
            file_offset: *file_offset,
        });
    }
    let extension_impossible = full_extent_readable
        && version.0 == 3
        && refuting_ordinal
            .is_some_and(|ordinal| (LEGACY_PREFIX_SLOTS..STANDARD_30_SLOTS).contains(&ordinal));
    Ok(Some((
        ScannedTable {
            version,
            walk,
            entries,
            null_entries,
            unpinned: Vec::new(),
            address,
            file_offset,
            // Heuristic memory decode: publication evidence (interface
            // linkage, a live return, manifest agreement) is attached by the
            // caller that owns it, never manufactured here.
            live_return: false,
            manifest_supported: false,
            extension_impossible,
        },
        len,
    )))
}

/// Decode one table whose first byte is at `address`, using the same bounded
/// layout decoder as heuristic memory discovery.  Callers own the bounded
/// `/proc/<pid>/mem` read; this helper only accepts a complete table snapshot.
/// `runtime_view` scopes the cardinality identity for tables without a stable
/// file owner; pass the reading view for exact-address validation, `None`
/// only where no view exists (unit fixtures). The mislabelled-tail bar
/// stays at the previous single-entry accept: the caller's address (the
/// provider's own getter result or an exact pool address) rules out the
/// BSS lookalike the sweep bar exists for.
pub(crate) fn decode_exact_table(
    snapshot: &[u8],
    address: u64,
    layout: LinuxLayout,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    runtime_view: Option<ProcessViewId>,
) -> Result<Option<ScannedTable>, ()> {
    decode_candidate(
        layout,
        snapshot,
        0,
        address,
        maps,
        budget,
        DecodeContext {
            runtime_view,
            strict_tail: false,
        },
    )
    .map(|decoded| decoded.map(|(table, _)| table))
}

/// Decode words acquired through a typed getter or independently corroborated
/// ordinal source. Header metadata does not determine which words exist. NULL,
/// unusable and unavailable positions remain distinct; only complete words
/// supplied by the acquisition are represented here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_observed_words(
    version: (u8, u8),
    words: &[u64],
    limit: usize,
    address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    runtime_view: Option<ProcessViewId>,
) -> Result<Option<ScannedTable>, ()> {
    if limit > 104 || words.len() > limit {
        return Ok(None);
    }
    let mut entries = Vec::new();
    let mut null_entries = Vec::new();
    let mut unpinned = Vec::new();
    for (ordinal, &value) in words.iter().enumerate() {
        if !budget.charge(1) {
            return Err(());
        }
        let Some(name) = function_name(ordinal) else {
            return Ok(None);
        };
        if value == 0 {
            null_entries.push(name);
            continue;
        }
        let target = match maps.resolve(value) {
            Resolved::File {
                permissions,
                path: MappedPath::Usable(path),
                device,
                inode,
                file_offset,
                ..
            } if inode != 0 && permissions[2] == b'x' => Some((path, device, inode, file_offset)),
            _ => None,
        };
        if let Some((path, device, inode, file_offset)) = target {
            entries.push(ScannedEntry {
                name,
                object: ObjectKey { device, inode },
                object_path: path.display().to_string(),
                file_offset,
            });
        } else {
            unpinned.push(Skipped {
                subject: name.to_string(),
                reason: "observed function target is not a usable file-backed executable address"
                    .to_string(),
            });
        }
    }
    let version_word = u64::from(version.0) | (u64::from(version.1) << 8);
    let usable = words.len();
    let file_owner = match maps.resolve(address) {
        Resolved::File {
            device,
            inode,
            file_offset,
            ..
        } if inode != 0 => Some((device, inode, file_offset)),
        _ => None,
    };
    let mut content = 0xcbf2_9ce4_8422_2325u64;
    for word in [version_word, usable as u64]
        .into_iter()
        .chain(words.iter().copied())
    {
        for byte in word.to_le_bytes() {
            content = (content ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        }
    }
    let file_identity = file_owner.map(|(device, inode, file_offset)| TableIdentity {
        device,
        inode,
        file_offset,
        version_word,
        usable,
    });
    let runtime_identity = if file_identity.is_none() {
        runtime_view.map(|view| RuntimeTableIdentity {
            view,
            address,
            version_word,
            usable,
            content,
        })
    } else {
        None
    };
    let repeat = file_identity
        .as_ref()
        .is_some_and(|id| budget.table_already_admitted(id))
        || runtime_identity
            .as_ref()
            .is_some_and(|id| budget.runtime_table_already_admitted(id));
    if !budget.admit_decoded_table(usable) || (!repeat && !budget.admit_table(usable)) {
        return Err(());
    }
    if !repeat {
        if let Some(id) = file_identity
            && !budget.note_table_admitted(id)
        {
            return Err(());
        }
        if let Some(id) = runtime_identity
            && !budget.note_runtime_table_admitted(id)
        {
            return Err(());
        }
    }
    let table = ScannedTable {
        version,
        walk: if usable == limit && unpinned.is_empty() {
            "full"
        } else {
            "known_prefix"
        },
        entries,
        null_entries,
        unpinned,
        address,
        file_offset: file_owner.map(|(_, _, offset)| offset),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    };
    if let Some(id) = runtime_identity {
        budget.runtime_table_contents.insert(
            (id.view, id.address, id.version_word, id.usable),
            (
                stored_table_content_hash(&table, version_word, usable),
                id.content,
            ),
        );
    }
    Ok(Some(table))
}

/// Only validated targets become dependencies. Invalid observed words remain
/// in the table's partial diagnostics and private content fingerprint.
pub(crate) fn decoded_table_addresses(
    snapshot: &[u8],
    layout: LinuxLayout,
    table: &ScannedTable,
) -> Option<Vec<u64>> {
    table
        .entries
        .iter()
        .map(|entry| {
            let ordinal = usize::from(standard_ordinal(entry.name)?);
            read_function_pointer(snapshot, layout, ordinal).ok()
        })
        .collect()
}

/// Whether a kept decode dominates an anchor candidate, mirroring the
/// overlap pass below (validated desc, length desc, start asc). A
/// candidate covered by a validated table, or by an overlapping longer
/// decode, adds no coverage; equal-length unvalidated ties go to the
/// earlier start. Accepted residuals: same-start pairs where a future
/// longer decode covers the shorter (the survivor covers the same words;
/// admission dedups by object+offset); overlapping decodes performed
/// before their dominator appears — a shorter (or equal-length
/// later-start) decode the overlap pass drops once the longer (or
/// earlier-start) overlapper decodes, since the skip only sees the past;
/// and validated discards that hide an overlapping candidate from a
/// future validated survivor (contrived).
pub(in crate::discovery::scan) fn anchor_kept_dominates(
    kept_start: usize,
    kept_len: usize,
    kept_validated: bool,
    candidate: usize,
    candidate_len: usize,
) -> bool {
    candidate != kept_start
        && candidate < kept_start.saturating_add(kept_len)
        && kept_start < candidate.saturating_add(candidate_len)
        && (kept_validated
            || kept_len > candidate_len
            || (kept_len == candidate_len && kept_start < candidate))
}
