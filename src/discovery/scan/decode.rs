//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

pub(super) const INTERFACE_NAME_CAP: usize = 64;

pub(super) const STANDARD_INTERFACE_NAME: &[u8] = b"PKCS 11";

pub(crate) const MAX_TABLE_CANDIDATES: usize = 512;

/// Slots in the 2.x `CK_FUNCTION_LIST` prefix every 3.x layout starts
/// with: the accepted width when a 3.x-labelled table validates only
/// its legacy prefix (a provider mislabelling quirk).
pub(super) const LEGACY_PREFIX_SLOTS: usize = 68;

/// Slots in a 3.0/3.1 `CK_FUNCTION_LIST_3_0`: a structural failure inside
/// `LEGACY_PREFIX_SLOTS..STANDARD_30_SLOTS` — unmapped memory, file-backed
/// non-executable memory, or anonymous non-executable memory — refutes both
/// the 92-wide and the 104-wide hypotheses, leaving the 68-slot prefix
/// complete. Executable anonymous memory and executable unusable-path
/// mappings prove nothing: they may hold a real extension.
pub(super) const STANDARD_30_SLOTS: usize = 92;

pub(super) const MAX_DECODED_TABLE_ENTRIES: usize = 512 * 104;

pub(crate) const MAX_INTERFACE_RECORDS: usize = 512;

/// Stable marker inside the scan's own verified-absence vocabulary. The
/// scan-to-live-candidate completeness boundary (`scan_skip_truncates`)
/// matches these markers — the push sites below must keep using them.
pub(crate) const NO_TABLE_FOUND_MARKER: &str =
    "no function table was found in its file-backed data";

/// Skip reason for a module whose table the memory scan cannot see: the
/// fixed diagnosis plus the action that observes such a provider. One
/// line; `module_path` is the skipped module's own path.
pub(crate) fn no_table_found_reason(module_path: &str, hinted: bool) -> String {
    let named = if hinted {
        "matched a --module hint; "
    } else {
        ""
    };
    let quoted = shell_quote_module_path(module_path);
    format!(
        "{named}{NO_TABLE_FOUND_MARKER}; a table built at run time in .bss or on the heap is \
         outside the memory scan's reach; to observe it, run p11scope-discover --module \
         {quoted} -o <manifest.json> and pass --manifest <manifest.json>"
    )
}

/// Stable marker for the executable-segment-data coverage gap: file-backed
/// data the sweep never examines, so a no-table verdict over the swept
/// mappings is unproven there. This marker is deliberately outside the
/// verified-absence vocabulary above — `scan_skip_truncates` fails closed
/// on it — and a pin test names it among the truncating reasons.
pub(crate) const RX_RESIDENT_DATA_MARKER: &str =
    "file-backed data inside an executable segment was not scanned";

/// Skip reason for a module whose file keeps readable data inside an
/// executable segment (`.rodata` in the executable LOAD on the default
/// aarch64 link): the memory sweep reads non-executable mappings only,
/// so that data is never examined and its absence is unproven. A named,
/// counted coverage gap, never verified absence. One line;
/// `module_path` is the skipped module's own path.
pub(crate) fn rx_resident_data_reason(module_path: &str, hinted: bool) -> String {
    let named = if hinted {
        "matched a --module hint; "
    } else {
        ""
    };
    let quoted = shell_quote_module_path(module_path);
    format!(
        "{named}{RX_RESIDENT_DATA_MARKER}; a const table there is outside the memory scan's reach; \
         to observe it, run p11scope-discover --module {quoted} -o <manifest.json> and pass \
         --manifest <manifest.json>"
    )
}

/// Stable marker for the unproven-executable-segment coverage gap:
/// the file's structure could not prove its executable bytes are
/// code-only (sectionless or otherwise unevaluated contents), and the
/// sweep never examines executable mappings — so absence there is
/// unproven. Like the data marker above, deliberately outside the
/// verified-absence vocabulary: `scan_skip_truncates` fails closed on
/// it, and a pin test names it among the truncating reasons.
pub(crate) const RX_UNPROVEN_SEGMENT_MARKER: &str =
    "an executable segment that could not be proven code-only was not scanned";

/// Skip reason for a module whose executable bytes are unproven: file
/// structure names no code-only proof, so file-backed bytes there may
/// hold data the memory sweep never examines. A named, counted
/// coverage gap, never verified absence. One line; `module_path` is
/// the skipped module's own path.
pub(crate) fn rx_unproven_segment_reason(module_path: &str, hinted: bool) -> String {
    let named = if hinted {
        "matched a --module hint; "
    } else {
        ""
    };
    let quoted = shell_quote_module_path(module_path);
    format!(
        "{named}{RX_UNPROVEN_SEGMENT_MARKER}; file-backed bytes there may hold data outside the \
         memory scan's reach; to observe it, run p11scope-discover --module {quoted} -o \
         <manifest.json> and pass --manifest <manifest.json>"
    )
}

/// The not-scanned RX gap row for one proof verdict: the data reason
/// for positive evidence, the unproven reason for the fail-closed
/// arm and for never-read files (no proof was ever taken, so the
/// executable bytes are unproven too — the same named, truncating,
/// pinned gap). Callers only invoke this when the proof needs a gap.
pub(crate) fn rx_gap_reason(proof: RxSegmentProof, module_path: &str, hinted: bool) -> String {
    match proof {
        RxSegmentProof::HoldsData => rx_resident_data_reason(module_path, hinted),
        RxSegmentProof::Unproven | RxSegmentProof::Unevaluated => {
            rx_unproven_segment_reason(module_path, hinted)
        }
        RxSegmentProof::CodeOnly => {
            debug_assert!(false, "no RX gap row is owed for proven code-only bytes");
            rx_resident_data_reason(module_path, hinted)
        }
    }
}

/// Whether a skip reason is either not-scanned RX gap row (data or
/// unproven): the render backstop's dedupe must recognize both so a
/// scan-filed gap is never doubled.
pub(crate) fn reason_is_rx_gap(reason: &str) -> bool {
    reason.contains(RX_RESIDENT_DATA_MARKER) || reason.contains(RX_UNPROVEN_SEGMENT_MARKER)
}

/// Stable marker for a decode the scan withheld instead of finishing
/// (held, re-prove debt, or an unavailable witness): the scan suppresses
/// its own rows for such a module, so the render backstop must not fill
/// in verified absence. Deliberately outside the verified-absence
/// vocabulary above: `scan_skip_truncates` fails closed on it.
pub(crate) const DECODE_UNPROVEN_MARKER: &str =
    "the table decode was withheld for a later pass and proved no absence";

/// Skip reason for a module whose decode never finished: no absence may be
/// claimed, and a later scan re-reads the object from current memory. One
/// line; `module_path` is the module's own path.
pub(crate) fn unproven_decode_reason(module_path: &str) -> String {
    format!(
        "{}: {DECODE_UNPROVEN_MARKER}; a later scan re-reads it from current memory",
        shell_quote_module_path(module_path)
    )
}

pub(crate) const HINT_NOT_MAPPED_REASON: &str = "not mapped in the target";

pub(crate) const NO_ABSOLUTE_PATHNAME_REASON: &str = "no absolute pathname in /proc/<pid>/maps";

/// A still-mapped executable object whose file was replaced on disk
/// while running (the maps line reads ` (deleted)`): code the scan
/// cannot open or identify may still execute PKCS#11 calls, so the
/// omission is loss — never "not loss" (owner rule 2026-11-09,
/// data-always).
pub(crate) const REPLACED_PROVIDER_REASON: &str =
    "replaced on disk while running; not examined, calls not counted";

pub(super) fn raw_anchor_overlaps_metadata(
    ranges: &[(u64, u64)],
    offset: u64,
    width: usize,
) -> bool {
    let Some(end) = offset.checked_add(width as u64) else {
        return true;
    };
    let next = ranges.partition_point(|(_, end)| *end <= offset);
    ranges.get(next).is_some_and(|(start, _)| *start < end)
}

/// Identity of one decoded provider table: the file holding its version word
/// plus the word and the decoded extent. Repeats skip the candidate+entry
/// admission charge but still decode per view — this key is never a decode
/// cache: runtime addresses stay out because they are generation-local.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TableIdentity {
    pub(crate) device: Device,
    pub(crate) inode: u64,
    pub(crate) file_offset: u64,
    pub(crate) version_word: u64,
    pub(crate) usable: usize,
}

/// Cardinality identity for one runtime (heap/anonymous) table decode: the
/// capture-local view plus the address plus a content hash over the
/// normalized entries. `TableIdentity` deliberately excludes runtime
/// addresses as generation-local; this key includes them *because* it is
/// scoped to one process generation, and the content hash is what keeps
/// address reuse honest — a freed slot reallocated with different entries
/// is a different table and charges again. Like `TableIdentity` this is
/// never a decode cache: repeats still decode, still spend I/O and work,
/// and still re-resolve ownership; only the candidate+entry cardinality
/// charge is deduplicated. The set grows only on charged admissions, so
/// it stays within the same 512-candidate ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RuntimeTableIdentity {
    pub(crate) view: ProcessViewId,
    pub(crate) address: u64,
    pub(crate) version_word: u64,
    pub(crate) usable: usize,
    pub(crate) content: u64,
}

/// Cardinality identity for one decoded interface triple: the linked
/// table's repeat identity plus the interface's own (name, flags). Repeats
/// skip the interface-record charge but still decode per scan — this key is
/// never a decode cache, exactly like the table keys. Positions stay out:
/// neither the triple's scan offset nor the table's vec index identifies an
/// interface across rescans.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InterfaceIdentity {
    pub(crate) table: InterfaceTableKey,
    pub(crate) name: InterfaceNameKey,
    pub(crate) flags: u64,
}

/// The table half of an interface identity, mirroring `decode_candidate`:
/// a file-backed table contributes its `TableIdentity`, a table without a
/// stable file owner contributes a view-scoped content-sensitive
/// `RuntimeTableIdentity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InterfaceTableKey {
    File(TableIdentity),
    Runtime(RuntimeTableIdentity),
}

/// The name half of an interface identity: a NULL pointer, an unreadable
/// name, or the exact bounded bytes the scan read. Only the bytes variant
/// carries any target content, and it is never rendered in capture output.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InterfaceNameKey {
    Null,
    Unreadable,
    Bytes(Vec<u8>),
}

/// FNV-1a over the normalized table content: version word, usable slot
/// count, then per ordinal a null marker or the entry's (device, inode,
/// file offset). Paths stay out — identity is by file, not spelling —
/// and addresses stay out — identity is generation-scoped already.
pub(super) fn runtime_content_hash(
    version_word: u64,
    usable: usize,
    slots: &[Option<(Device, u64, u64)>],
) -> u64 {
    const BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x100_0000_01b3;
    let mut hash = BASIS;
    for word in [version_word, usable as u64] {
        for byte in word.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    for slot in slots {
        match slot {
            None => {
                hash ^= 0x00;
                hash = hash.wrapping_mul(PRIME);
            }
            Some((device, inode, file_offset)) => {
                hash ^= 0x01;
                hash = hash.wrapping_mul(PRIME);
                for word in [device.major, device.minor, *inode, *file_offset] {
                    for byte in word.to_le_bytes() {
                        hash ^= u64::from(byte);
                        hash = hash.wrapping_mul(PRIME);
                    }
                }
            }
        }
    }
    hash
}

/// The interface identity for one decoded triple: the linked table's
/// repeat key plus the interface's own (name, flags). The table half is
/// derived exactly like `decode_candidate` derives it — file owner from the
/// table address when it has a stable one, otherwise a view-scoped
/// content-sensitive runtime key — so an interface repeat agrees with a
/// table repeat. Returns `None` only where the table has neither (no view
/// for a runtime table): those triples are never deduplicated and always
/// charge, mirroring the table path.
pub(super) fn interface_identity(
    table: &ScannedTable,
    name_class: &'static str,
    name_private: &Option<Vec<u8>>,
    flags: u64,
    maps: &MapIndex<'_>,
    runtime_view: Option<ProcessViewId>,
) -> Option<InterfaceIdentity> {
    let version_word = u64::from(table.version.0) | (u64::from(table.version.1) << 8);
    // Identity follows actual observed positions, independently of metadata.
    let usable = table.decoded_slot_count();
    let key = match maps.resolve(table.address) {
        Resolved::File {
            device,
            inode,
            file_offset,
            ..
        } if inode != 0 => InterfaceTableKey::File(TableIdentity {
            device,
            inode,
            file_offset,
            version_word,
            usable,
        }),
        _ => {
            let view = runtime_view?;
            InterfaceTableKey::Runtime(RuntimeTableIdentity {
                view,
                address: table.address,
                version_word,
                usable,
                content: stored_table_content_hash(table, version_word, usable),
            })
        }
    };
    let name = match (name_class, name_private) {
        ("null", _) => InterfaceNameKey::Null,
        (_, Some(raw)) => InterfaceNameKey::Bytes(raw.clone()),
        _ => InterfaceNameKey::Unreadable,
    };
    Some(InterfaceIdentity {
        table: key,
        name,
        flags,
    })
}

/// FNV-1a over a decoded table's stored records: version word, usable slot
/// count, then per entry its ordinal name plus normalized target and per
/// NULL its ordinal name. Entries decode in ordinal order and carry their
/// ordinal names, so stored order identifies content without reconstructing
/// per-ordinal slots; unpinned records hash too, so a later binding never
/// collides with the scan-time record.
pub(super) fn stored_table_content_hash(
    table: &ScannedTable,
    version_word: u64,
    usable: usize,
) -> u64 {
    const BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x100_0000_01b3;
    let mut hash = BASIS;
    for word in [version_word, usable as u64] {
        for byte in word.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    for entry in &table.entries {
        hash ^= 0x01;
        hash = hash.wrapping_mul(PRIME);
        for byte in entry.name.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
        for word in [
            entry.object.device.major,
            entry.object.device.minor,
            entry.object.inode,
            entry.file_offset,
        ] {
            for byte in word.to_le_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(PRIME);
            }
        }
    }
    for name in &table.null_entries {
        hash ^= 0x00;
        hash = hash.wrapping_mul(PRIME);
        for byte in name.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    for unpinned in &table.unpinned {
        hash ^= 0x03;
        hash = hash.wrapping_mul(PRIME);
        for byte in unpinned.subject.bytes().chain(unpinned.reason.bytes()) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    hash
}

pub(super) fn observed_interface_identity(
    table: &ScannedTable,
    name_class: &'static str,
    name_private: &Option<Vec<u8>>,
    flags: u64,
    maps: &MapIndex<'_>,
    runtime_view: Option<ProcessViewId>,
    budget: &CaptureWorkBudget,
) -> Option<InterfaceIdentity> {
    let mut identity =
        interface_identity(table, name_class, name_private, flags, maps, runtime_view)?;
    if let InterfaceTableKey::Runtime(key) = &mut identity.table
        && let Some((shape, content)) = budget.runtime_table_contents.get(&(
            key.view,
            key.address,
            key.version_word,
            key.usable,
        ))
        && key.content == *shape
    {
        key.content = *content;
    }
    Some(identity)
}

/// The walk label every surface publisher reports for scanned table
/// `index` of a module: `full` when the legacy-prefix proof holds,
/// otherwise the raw decoder walk. A table an interface record links
/// keeps the raw decoder walk, as the interface surfaces do, so one table
/// never publishes both `full` and `known_prefix`. Plan lowering, engine
/// history and semantic completeness all use this one helper, so a proven
/// table is never `full` in one place and `known_prefix` in another.
pub(crate) fn published_walk(
    index: usize,
    tables: &[ScannedTable],
    interfaces: &[ScannedInterface],
    exports: &ObjectExports<'_>,
) -> &'static str {
    let table = &tables[index];
    let linked = interfaces
        .iter()
        .any(|interface| interface.table == Some(index));
    if !linked && proven_complete_legacy_prefix(table, exports) {
        "full"
    } else {
        table.walk
    }
}

/// Version word → the field spans that describe that layout. Returns `None` when the
/// word is not a plausible `CK_VERSION` header or the layout is one we refuse to walk.
pub(crate) fn spans_for(word: u64) -> Option<((u8, u8), &'static [TableSpan], &'static str)> {
    if word & !0xffff != 0 {
        return None;
    }
    let major = (word & 0xff) as u8;
    let minor = ((word >> 8) & 0xff) as u8;
    // The scan follows the helper/manifest versioning rule (owner-approved
    // 2026-09-27): any minor of a known major (2.x, 3.x) is plausible and
    // handed to `tables_for`, which walks a newer minor as its known
    // prefix and refuses a new major. There is deliberately no upper minor
    // bound — `tables_for` maps every 0..=255 minor of a known major to a
    // bounded known prefix (68 / 104 slots), never to a wider walk. The
    // widened gate is safe because the version word is only plausibility:
    // a candidate becomes a table only after every structural check still
    // passes — all published slots NULL or pointing into the module's
    // executable mappings (`decode_candidate`), export agreement where the
    // table's evidence is complete (`export_agreement`), and the
    // table-bytes bound (`span_bytes` / `exact_table_bytes`).
    if !matches!(major, 2 | 3) {
        return None;
    }
    let version = cryptoki_sys::CK_VERSION { major, minor };
    // 2.x tables in memory are legacy CK_FUNCTION_LIST; 3.x tables are the
    // interface layouts (92/104 slots) — spec §4.1 step 4's N table.
    let surface = if major == 2 {
        Surface::LegacyFunctionList { version }
    } else {
        Surface::StandardInterface { version }
    };
    match tables_for(surface) {
        TableSet::Walk(spans) => Some(((major, minor), spans, "full")),
        TableSet::WalkKnownPrefix(spans) => Some(((major, minor), spans, "known_prefix")),
        TableSet::Refuse => None,
    }
}

/// How many bytes a layout occupies, including the version header word.
pub(super) fn span_bytes(layout: LinuxLayout, spans: &[TableSpan]) -> Option<usize> {
    table_bytes(layout, spans.iter().map(|span| span.fields().len()).sum()).ok()
}

pub(crate) fn exact_table_bytes(header: &[u8], layout: LinuxLayout) -> Option<usize> {
    let word = read_word_le(header, layout, 0).ok()?;
    let (_, spans, _) = spans_for(word)?;
    span_bytes(layout, spans)
}

/// The minimum extent a plausible 3.x table can expose when its extension
/// is unavailable. This only bounds acquisition; every legacy slot still
/// has to pass the normal decoder before the prefix can be admitted.
pub(crate) fn exact_legacy_prefix_bytes(header: &[u8], layout: LinuxLayout) -> Option<usize> {
    let word = read_word_le(header, layout, 0).ok()?;
    let (version, spans, _) = spans_for(word)?;
    if version.0 != 3
        || spans.iter().map(|span| span.fields().len()).sum::<usize>() < LEGACY_PREFIX_SLOTS
    {
        return None;
    }
    table_bytes(layout, LEGACY_PREFIX_SLOTS).ok()
}

/// The first `slots` non-NULL function pointers of one complete table
/// snapshot, in ordinal order: the decoded-count-bounded form of the
/// unbounded whole-layout read, for tables whose declared layout is
/// wider than their validated prefix. Refuses a header no layout walks
/// and a count wider than the walked layout, instead of reading past it.
pub(crate) fn exact_table_addresses_n(
    snapshot: &[u8],
    layout: LinuxLayout,
    slots: usize,
) -> Option<Vec<u64>> {
    let word = read_word_le(snapshot, layout, 0).ok()?;
    let (_, spans, _) = spans_for(word)?;
    let walked: usize = spans.iter().map(|span| span.fields().len()).sum();
    if slots > walked {
        return None;
    }
    let mut addresses = Vec::new();
    for ordinal in 0..slots {
        let address = read_function_pointer(snapshot, layout, ordinal).ok()?;
        if address != 0 {
            addresses.push(address);
        }
    }
    Some(addresses)
}

/// Whether a slot-validation failure at `ordinal` still leaves a complete
/// validated 68-slot legacy prefix: the mislabelled-table shape (a 3.x
/// version word over a 2.x table), accepted as its prefix instead of
/// rejected. `prefix_non_null` counts validated non-NULL slots below 68.
/// On the sweep (`strict_tail`) at least two are required so a
/// single-entry BSS lookalike cannot admit a second table and churn the
/// attach set pass to pass. Exact-address callers pass `false`: the
/// provider's own address rules out a BSS lookalike, so one validated
/// entry keeps the previous accept.
pub(super) fn mislabelled_tail_ordinal(
    version: (u8, u8),
    ordinal: usize,
    prefix_non_null: usize,
    strict_tail: bool,
) -> bool {
    let admitted = if strict_tail {
        prefix_non_null > 1
    } else {
        prefix_non_null > 0
    };
    version.0 == 3 && ordinal >= LEGACY_PREFIX_SLOTS && admitted
}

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
pub(super) struct DecodeContext {
    /// Scopes the cardinality identity for tables without a stable file
    /// owner (heap/anonymous exact reads): `None` keeps the memory
    /// sweep's file-identity-only charging bit for bit.
    pub(super) runtime_view: Option<ProcessViewId>,
    /// Applies the sweep's mislabelled-tail bar (at least two validated
    /// prefix entries); exact-address callers pass `false` for the
    /// provider-provenanced accept.
    pub(super) strict_tail: bool,
}

pub(super) fn decode_candidate(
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
    let table_owner = match maps.resolve(address) {
        Resolved::File {
            device,
            inode,
            file_offset,
            ..
        } => Some((device, inode, file_offset)),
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
            device,
            inode,
            file_offset,
            ..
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
        let MappedPath::Usable(path) = path else {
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
        slots.push(Some((
            path.display().to_string(),
            device,
            inode,
            file_offset,
        )));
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
pub(super) fn anchor_kept_dominates(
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

#[allow(clippy::too_many_arguments)]
pub(super) fn detect_tables_with_clock<F: FnMut() -> Option<u64>>(
    layout: LinuxLayout,
    snapshot: &[u8],
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    export_evidence: Option<&ObjectExports<'_>>,
    excluded_anchor_ranges: &[(u64, u64)],
    mut now: F,
) -> (Vec<ScannedTable>, Vec<String>) {
    // Resumed sweep: start where the earlier pass stopped (call entry
    // consumes the resume, so a sweep that never runs cannot leak it
    // into the next object).
    let (resume_word, resume_anchors) = budget.take_table_resume();
    let mut skipped = Vec::new();
    let mut found: Vec<(usize, usize, bool, ScannedTable)> = Vec::new();
    let mut anchors: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    if let Some(exports) = export_evidence {
        if let Some(cached) = resume_anchors {
            // The prologue already ran on an earlier pass (mappings
            // fingerprinted unchanged since): reuse its anchors with no
            // charges, so every pass spends its budget on new words.
            anchors = cached;
        } else {
            if let Err(reason) = budget.spend(maps.entries().len() as u64) {
                return (Vec::new(), vec![reason.to_string()]);
            }
            let executable: Vec<_> = maps
                .entries()
                .iter()
                .filter(|mapping| {
                    mapping.device == exports.object.device
                        && mapping.inode == exports.object.inode
                        && mapping.permissions[2] == b'x'
                })
                .collect();
            for (name, file_offset) in exports.symbols {
                if let Some(reason) = budget.check_deadline(now()) {
                    return (Vec::new(), vec![reason.to_string()]);
                }
                if let Err(reason) = budget.spend(1) {
                    return (Vec::new(), vec![reason.to_string()]);
                }
                let Some(ordinal) = standard_ordinal(name).map(usize::from) else {
                    continue;
                };
                for mapping in &executable {
                    if let Some(reason) = budget.check_deadline(now()) {
                        return (Vec::new(), vec![reason.to_string()]);
                    }
                    if let Err(reason) = budget.spend(1) {
                        return (Vec::new(), vec![reason.to_string()]);
                    }
                    if let Some(address) = file_offset
                        .checked_sub(mapping.file_offset)
                        .and_then(|delta| mapping.start.checked_add(delta))
                        .filter(|address| *address < mapping.end)
                    {
                        let ordinals = anchors.entry(address).or_default();
                        if !ordinals.contains(&ordinal) {
                            ordinals.push(ordinal);
                        }
                    }
                }
            }
            // A completed prologue publishes its anchors for the frontier
            // cursor; a prologue that stops early publishes nothing, so the
            // next pass re-runs it whole.
            budget.note_table_anchors(anchors.clone());
        }
    }
    // Anchor addresses span the provider's executable mappings: a
    // word outside that span cannot be an anchor, so the per-word
    // tree lookup below only runs inside it.
    let anchor_span = match (anchors.keys().next(), anchors.keys().next_back()) {
        (Some(low), Some(high)) => Some((*low, *high)),
        _ => None,
    };
    // At most one current width for each accepted offset; decoded-table
    // budgets bound both this map and the existing result collection.
    let mut seen = BTreeMap::<usize, usize>::new();
    let width = layout.word_bytes();
    // Resumed sweeps start where the earlier pass stopped; words before
    // the resume point were examined then and cost nothing now. The
    // frontier never exceeds the snapshot: frontiers are recorded from
    // sweeps of these same fingerprinted bytes.
    let resume_start = usize::try_from(resume_word)
        .unwrap_or(usize::MAX)
        .saturating_mul(width);
    debug_assert!(resume_start <= snapshot.len());
    // Bounded header lookback for newly visited anchors: an earlier
    // pass can visit a header (direct decode rejects it) and stop
    // before the export anchor that would recover it. One max-table
    // span back covers every in-lookback header; older candidates were
    // examined and anchor-tried on earlier passes.
    let anchor_lookback = table_bytes(layout, 104).unwrap_or(width.saturating_mul(105));
    let mut offset = resume_start.min(snapshot.len());
    // Fully examined words this call (every early break excludes its
    // current word, so a resume re-examines exactly what no pass
    // finished). Completion is loop exit: every break clears it first
    // (a break falls through to the single report below, so reporting
    // at the break site would be overwritten).
    let mut swept = 0u64;
    let mut completed = true;
    'scan: while offset + width <= snapshot.len() {
        if (offset / width).is_multiple_of(4096)
            && budget.has_deadline()
            && budget.check_deadline(now()).is_some()
        {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(reason.into());
            }
            completed = false;
            break;
        }
        // No cardinality pre-check: only the repeat-aware decode below can
        // tell a free repeat from a new candidate, so a saturated cap must
        // still attempt every offset. New candidates past the cap fail in
        // `admit_table` and break with evidence; repeats decode free.
        if !budget.charge(1) {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(reason.into());
            }
            completed = false;
            break;
        }
        let value = read_word_le(snapshot, layout, offset).expect("one complete word");
        // Zero words are never a version header (major >= 2) or an
        // anchor address, and provider data pages are mostly zero
        // (BSS): bulk-charge the run and skip it in one step. The
        // charge total is unchanged; deadline polls stay at visited
        // 4096-word boundaries, and a skip can pass one boundary, so
        // worst-case poll spacing is 8192 words (bounded overshoot).
        // No candidate can start inside the run.
        if value == 0 {
            let mut run = 0usize;
            while run < 4095 {
                let next = offset + width * (run + 1);
                if next + width > snapshot.len()
                    || read_word_le(snapshot, layout, next).expect("one complete word") != 0
                {
                    break;
                }
                run += 1;
            }
            if run > 0 {
                if !budget.charge(run as u64) {
                    if let Some(reason) = budget.take_scan_stop_reason() {
                        skipped.push(reason.into());
                    }
                    completed = false;
                    break;
                }
                offset += width * (run + 1);
                swept += (run as u64) + 1;
                continue;
            }
        }
        // A plausible header inside this object's proven ELF metadata is
        // not an independent table witness. In particular, a GNU property
        // word followed by padding and init/fini pointers must not acquire
        // decoded-table capacity or become a legacy-prefix surface. Keep
        // the independently exported anchor recovery below separate: its
        // existing credibility rule concerns the actual anchor word.
        let metadata_header = !excluded_anchor_ranges.is_empty()
            && spans_for(value).is_some()
            && export_evidence.is_some_and(|exports| {
                base_address.checked_add(offset as u64).is_some_and(|address| {
                    matches!(maps.resolve(address), Resolved::File { device, inode, file_offset, .. }
                        if (ObjectKey { device, inode }) == exports.object
                            && raw_anchor_overlaps_metadata(excluded_anchor_ranges, file_offset, width))
                })
            });
        let decoded = if metadata_header {
            Ok(None)
        } else {
            // Sweep decodes keep the strict mislabelled-tail bar: an
            // unprovenanced version-like word needs two validated prefix
            // entries before its tail can be accepted as a mislabelled
            // prefix.
            decode_candidate(
                layout,
                snapshot,
                offset,
                base_address,
                maps,
                budget,
                DecodeContext {
                    runtime_view: None,
                    strict_tail: true,
                },
            )
        };
        match decoded {
            Ok(Some((table, len))) => {
                seen.insert(offset, table.decoded_slot_count());
                found.push((offset, len, true, table));
            }
            // Owner-approved 2026-09-27: F-14's version skip is retired —
            // future minors walk as known prefixes, and anything else the
            // gate rejects (unknown major, upper bits set) is data.
            Ok(None) => {}
            Err(()) => {
                if let Some(reason) = budget.take_scan_stop_reason() {
                    skipped.push(reason.into());
                } else if let Some(reason) = budget.table_exhaustion_reason() {
                    skipped.push(reason);
                }
                // The current word is re-examined on resume: a stop may
                // have refused its admission (fresh budget next pass), and
                // a cardinality refusal clears with the fresh pass budget.
                completed = false;
                break;
            }
        }
        // An own exported function at its actual catalog position anchors
        // partial recovery. Merely being in a provider mapping (or being
        // all-zero data) is not such a witness. This is a single pass over
        // pointer words, rather than rewalking 104 words at every offset.
        if let Some(ordinals) = anchor_span
            .filter(|(low, high)| value >= *low && value <= *high)
            .and_then(|_| anchors.get(&value))
            .filter(|_| {
                if excluded_anchor_ranges.is_empty() {
                    return true;
                }
                let Some(exports) = export_evidence else {
                    return true;
                };
                let Some(address) = base_address.checked_add(offset as u64) else {
                    return false;
                };
                !matches!(maps.resolve(address), Resolved::File { device, inode, file_offset, .. }
                if (ObjectKey { device, inode }) == exports.object
                    && raw_anchor_overlaps_metadata(excluded_anchor_ranges, file_offset, width))
            })
        {
            for &ordinal in ordinals {
                if !budget.charge(1) {
                    if let Some(reason) = budget.take_scan_stop_reason() {
                        skipped.push(reason.into());
                    }
                    // The current word is re-examined on resume: its
                    // remaining anchor ordinals were never attempted.
                    completed = false;
                    break 'scan;
                }
                let Some(candidate) = offset.checked_sub(width * (ordinal + 1)) else {
                    continue;
                };
                // A resumed sweep re-examines words at or after its
                // resume point, plus headers within the anchor lookback
                // behind it (visited-but-rejected earlier, anchor never
                // tried). Older candidates were examined and
                // anchor-tried on earlier passes.
                if candidate < resume_start && resume_start - candidate > anchor_lookback {
                    continue;
                }
                if seen.get(&candidate).is_some_and(|count| *count > ordinal) {
                    continue;
                }
                let header =
                    read_word_le(snapshot, layout, candidate).expect("the earlier complete header");
                let version = (header as u8, (header >> 8) as u8);
                // Extended positions need their own export witness. A legacy
                // label/common extent never turns following data into 3.x APIs.
                let limit = if ordinal < 68 {
                    68
                } else if ordinal < 92 {
                    92
                } else {
                    104
                };
                let count = ((snapshot.len() - candidate - width) / width).min(limit);
                // Skip anchor decodes the overlap pass below would discard:
                // a candidate covered by a validated table, or by an
                // overlapping longer (or equal-length earlier-start) decode,
                // adds no coverage but burns a table candidate each. An
                // aliased export tail
                // otherwise spends ~36 candidates per provider and exhausts
                // the per-pass budget at system scale. Same-start
                // extensions, longer recoveries, and candidates touching a
                // kept decode still decode; the version sweep is unaffected,
                // so version-readable tables always decode.
                let candidate_len = table_bytes(layout, count).expect("bounded catalog");
                let dominated = found.iter().any(|(start, kept_len, validated, _)| {
                    anchor_kept_dominates(*start, *kept_len, *validated, candidate, candidate_len)
                });
                if dominated {
                    continue;
                }
                let words: Vec<_> = (0..count)
                    .map(|slot| {
                        read_function_pointer(&snapshot[candidate..], layout, slot)
                            .expect("complete observed word")
                    })
                    .collect();
                let Some(address) = base_address.checked_add(candidate as u64) else {
                    continue;
                };
                match decode_observed_words(version, &words, limit, address, maps, budget, None) {
                    Ok(Some(mut table)) => {
                        // Independent exports authorize names, not unobserved
                        // extension completeness or interface-selection claims.
                        table.walk = "known_prefix";
                        seen.insert(candidate, count);
                        found.push((
                            candidate,
                            table_bytes(layout, count).expect("bounded catalog"),
                            false,
                            table,
                        ));
                    }
                    Ok(None) => {}
                    Err(()) => {
                        if let Some(reason) = budget.take_scan_stop_reason() {
                            skipped.push(reason.into());
                        } else if let Some(reason) = budget.table_exhaustion_reason() {
                            skipped.push(reason);
                        }
                        completed = false;
                        break 'scan;
                    }
                }
            }
        }
        offset += width;
        swept += 1;
    }
    budget.note_table_swept(swept, completed);
    // Fully validated shapes outrank weaker export-anchored recovery. Within
    // one evidence class keep the longest nonoverlapping match.
    found.sort_by(|a, b| b.2.cmp(&a.2).then(b.1.cmp(&a.1)).then(a.0.cmp(&b.0)));
    let mut kept: Vec<(usize, usize, bool, ScannedTable)> = Vec::new();
    for candidate in found {
        let overlaps = kept.iter().any(|(start, len, _, _)| {
            // An independently anchored extension at this exact base can
            // retain additional targets alongside the stronger prefix proof.
            candidate.0 != *start
                && candidate.0 < start.saturating_add(*len)
                && *start < candidate.0.saturating_add(candidate.1)
        });
        if !overlaps {
            kept.push(candidate);
        }
    }
    kept.sort_by_key(|(start, _, _, _)| *start);
    (
        kept.into_iter().map(|(_, _, _, table)| table).collect(),
        skipped,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_interfaces_for_layout(
    layout: LinuxLayout,
    snapshot: &[u8],
    base_address: u64,
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
) -> (Vec<ScannedInterface>, Vec<String>) {
    scan_interfaces_with_clock(
        layout,
        snapshot,
        base_address,
        mem,
        tables,
        maps,
        key,
        budget,
        operation_bytes,
        runtime_view,
        crate::attach::monotonic_ns,
    )
}

/// One interface triple's admission: name read plus identity and
/// cardinality checks plus the row build. Shared by the sweep (triples
/// found in its snapshot) and the carried-triple link step (hints a
/// previous pass recorded against a partial table set): both admit
/// through this one rule. Returns the row (if admitted), exhaustion
/// reasons to surface, and the refused / I/O-exhausted signals.
#[allow(clippy::too_many_arguments)]
pub(super) fn admit_interface_triple(
    name_ptr: u64,
    table: usize,
    flags: u64,
    tables: &[ScannedTable],
    maps: &MapIndex<'_>,
    key: ObjectKey,
    mem: &impl ScanMemory,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
) -> (Option<ScannedInterface>, Vec<String>, bool, bool) {
    let mut skipped = Vec::new();
    // Privacy boundary: a triple is accepted on `table_ptr` alone, so the name
    // pointer of a look-alike structure could aim anywhere. Only this object's
    // own readable pages — where a provider keeps its interface names — are
    // ever dereferenced; anything else is recorded without being read.
    let mapping_end = maps
        .containing(name_ptr)
        .filter(|entry| {
            entry.permissions[0] == b'r'
                && ObjectKey {
                    device: entry.device,
                    inode: entry.inode,
                } == key
                && entry
                    .raw_path
                    .as_deref()
                    .is_some_and(|path| path.starts_with(b"/"))
        })
        .map(|entry| entry.end);
    let mut io_exhausted = false;
    let (name_class, name_lossy, name_private) = match name_ptr {
        0 => ("null", None, None),
        _ if mapping_end.is_none() => ("unreadable", None, None),
        _ => match read_name(mem, name_ptr, mapping_end.unwrap(), budget, operation_bytes) {
            Ok(Some(raw)) if raw == STANDARD_INTERFACE_NAME => (
                "exact_standard",
                Some(String::from_utf8_lossy(&raw).into_owned()),
                Some(raw),
            ),
            Ok(Some(raw)) => (
                "other",
                Some(String::from_utf8_lossy(&raw).into_owned()),
                Some(raw),
            ),
            Ok(None) => ("unreadable", None, None),
            Err(()) => {
                io_exhausted = true;
                ("unreadable", None, None)
            }
        },
    };
    // Repeat recognition under the cap: the name read above already
    // charged attempted I/O whether or not this triple is new, and
    // only a new distinct interface consumes a lifetime record. A
    // refused triple is skipped — not fatal — so later repeats still
    // decode; the refusal counter keeps the scan incomplete.
    let identity = observed_interface_identity(
        &tables[table],
        name_class,
        &name_private,
        flags,
        maps,
        runtime_view,
        budget,
    );
    let repeat = identity
        .as_ref()
        .is_some_and(|id| budget.interface_already_admitted(id));
    if !budget.admit_decoded_interface() {
        if let Some(reason) = budget.interface_exhaustion_reason() {
            skipped.push(reason);
        }
        return (None, skipped, true, io_exhausted);
    }
    if !repeat {
        if !budget.admit_interface() {
            if let Some(reason) = budget.interface_exhaustion_reason() {
                skipped.push(reason);
            }
            return (None, skipped, true, io_exhausted);
        }
        if let Some(id) = identity
            && !budget.note_interface_admitted(id)
        {
            if let Some(reason) = budget.interface_exhaustion_reason() {
                skipped.push(reason);
            }
            return (None, skipped, true, io_exhausted);
        }
    }
    (
        Some(ScannedInterface {
            index: 0,
            name_class,
            name_lossy,
            name_private,
            flags,
            table: Some(table),
        }),
        skipped,
        false,
        io_exhausted,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_interfaces_with_clock<F: FnMut() -> Option<u64>>(
    layout: LinuxLayout,
    snapshot: &[u8],
    base_address: u64,
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
    mut now: F,
) -> (Vec<ScannedInterface>, Vec<String>) {
    let word_at = |offset: usize| read_word_le(snapshot, layout, offset).ok();
    let interface = layout.interface();
    let mut found = Vec::new();
    let mut skipped = Vec::new();
    let mut io_exhausted = false;
    let by_address: HashMap<u64, usize> =
        tables
            .iter()
            .enumerate()
            .fold(HashMap::new(), |mut by_address, (index, table)| {
                by_address.entry(table.address).or_insert(index);
                by_address
            });
    // Resumed sweep: start where the earlier pass stopped (call entry
    // consumes the resume).
    let resume_word = budget.take_iface_resume();
    let resume_start = usize::try_from(resume_word)
        .unwrap_or(usize::MAX)
        .saturating_mul(layout.word_bytes());
    debug_assert!(resume_start <= snapshot.len());
    let mut offset = resume_start.min(snapshot.len());
    // Fully examined words this call (every early break excludes its
    // current word). Completion is loop exit: every break clears it
    // first (a break falls through to the single report below).
    let mut swept = 0u64;
    let mut completed = true;
    while offset + interface.stride <= snapshot.len() {
        if (offset / layout.word_bytes()).is_multiple_of(4096)
            && budget.has_deadline()
            && budget.check_deadline(now()).is_some()
        {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(reason.into());
            }
            completed = false;
            break;
        }
        // A zero function-list word anchors no triple (a decoded
        // table's address is never zero), and provider data pages
        // are mostly zero: bulk-charge the run of such offsets and
        // skip it. The charge total matches the per-word walk;
        // deadline polls stay at visited 4096-word boundaries, and a
        // skip can pass one boundary, so worst-case poll spacing is
        // 8192 words (bounded overshoot). No triple can start inside
        // the run.
        if word_at(offset + interface.function_list_offset) == Some(0) {
            let mut run = 1usize;
            while run <= 4095
                && word_at(offset + run * layout.word_bytes() + interface.function_list_offset)
                    == Some(0)
            {
                run += 1;
            }
            if !budget.charge(run as u64) {
                if let Some(reason) = budget.take_scan_stop_reason() {
                    skipped.push(reason.into());
                }
                completed = false;
                break;
            }
            offset += run * layout.word_bytes();
            swept += run as u64;
            continue;
        }
        // No cardinality pre-check: only the repeat-aware admission below
        // can tell a free repeat from a new interface, so a saturated cap
        // must still attempt every triple. Refused triples are skipped with
        // evidence while later triples — which may be repeats — still decode.
        if !budget.charge(1) {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(reason.into());
            }
            completed = false;
            break;
        }
        // A refused triple is unproven bytes: set by the admission
        // checks below, read after the triple resolves.
        let mut refused = false;
        let scanned = (|| {
            let name_ptr = word_at(offset + interface.name_offset)?;
            let table_ptr = word_at(offset + interface.function_list_offset)?;
            let flags = word_at(offset + interface.flags_offset)?;
            // The function-list pointer is the anchor: without it a triple of words
            // is just data. Requiring a decoded table also keeps the byte budget —
            // only the provider's own mappings are ever read. A triple whose
            // table is still unknown is recorded as an unlinked hint (not
            // dropped): a later pass re-reads it from current memory once
            // the table set is final.
            let Some(table) = by_address.get(&table_ptr).copied() else {
                if let Some(address) = base_address.checked_add(offset as u64) {
                    let target_mapped = maps.containing(table_ptr).is_some();
                    budget.note_unlinked_triple(address, target_mapped);
                }
                return None;
            };
            // Name read plus admission through the one shared rule.
            let (admitted, reasons, triple_refused, triple_io) = admit_interface_triple(
                name_ptr,
                table,
                flags,
                tables,
                maps,
                key,
                mem,
                budget,
                operation_bytes,
                runtime_view,
            );
            skipped.extend(reasons);
            refused = triple_refused;
            if triple_io {
                io_exhausted = true;
            }
            admitted
        })();
        if let Some(scanned) = scanned {
            found.push(scanned);
        }
        if refused {
            // The refused triple holds the frontier for a retry with
            // fresh admission: a resumed pass breaks at the refused
            // word (breaks exclude it, so the next pass re-examines
            // exactly it), while a single-shot pass keeps examining
            // later triples, whose repeats decode free.
            completed = false;
            if budget.resume_armed() {
                break;
            }
        }
        if io_exhausted {
            skipped.push(
                budget
                    .take_scan_stop_reason()
                    .unwrap_or(IO_CEILING_REASON)
                    .into(),
            );
            completed = false;
            break;
        }
        offset += layout.word_bytes();
        swept += 1;
    }
    budget.note_iface_swept(swept, completed);
    (found, skipped)
}

/// A NUL-terminated name of at most `INTERFACE_NAME_CAP` bytes, or `None` when the
/// target memory could not be read or the name reaches the mapping end or cap.
pub(super) fn read_name(
    mem: &impl ScanMemory,
    address: u64,
    mapping_end: u64,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> Result<Option<Vec<u8>>, ()> {
    let Some(mapping_bytes) = mapping_end.checked_sub(address) else {
        return Ok(None);
    };
    let limit = mapping_bytes.min(INTERFACE_NAME_CAP as u64) as usize;
    let mut raw: Vec<u8> = Vec::with_capacity(limit);
    while raw.len() < limit {
        if budget.check_deadline_now().is_some() {
            return Err(());
        }
        let mut chunk = [0u8; 32];
        let want = chunk.len().min(limit - raw.len());
        let Some(at) = address.checked_add(raw.len() as u64) else {
            return Ok(None);
        };
        let allowed = budget.allowed_io(*operation_bytes, want);
        if allowed == 0 {
            return Err(());
        }
        let read = match mem.read_memory_at(&mut chunk[..allowed], at) {
            Ok(0) | Err(_) => return Ok(None),
            Ok(read) => read,
        };
        budget.record_io(read);
        *operation_bytes = (*operation_bytes).saturating_add(read as u64);
        if let Some(nul) = chunk[..read].iter().position(|byte| *byte == 0) {
            raw.extend_from_slice(&chunk[..nul]);
            return Ok(Some(raw));
        }
        raw.extend_from_slice(&chunk[..read]);
    }
    Ok(None)
}

/// Whether two decoded interfaces are the same triple, ignoring the
/// per-pass row index (the shared re-index loop assigns final indices
/// after cached and new interfaces merge): a resumed frontier word is
/// re-examined, so resume dedup keeps each interface once.
pub(super) fn same_interface(a: &ScannedInterface, b: &ScannedInterface) -> bool {
    a.name_class == b.name_class
        && a.name_lossy == b.name_lossy
        && a.name_private == b.name_private
        && a.flags == b.flags
        && a.table == b.table
}

/// All provider mappings establish inventory authority. They also cover every
/// searched data snapshot (even empty ones), complete interface descriptors, and
/// same-object name reads, including their bounded read-ahead. Function targets
/// can belong to other objects and must be retained separately, from decoded bytes.
#[derive(Default)]
pub(super) struct ScanDependencies<'a> {
    pub(super) inventory: Vec<&'a MapEntry>,
    pub(super) targets: BTreeMap<u64, &'a MapEntry>,
    pub(super) invalid_span: bool,
    /// A target charge was refused: the span was not checked, so it is
    /// neither valid nor proven invalid. Holds the refusal's stop reason.
    pub(super) refused: Option<&'static str>,
}

/// Whether every byte of `start..end` lies in a readable mapping of
/// the validated snapshot: walks mapping by mapping, so a span across
/// contiguous mappings is readable exactly when the target's address
/// space is. Every walked mapping is charged one work unit, like the
/// target-address work after it: the walk is bounded by the mapping
/// count of the span, which a merged RX snapshot can make large.
fn span_is_readable(
    maps: &MapIndex<'_>,
    start: u64,
    end: u64,
    budget: &mut CaptureWorkBudget,
) -> Result<bool, &'static str> {
    let mut at = start;
    while at < end {
        budget.spend(1)?;
        let Some(mapping) = maps.containing(at) else {
            return Ok(false);
        };
        if mapping.permissions[0] != b'r' {
            return Ok(false);
        }
        at = mapping.end;
    }
    Ok(true)
}

impl<'a> ScanDependencies<'a> {
    pub(super) fn retain_tables(
        &mut self,
        tables: &[ScannedTable],
        snapshot: &[u8],
        base: u64,
        layout: LinuxLayout,
        maps: &MapIndex<'a>,
        budget: &mut CaptureWorkBudget,
    ) {
        for table in tables {
            let dependency = (|| {
                let offset = usize::try_from(table.address.checked_sub(base)?).ok()?;
                let bytes = snapshot.get(offset..)?;
                // The decoded slot count, never the declared version: a
                // mislabelled table's tail words are not slots.
                let slots = table.decoded_slot_count();
                let len = table_bytes(layout, slots).ok()?;
                let bytes = bytes.get(..len)?;
                let end = table.address.checked_add(len as u64)?;
                // The whole table extent must be readable. It may span
                // contiguous mappings: merged RX pieces decode a table
                // across a VMA split, and the bytes were read from that
                // contiguous span.
                match span_is_readable(maps, table.address, end, budget) {
                    Ok(true) => {}
                    Ok(false) => return None,
                    Err(reason) => {
                        // A refused walk charge checked no span: the
                        // refusal names the stop, like a refused target
                        // charge.
                        self.refused.get_or_insert(reason);
                        return Some(());
                    }
                }
                let addresses = decoded_table_addresses(bytes, layout, table)?;
                for address in addresses {
                    if let Err(reason) = budget.spend(1) {
                        self.refused.get_or_insert(reason);
                        return Some(());
                    }
                    let target = maps.containing(address)?;
                    self.targets.insert(target.start, target);
                }
                Some(())
            })();
            if dependency.is_none() {
                self.invalid_span = true;
            }
        }
    }

    pub(super) fn validate(
        &self,
        module: &ScannedModule,
        maps_b: &MapIndex<'_>,
        groups_b: &BTreeMap<ObjectKey, Vec<&MapEntry>>,
        budget: &mut CaptureWorkBudget,
    ) -> Result<bool, &'static str> {
        if let Some(reason) = self.refused {
            return Err(reason);
        }
        if self.invalid_span {
            return Ok(false);
        }
        for entry in self
            .inventory
            .iter()
            .copied()
            .chain(self.targets.values().copied())
        {
            // Account for both the lookup and full mapping/path comparison.
            budget.spend(1 + entry.raw_path.as_ref().map_or(0, |path| path.len() as u64))?;
            if maps_b.containing(entry.start) != Some(entry) {
                return Ok(false);
            }
        }
        // Absence of a decoded table is evidence only for the entire searched
        // provider data set; additions in B must not escape a vacuous table loop.
        if module.tables.is_empty() {
            let data =
                |entry: &&MapEntry| entry.permissions[0] == b'r' && entry.permissions[2] != b'x';
            let before = self.inventory.iter().copied().filter(data);
            let after = groups_b
                .get(&module.key)
                .into_iter()
                .flatten()
                .copied()
                .filter(data);
            let mut before = before;
            let mut after = after;
            loop {
                budget.spend(1)?;
                match (before.next(), after.next()) {
                    (None, None) => break,
                    (Some(a), Some(b)) if a == b => {}
                    _ => return Ok(false),
                }
            }
        }
        Ok(true)
    }
}
