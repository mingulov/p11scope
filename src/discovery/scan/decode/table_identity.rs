//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/decode.rs
//!
//! Table and interface identities and their content hashes.

use super::*;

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
pub(in crate::discovery::scan) fn runtime_content_hash(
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
pub(in crate::discovery::scan) fn interface_identity(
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
pub(in crate::discovery::scan) fn stored_table_content_hash(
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

pub(in crate::discovery::scan) fn observed_interface_identity(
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
pub(in crate::discovery::scan) fn span_bytes(
    layout: LinuxLayout,
    spans: &[TableSpan],
) -> Option<usize> {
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
pub(in crate::discovery::scan) fn mislabelled_tail_ordinal(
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
