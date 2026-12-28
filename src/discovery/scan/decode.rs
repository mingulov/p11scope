//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan.rs

use super::*;
use p11scope_file_functions::MOST_FIELDS;

mod candidate;
mod interfaces;
mod readiness;
mod table_identity;
mod tables;
pub(crate) use self::candidate::*;
pub(in crate::discovery::scan) use self::interfaces::*;
pub(in crate::discovery::scan) use self::readiness::{LoaderWork, complete_words, no_table_row};
pub(crate) use self::readiness::{
    names_unknown_tables, refused_tables_reason, unfinished_tables_reason, unread_tables_reason,
};
pub(crate) use self::table_identity::*;
pub(in crate::discovery::scan) use self::tables::*;

pub(crate) const MAX_TABLE_CANDIDATES: usize = 512;

pub(super) const MAX_DECODED_TABLE_ENTRIES: usize = MAX_TABLE_CANDIDATES * MOST_FIELDS;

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
    let quoted = crate::render::shell_quote(module_path);
    format!(
        "{named}{NO_TABLE_FOUND_MARKER}; a table built at run time in .bss or on the heap is \
         outside the memory scan's reach; to observe it, run p11scope-discover --module \
         {quoted} -o <manifest.json> and pass --manifest <manifest.json>"
    )
}

pub(crate) const HINT_NOT_MAPPED_REASON: &str =
    "no scan saw it mapped; short programs may have used it";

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
