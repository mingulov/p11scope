//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan_pass.rs
//!
//! One retained decode cursor and its identity.

use super::*;

/// Cap on retained per-object decode cursors, shared by every scope.
/// Cursors are small (a mapping fingerprint plus the tables decoded so
/// far); 8192 matches the retained table-key scale and bounds churn.
/// Reclamation evicts the oldest *completed* cursor first; an unfinished
/// cursor is never evicted (evicting one would stall its object's
/// guaranteed progress — a refused insertion falls back to a fresh scan
/// instead, which is never worse than no cursor at all).
pub(crate) const MAX_DECODE_CURSORS: usize = 8192;

/// Subject of the named in-progress gap: the per-pass view shows it
/// while objects are unfinished. Transient view state, never accumulated
/// history — a converged run shows none, and a run stopped early shows
/// the live one at render time instead of an `exhausted` final state.
pub(crate) const SCAN_IN_PROGRESS_SUBJECT: &str = "scan_in_progress";

/// Render the in-progress reason: `done` of `total` cursor-known objects
/// finished, `tables` tables decoded so far. `total` counts objects the
/// scan has reached at least once; it grows as new objects are first
/// reached, so only `done` is monotonic.
pub(crate) fn scan_in_progress_reason(done: usize, total: usize, tables: usize) -> String {
    format!(
        "scan in progress: {done} of {total} objects finished ({tables} tables decoded so far); \
         the next pass resumes where this one stopped"
    )
}

/// Identity of one resumable object decode: the target process (pid plus
/// start time, defeating pid reuse; plus the executable image read at
/// scan time, defeating in-place exec, which keeps both) and the
/// opened file's identity and pin (defeating file replacement; the
/// held fd's device defeats Btrfs subvolume aliasing, like
/// [`InspectedFileKey`]). The memory the cursor was recorded from
/// belongs to exactly this process image and this file pin; anything
/// else misses and scans fresh. `None` when the image was unreadable
/// (no worse than the pre-exec check: pid plus start time still bind
/// the task). The field order is load-bearing: the derived order sorts
/// by `(pid, start_time)` first, so one generation's cursors are
/// contiguous in the store and the departed-generation prune counts
/// each generation in its single charged pass.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DecodeCursorKey {
    pub(crate) pid: u32,
    pub(crate) start_time: u64,
    pub(crate) file: InspectedFileKey,
    pub(crate) exec: Option<Vec<u8>>,
}

impl std::fmt::Debug for DecodeCursorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodeCursorKey")
            .field("pid", &self.pid)
            .field("start_time", &self.start_time)
            .field("file", &self.file)
            .field("exec", &self.exec.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// One data mapping's snapshot identity within a cursor fingerprint, in
/// scan order: mapping bounds, file offset and permissions. Resume
/// re-reads only mappings at or after the frontier and only when the
/// fingerprint matches exactly; a remap, repermission or layout change
/// misses and scans fresh. Mapping *contents* are not fingerprinted: a
/// runtime mutation of file-backed data after the cursor completed is
/// the documented staleness bound (same class as the long-standing
/// cross-pass export-fact cache; runtime-built tables outside file-backed
/// data were already out of the memory scan's reach).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct MappingFingerprintEntry {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) file_offset: u64,
    pub(crate) permissions: [u8; 4],
}

/// One sweep's frontier within an object: snapshots before `snapshot`
/// are fully swept, snapshot `snapshot` is swept up to `word` (in words,
/// not bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct SweepFrontier {
    pub(crate) snapshot: usize,
    pub(crate) word: u64,
}

/// Committed per-cursor progress for the snapshot resume decision: the
/// layout the frontiers were recorded under, both sweep frontiers, the
/// decoded-table count and completion. Same cursor key plus same layout
/// is the same work; anything else is churn, never progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CommittedCursorProgress {
    /// Hash of the cursor's mapping fingerprint: the layout this
    /// progress was recorded under. A remap changes it, so frontiers
    /// from a shifted layout never compare as advance.
    pub(crate) layout: u64,
    /// Table-sweep frontier.
    pub(crate) tables: SweepFrontier,
    /// Interface-sweep frontier.
    pub(crate) interfaces: SweepFrontier,
    /// Cached tables decoded so far.
    pub(crate) tables_decoded: usize,
    /// Both sweeps finished.
    pub(crate) complete: bool,
}

impl CommittedCursorProgress {
    /// Summarize one carried cursor's committed progress.
    pub(crate) fn of(cursor: &DecodeCursor) -> Self {
        #[cfg(test)]
        PROGRESS_SUMMARIES.with(|count| count.set(count.get() + 1));
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        cursor.fingerprint.hash(&mut hasher);
        Self {
            layout: hasher.finish(),
            tables: cursor.tables,
            interfaces: cursor.interfaces,
            tables_decoded: cursor.cached_tables.len(),
            complete: cursor.complete,
        }
    }

    /// Lexicographic sweep position: table snapshot and word, then
    /// interface snapshot and word. A strict increase on the same
    /// cursor and layout is intra-object progress.
    pub(crate) fn sweep_position(&self) -> (usize, u64, usize, u64) {
        (
            self.tables.snapshot,
            self.tables.word,
            self.interfaces.snapshot,
            self.interfaces.word,
        )
    }
}

/// Resumable decode progress for one object: how far the table and
/// interface sweeps reached, the tables and interfaces decoded so far
/// (re-emitted while the object validates unchanged), and the export
/// anchor map the table sweep's prologue already paid for (so a resumed
/// sweep skips the prologue's charges).
#[derive(Debug, Clone)]
pub(crate) struct DecodeCursor {
    /// Data mappings fingerprinted when progress was recorded, in scan
    /// order; snapshot indices below count into this list.
    pub(crate) fingerprint: Vec<MappingFingerprintEntry>,
    /// Table-sweep frontier.
    pub(crate) tables: SweepFrontier,
    /// Interface-sweep frontier.
    pub(crate) interfaces: SweepFrontier,
    /// Table range below this frontier was first read by an unconfirmed
    /// pass (first sighting, or frozen): a resumed pass whose tables
    /// frontier reached the region end re-sweeps the tables sweep from
    /// word zero to re-prove it before any empty decode may complete.
    /// `None` once proven (or when tables decoded). Never moves the
    /// staged frontier backward: the re-prove pass stages progress.
    pub(crate) tables_reprove_below: Option<SweepFrontier>,
    /// The file has more relocations than one scan reads: an empty decode is
    /// that refusal, not a proven absence.
    pub(crate) relocations_refused: bool,
    /// Export anchor map (`address -> ordinals`) from the last prologue
    /// that ran for the frontier snapshot; `None` re-runs it.
    pub(crate) anchors: Option<BTreeMap<u64, Vec<usize>>>,
    /// Tables decoded on earlier passes, re-emitted while the object
    /// validates unchanged so every pass's view stays complete.
    pub(crate) cached_tables: Vec<ScannedTable>,
    /// Interfaces decoded on earlier passes, re-emitted like the tables.
    pub(crate) cached_interfaces: Vec<ScannedInterface>,
    /// Interface-triple addresses examined against a partial table set:
    /// hints, not evidence. A later pass re-reads each triple from
    /// current memory and links it only against its own final tables;
    /// cleared on completion (final tables never match it) and on any
    /// identity mismatch. Carrying addresses (not decodes) keeps the
    /// link step a bounded re-read instead of a prefix re-scan.
    pub(crate) unlinked: Vec<u64>,
    /// Mappings the cached rows depend on beyond the fingerprinted data
    /// mappings (decoded function targets, often in other objects):
    /// every entry must still resolve to the identical mapping before
    /// the cached rows replay or resume, and the bracket re-validates
    /// them against its own closing snapshot every pass.
    pub(crate) targets: Vec<MapEntry>,
    /// Both sweeps finished: the object is fully decoded and costs ~zero
    /// work on later passes (validation only) until it changes.
    pub(crate) complete: bool,
    /// Mappings and dependencies proven by a bracket that ran: rows
    /// staged after a bracket that never ran (budget-starved before
    /// validating) ride unvalidated and must re-prove their bytes and
    /// re-collect their targets on next use, never replay directly.
    /// Complete implies validated.
    pub(crate) validated: bool,
    /// Creation order: passes scan unfinished cursors oldest-first.
    pub(crate) seq: u64,
}

/// Accounted bytes of one decode cursor: the key and struct shells plus
/// the fingerprint, the cached tables and interfaces (entries included),
/// and the anchor map. Payload bytes only, like the sibling file-fact
/// counters — never allocator overhead.
pub(crate) fn decode_cursor_bytes(key: &DecodeCursorKey, cursor: &DecodeCursor) -> u64 {
    let tables = cursor.cached_tables.iter().fold(0usize, |bytes, table| {
        bytes
            .saturating_add(std::mem::size_of_val(table))
            .saturating_add(
                table
                    .entries
                    .len()
                    .saturating_mul(std::mem::size_of::<ScannedEntry>()),
            )
            .saturating_add(table.entries.iter().fold(0usize, |names, entry| {
                names.saturating_add(entry.object_path.len())
            }))
            .saturating_add(table.unpinned.iter().fold(0usize, |skips, skip| {
                skips
                    .saturating_add(std::mem::size_of_val(skip))
                    .saturating_add(skip.subject.len())
                    .saturating_add(skip.reason.len())
            }))
    });
    let interfaces = cursor
        .cached_interfaces
        .iter()
        .fold(0usize, |bytes, iface| {
            bytes
                .saturating_add(std::mem::size_of_val(iface))
                .saturating_add(iface.name_lossy.as_ref().map_or(0, String::len))
                .saturating_add(iface.name_private.as_ref().map_or(0, Vec::len))
        });
    let anchors = cursor.anchors.as_ref().map_or(0, |anchors| {
        anchors.iter().fold(0usize, |bytes, (_, ordinals)| {
            bytes
                .saturating_add(std::mem::size_of::<u64>())
                .saturating_add(ordinals.len().saturating_mul(std::mem::size_of::<usize>()))
        })
    });
    let targets = cursor.targets.iter().fold(0usize, |bytes, target| {
        bytes
            .saturating_add(std::mem::size_of_val(target))
            .saturating_add(target.raw_path.as_ref().map_or(0, Vec::len))
    });
    let exec = key.exec.as_ref().map_or(0, Vec::len);
    let unlinked = cursor
        .unlinked
        .len()
        .saturating_mul(std::mem::size_of::<u64>());
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(cursor))
            .saturating_add(unlinked)
            .saturating_add(
                cursor
                    .fingerprint
                    .len()
                    .saturating_mul(std::mem::size_of::<MappingFingerprintEntry>()),
            )
            .saturating_add(tables)
            .saturating_add(interfaces)
            .saturating_add(anchors)
            .saturating_add(targets)
            .saturating_add(exec),
    )
    .unwrap_or(u64::MAX)
}

/// Sweep start words for a resumed snapshot: the word to arm the
/// sweep at (snapshot-relative) plus the mapping-relative word the
/// swept count accumulates from. The sweep restarts at the proven
/// boundary — the frontier minus one maximum-table span — clamped
/// into the re-read bytes: candidates the earlier pass never proved
/// (a header at word zero after a saturated overlap, a split anchor
/// tail) are re-examined, while long-proven words are never
/// re-swept, so tight recurring budgets still advance instead of
/// re-walking the prefix every pass. The re-swept span costs at most
/// one maximum-table overlap of charges per resumed snapshot.
pub(crate) fn sweep_resume_words(
    frontier_word: u64,
    read_start: usize,
    width: usize,
    overlap_words: u64,
) -> (u64, u64) {
    let read_word = (read_start / width) as u64;
    let proven = frontier_word.saturating_sub(overlap_words);
    let start = read_word.max(proven);
    let resume = start.saturating_sub(read_word);
    (resume, start)
}

/// Whether `device`/`inode` is the file half of `key` (ordering-only
/// match: ordering is advisory, use re-validates the full key plus the
/// pin and fingerprint).
pub(crate) fn cursor_key_matches_object(
    key: &DecodeCursorKey,
    pid: u32,
    start_time: u64,
    device: Device,
    inode: u64,
) -> bool {
    key.pid == pid
        && key.start_time == start_time
        && key.file.device == device
        && key.file.inode == inode
}
