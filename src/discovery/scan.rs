//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Finding PKCS#11 function tables by reading the target's mapped memory. No provider
//! code is executed and nothing is copied: `/proc/<pid>/maps` says what is mapped,
//! `.dynsym` says which objects could hand out a table, and the target's own
//! non-executable pages are searched for the `CK_FUNCTION_LIST` signature. Table
//! layout comes from `pkcs11_module::tables_for`/`read_fn_pointers` — the same
//! authority the offline helper uses — so a scanned offset equals a manifest offset.

use crate::discovery::caller_registry::cold_admit_member;
use crate::discovery::elf_needed::read_elf_needed;
use crate::discovery::hooks::HookRegistry;
use crate::discovery::identity::{
    ExaminedObject, FileIdentity, MappedFile, Pin, file_inodes_are_unique, forwardable_getter,
    identity_of, pin_of,
};
#[cfg(test)]
use crate::discovery::overlay_witness::GAP_WITNESS_UNAVAILABLE;
use crate::discovery::overlay_witness::{
    OVERLAY_WITNESS_QUERIES_PER_SCAN, WitnessDiagnosis, WitnessFailure, WitnessOutcome,
    WitnessStage, WitnessVerdict, original_file_witness_required, prove_original_file_diagnosed,
    witness_unavailable_refusal,
};
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan_pass::{
    DecodeCursor, DecodeCursorKey, MappingFingerprintEntry, SweepFrontier,
};
use crate::discovery::sweep_attribution::is_caller_range;
use crate::process::leader_exit::LeaderExitReadBudget;
use crate::process::metered_io::LinkRead;
use crate::process::{ClosingProof, GenerationProof};
use crate::process::{
    MappedOpenError, MountNamespaceId, MountTableCache, PidPin, ProcessView, ProcessViewId,
};
use p11scope_manifest::elf::{ElfAbi, ElfSnapshot, SymbolFact};
use p11scope_manifest::identity::{InspectedObject, open_object};
use p11scope_manifest::maps::{
    Device, MapEntry, MapIndex, MappedPath, ObjectKey, Resolved, parse_maps,
};
use pkcs11_module::{
    LinuxLayout, Surface, TableSet, TableSpan, function_name, read_function_pointer, read_word_le,
    table_bytes, tables_for,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

const INTERFACE_NAME_CAP: usize = 64;
#[cfg(test)]
const WORD: usize = 8;
#[cfg(test)]
const INTERFACE_BYTES: usize = 3 * WORD;
const READ_CHUNK: usize = 1024 * 1024;
const STANDARD_INTERFACE_NAME: &[u8] = b"PKCS 11";
pub(crate) const MAX_TABLE_CANDIDATES: usize = 512;
/// Slots in the 2.x `CK_FUNCTION_LIST` prefix every 3.x layout starts
/// with: the accepted width when a 3.x-labelled table validates only
/// its legacy prefix (a provider mislabelling quirk).
const LEGACY_PREFIX_SLOTS: usize = 68;
/// Slots in a 3.0/3.1 `CK_FUNCTION_LIST_3_0`: a structural failure inside
/// `LEGACY_PREFIX_SLOTS..STANDARD_30_SLOTS` — unmapped memory, file-backed
/// non-executable memory, or anonymous non-executable memory — refutes both
/// the 92-wide and the 104-wide hypotheses, leaving the 68-slot prefix
/// complete. Executable anonymous memory and executable unusable-path
/// mappings prove nothing: they may hold a real extension.
const STANDARD_30_SLOTS: usize = 92;
const MAX_DECODED_TABLE_ENTRIES: usize = 512 * 104;
pub(crate) const MAX_INTERFACE_RECORDS: usize = 512;
const MAX_MAPS_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MAP_ENTRIES: usize = 1_048_576;
const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MOUNTINFO_ENTRIES: usize = 1_048_576;
/// One operation's proof allowance on every pass: the pin-time
/// self-mapping probe reads through `allowed_io`, so its proof range
/// is this per-operation leg, never the ordinary maps scanner's byte
/// cap above. Equal to `ScanLimits::default().per_object_bytes` —
/// the initial pin and every retry offer the same range — pinned by
/// `learned_retry_total_covers_each_operation_proof_range`, which
/// derives the retry total from the default and fails on any drift.
pub(crate) const PROOF_PER_OPERATION_IO_BYTES: u64 = 256 * 1024 * 1024;
/// Worst-case re-proof I/O for one learned-pin retry: a full mount
/// table plus one full per-operation maps proof plus a chunk of
/// lookahead and margin. A retry re-proves only these two bounded
/// operations (the mountinfo re-read and the pin-time maps probe)
/// through its fresh isolated budget — never capture credit — so the
/// total covers their joint worst case instead of the capture total.
/// The total stays above the mount-table cap plus the probe's full
/// per-operation range, so a retry re-proves from scratch with the
/// same per-operation range the initial pass used: the shared total
/// never binds before the per-operation caps, so a retry never cuts
/// a proof the initial pin completes.
/// Over-limit tables refuse identically on both paths. Derived from
/// the caps above, never a smaller fixed number.
pub(crate) const LEARNED_RETRY_TOTAL_IO_BYTES: u64 =
    MAX_MOUNTINFO_BYTES + PROOF_PER_OPERATION_IO_BYTES + READ_CHUNK as u64;
/// Mount-table lines charged per credit (INV-2): one positive credit is
/// one bounded step of at most 64 leaf units, with a stop poll between
/// strides. Shared by the table reader below and the exact-mount-id
/// scan in `identity`, so both halves of a resolution stride alike.
pub(crate) const MOUNTINFO_STRIDE: usize = 64;
/// Mount-table bytes scanned per byte credit (INV-2 companion): at most
/// 8 KiB scanned per credit, with a stop poll between strides, so a
/// 1 MiB chunk without newlines cannot scan unbounded for one line
/// credit. 8 KiB matches the member-stop per-read poll precedent;
/// normal 64-line strides (~2-4 KiB) never hit it.
pub(crate) const MOUNTINFO_BYTE_STRIDE: usize = 8 * 1024;

#[cfg(test)]
thread_local! {
    static READER_NEWLINES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static READER_BYTES_SCANNED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Newline terminators the mount-table reader actually scanned (test seam).
#[cfg(test)]
pub(crate) fn reader_newlines_scanned_for_test() -> u64 {
    READER_NEWLINES_SCANNED.with(std::cell::Cell::get)
}

/// Bytes the mount-table reader actually scanned for newlines (test seam).
#[cfg(test)]
pub(crate) fn reader_bytes_scanned_for_test() -> u64 {
    READER_BYTES_SCANNED.with(std::cell::Cell::get)
}

/// Reset the reader scan counters (test seam).
#[cfg(test)]
pub(crate) fn reset_reader_scan_counters_for_test() {
    READER_NEWLINES_SCANNED.with(|counter| counter.set(0));
    READER_BYTES_SCANNED.with(|counter| counter.set(0));
}
// ponytail: this independent ceiling is the calibration knob if real providers hit it.
pub(crate) const DEFAULT_WORK_CEILING: u64 = 16 * 1024 * 1024;
/// Production Inventory per-pass attempted-I/O window. Calibrated 2026-11-09:
/// the trivial nodata harness maps 16.3 MiB of sub-8-MiB objects on Fedora
/// (14.8 MiB on dev) plus ~1 MiB of provider pin and snapshot reads, so the
/// old 16 MiB window tripped from pass 0 there and the fedora cgroup cell
/// attached zero endpoints. 64 MiB fits that closure with margin and covers
/// larger PKCS#11 hosts' closures; identity hashing charges the window
/// only (large providers pin while the window admits them), per-object
/// shortfalls on snapshots and memory reads name themselves without
/// stopping the pass, and the work-units, retained, and deadline bounds
/// still fence worst-case passes. May be raised when measured, never
/// lowered: the closure-fit test below pins the floor.
pub(crate) const INVENTORY_WINDOW_IO_BYTES: u64 = 64 << 20;
/// Production Detailed-capture attempted-I/O total: the whole window a
/// demand-paged export walk is charged to under `DetailedLegacy`
/// (same value as `ScanLimits::default().total_bytes`). Together with
/// [`INVENTORY_WINDOW_IO_BYTES`] this is the refusal threshold for
/// dynamic spans: a span (or walked total) larger than the policy's
/// production window refuses cached per object, without draining.
pub(crate) const DETAILED_CAPTURE_IO_BYTES: u64 = 512 << 20;
pub(crate) const IO_CEILING_REASON: &str =
    "capture attempted-I/O ceiling reached; remaining provider bytes were not read";
/// A single object outgrew its own allowance while the capture window
/// still admits: the object is refused, never the pass. Stays distinct
/// from [`IO_CEILING_REASON`], which stops the whole pass.
pub(crate) const PER_OBJECT_ALLOWANCE_REASON: &str =
    "per-object I/O allowance reached; remaining bytes of this object were not read";
pub(crate) const WORK_CEILING_REASON: &str =
    "capture discovery work ceiling reached; remaining provider bytes were not scanned";
pub(crate) const SCAN_DEADLINE_REASON: &str =
    "capture discovery deadline reached; remaining provider bytes were not scanned";
pub(crate) const SCAN_CLOCK_REASON: &str =
    "monotonic clock read failed; remaining provider bytes were not scanned";
pub(crate) const TABLE_WINDOW_CEILING_REASON: &str =
    "discovery window table decode allowance reached; remaining table data was not decoded";
pub(crate) const INTERFACE_WINDOW_CEILING_REASON: &str =
    "discovery window interface decode allowance reached; remaining interface data was not decoded";
pub(crate) const COLLECTION_STOP_REASON: &str =
    "cgroup collection stopped or shared work allowance exhausted";
/// Stable marker inside the scan's own verified-absence vocabulary. The
/// scan-to-live-candidate completeness boundary (`scan_skip_truncates`)
/// matches these markers — the push sites below must keep using them.
pub(crate) const NO_TABLE_FOUND_MARKER: &str =
    "no function table was found in its file-backed data";
/// Shell-quote a module path for the suggested discover command, so
/// the line stays copy-pasteable when the path carries spaces or shell
/// metacharacters. Paths of letters, digits, `/`, `_`, `-` and `.`
/// pass through byte-identical; anything else is single-quoted with
/// embedded quotes escaped.
fn shell_quote_module_path(module_path: &str) -> String {
    let safe = !module_path.is_empty()
        && module_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'));
    if safe {
        return module_path.to_string();
    }
    let mut quoted = String::with_capacity(module_path.len() + 2);
    quoted.push('\'');
    let mut first = true;
    for part in module_path.split('\'') {
        if !first {
            quoted.push_str("'\\''");
        }
        first = false;
        quoted.push_str(part);
    }
    quoted.push('\'');
    quoted
}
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
pub(crate) const HINT_NOT_MAPPED_REASON: &str = "not mapped in the target";
pub(crate) const NO_ABSOLUTE_PATHNAME_REASON: &str = "no absolute pathname in /proc/<pid>/maps";
/// A still-mapped executable object whose file was replaced on disk
/// while running (the maps line reads ` (deleted)`): code the scan
/// cannot open or identify may still execute PKCS#11 calls, so the
/// omission is loss — never "not loss" (owner rule 2026-11-09,
/// data-always).
pub(crate) const REPLACED_PROVIDER_REASON: &str =
    "replaced on disk while running; not examined, calls not counted";
pub(crate) const MAPS_CEILING_REASON: &str =
    "capture /proc maps byte ceiling reached; remaining mappings were not read";
pub(crate) const MAPS_ENTRY_CEILING_REASON: &str =
    "capture /proc maps entry ceiling reached; remaining mappings were not read";
pub(crate) const MOUNTINFO_CEILING_REASON: &str =
    "capture mountinfo byte ceiling reached; the incomplete mount table was refused";
pub(crate) const MOUNTINFO_ENTRY_CEILING_REASON: &str =
    "capture mountinfo entry ceiling reached; the incomplete mount table was refused";
/// A resumable mount-table read met this pass's per-object leg: the bytes
/// read so far stay parked with their open table fd, and the next pass
/// continues from there (INV-2: bounded per pass, resumed next pass).
pub(crate) const MOUNTINFO_RESUME_REASON: &str = "capture mountinfo byte ceiling reached for this pass; the incomplete mount table resumes next pass";
/// The parked read could not reserve its held bytes in the owner's
/// resource pool: the partial table is discarded instead of held unpaid.
pub(crate) const MOUNTINFO_PARK_REFUSED_REASON: &str = "capture resource pool refused to hold the incomplete mount table across passes; the partial table was discarded";
/// A parked mount-table read whose mount namespace changed before it
/// completed: the partial bytes were discarded (never spliced with the
/// new generation) and the read restarts.
pub(crate) const MOUNTINFO_GENERATION_CHANGED_REASON: &str = "mount table changed while its read was parked; the partial table was discarded and the read restarts";

pub(crate) fn target_layout(abi: ElfAbi) -> LinuxLayout {
    match abi {
        ElfAbi::Lp64 => LinuxLayout::Lp64,
        ElfAbi::Ilp32 => LinuxLayout::Ilp32,
    }
}

pub(crate) fn read_elf_snapshot(
    file: &File,
    budget: &mut CaptureWorkBudget,
) -> Result<ElfSnapshot, String> {
    read_elf_snapshot_with(
        file,
        budget,
        CaptureWorkBudget::check_deadline_now,
        |file, bytes, offset| file.read_at(bytes, offset),
    )
}

fn read_elf_snapshot_with(
    file: &File,
    budget: &mut CaptureWorkBudget,
    mut deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    mut reader: impl FnMut(&File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<ElfSnapshot, String> {
    // v0.8.0: no whole-size gate here. The chunked reads below enforce
    // the per-operation and capture allowances incrementally, so a
    // large object degrades through the I/O ceiling's named gap instead
    // of a size refusal, and memory never exceeds the allowance.
    let mut operation_bytes = 0u64;
    ElfSnapshot::read_with_reader(file, |file, bytes, offset| {
        if let Some(reason) = deadline(budget) {
            return Err(std::io::Error::other(reason));
        }
        let allowed = budget.allowed_io(operation_bytes, bytes.len());
        if allowed == 0 {
            let reason = budget.io_shortfall_reason(operation_bytes);
            return Err(std::io::Error::other(reason));
        }
        let read = reader(file, &mut bytes[..allowed], offset)?;
        // One charging rule for file-content reads: bytes debit the
        // inventory window (the per-operation leg is enforced above),
        // while parsed entries charge work through `spend`. Converting
        // the bytes to collection work here too would double-charge a
        // large snapshot against the small cgroup work allowance.
        budget.record_window_io(read);
        operation_bytes += read as u64;
        Ok(read)
    })
}

// v0.8.0: the inventory full-length mapped-byte reservation is retired
// with the other size gates. Unretained export checks map demand-paged
// under both policies and charge the structural table bytes after the
// parse (the Detailed shape below), so a large object is examined for
// the cost of its tables, not refused for the length of its file. File
// growth across the parse stays fenced by the caller's pin-before/after
// bracket; a stop reached during parsing keeps the window/deadline gap.

/// A previously retained file may already be watched by the instance hooks.
/// Read its exports without mapping it in the observer's shared mm. The
/// ordinary byte/deadline limits and the caller's post-read pin check remain.
#[cfg(test)]
fn read_retained_export_facts_budgeted(
    file: &File,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<(ElfAbi, Vec<(String, u64)>), String> {
    if matches!(budget.policy(), DiscoveryPolicy::Inventory(_))
        && !budget.pass_owner_ref().has_active_scan()
    {
        return Err("read failed: inventory discovery requires an active scan".into());
    }
    let facts = read_elf_snapshot(file, budget)
        .and_then(|snapshot| Ok((snapshot.abi(), snapshot.exports_matching(wanted)?)));
    if let Some(reason) = budget.check_deadline_now() {
        return Err(format!("read failed: {reason}"));
    }
    facts
}

/// Demand-paged export facts for unretained files; retained files use bounded
/// reads to avoid invalidating the very instances the observer is watching.
/// Both policies share the sparse structural post-read charge.
#[cfg(test)]
fn read_export_facts_budgeted(
    file: &File,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<(ElfAbi, Vec<(String, u64)>), String> {
    if budget.retained_mapped_identity(file).is_some() {
        return read_retained_export_facts_budgeted(file, wanted, budget);
    }
    let (abi, exports, charged) = p11scope_manifest::elf::read_export_facts(file, wanted)?;
    let remaining = budget.remaining_window_io().unwrap_or(0);
    if charged > remaining {
        budget.record_io(usize::try_from(remaining).unwrap_or(usize::MAX));
        return Err(format!("read failed: {IO_CEILING_REASON}"));
    }
    budget.record_io(usize::try_from(charged).unwrap_or(usize::MAX));
    Ok((abi, exports))
}

/// Debit window bytes for one export-facts step: a window too small
/// for the step drains its remainder and refuses with the I/O ceiling
/// gap, never a partial debit. Window-only: the demand-paged table
/// walk must not convert bytes to collection work (entries are
/// already charged via `spend`), or one pandoc-sized walk stops the
/// whole cgroup pass against the shared allowance.
fn debit_window_io(budget: &mut CaptureWorkBudget, bytes: u64) -> Result<(), String> {
    let remaining = budget.remaining_window_io().unwrap_or(0);
    if bytes > remaining {
        budget.record_window_io(usize::try_from(remaining).unwrap_or(usize::MAX));
        return Err(format!("read failed: {IO_CEILING_REASON}"));
    }
    budget.record_window_io(usize::try_from(bytes).unwrap_or(usize::MAX));
    Ok(())
}

fn read_raw_scan_facts_budgeted(
    file: &File,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<ElfExportFacts, String> {
    let (abi, exports, excluded_anchor_ranges, work_rest, getter_present, witness_fault) =
        if budget.retained_mapped_identity(file).is_some() {
            let snapshot = read_elf_snapshot(file, budget)?;
            // The snapshot read charged the bytes incrementally; spend
            // the table entries before the parse and the remainder after.
            let pre_entries = snapshot.table_bounds().table_entries();
            if pre_entries > 0 {
                budget.spend(pre_entries).map_err(str::to_string)?;
            }
            let facts = snapshot.raw_scan_facts(wanted)?;
            (
                facts.abi,
                facts.exports,
                facts.excluded_anchor_ranges,
                facts.work_units.saturating_sub(pre_entries),
                facts.getter_present,
                facts.witness_fault,
            )
        } else {
            // Both policies bound the tables before the parse and debit
            // the remainder after; no whole-file gate is introduced for
            // sparse objects.
            if matches!(budget.policy(), DiscoveryPolicy::Inventory(_))
                && !budget.pass_owner_ref().has_active_scan()
            {
                return Err("read failed: inventory discovery requires an active scan".into());
            }
            // The header probe refuses over-cap header tables with the named
            // gap before any mapping, charging only the probe bytes it read.
            // Spans are only sized there; they refuse here, against the whole
            // production window the walk would be charged to — never a fixed
            // per-span cap, and never the remaining bytes (a refusal cached
            // under a drained window would skip a real file later). The
            // refusal charges only the probe and caches per object, so a
            // later object in the same pass still scans.
            let (gated, probe_bytes) = p11scope_manifest::elf::read_table_bounds(file);
            let bounds = match gated {
                Ok(bounds) => bounds,
                Err(reason) => {
                    budget.record_io(usize::try_from(probe_bytes).unwrap_or(usize::MAX));
                    return Err(reason);
                }
            };
            let window_bytes = match budget.policy() {
                DiscoveryPolicy::Inventory(_) => INVENTORY_WINDOW_IO_BYTES,
                DiscoveryPolicy::DetailedLegacy => DETAILED_CAPTURE_IO_BYTES,
            };
            if let Some(reason) = bounds.span_refusal(window_bytes) {
                budget.record_io(usize::try_from(probe_bytes).unwrap_or(usize::MAX));
                return Err(reason);
            }
            let pre_bytes = bounds.table_bytes();
            if pre_bytes > 0 {
                debit_window_io(budget, pre_bytes)?;
            }
            let pre_entries = bounds.table_entries();
            if pre_entries > 0 {
                budget.spend(pre_entries).map_err(str::to_string)?;
            }
            let facts =
                p11scope_manifest::elf::read_raw_scan_facts_bounded(file, wanted, u64::MAX)?;
            debit_window_io(budget, facts.structural_bytes.saturating_sub(pre_bytes))?;
            (
                facts.abi,
                facts.exports,
                facts.excluded_anchor_ranges,
                facts.work_units.saturating_sub(pre_entries),
                facts.getter_present,
                facts.witness_fault,
            )
        };
    budget.spend(work_rest).map_err(str::to_string)?;
    if let Some(reason) = budget.check_deadline_now() {
        return Err(reason.into());
    }
    Ok(ElfExportFacts {
        abi,
        exports,
        getter_present,
        witness_fault,
        excluded_anchor_ranges,
    })
}

fn raw_anchor_overlaps_metadata(ranges: &[(u64, u64)], offset: u64, width: usize) -> bool {
    let Some(end) = offset.checked_add(width as u64) else {
        return true;
    };
    let next = ranges.partition_point(|(_, end)| *end <= offset);
    ranges.get(next).is_some_and(|(start, _)| *start < end)
}

/// Incremental UTF-8 validator for the mount-table reader: one O(1)
/// step per byte inside the already-metered newline scan, so encoding
/// is proved in bounded strides instead of one table-wide validation
/// after the last poll. Accepts exactly valid UTF-8 (overlong,
/// surrogate, and out-of-range sequences refused with the same
/// second-byte restrictions `str` enforces); an incomplete tail
/// refuses at EOF. The all-zero state is fresh (`remaining == 0`
/// short-circuits `lo`/`hi`, and every multi-byte lead resets both),
/// so the derived `Default` starts validation cleanly. `Copy` so the
/// scan probes each byte on a copy and commits only scanned bytes,
/// keeping the validator exactly at the cursor across a parked stop.
#[derive(Debug, Default, Clone, Copy)]
struct MountinfoUtf8 {
    remaining: u8,
    lo: u8,
    hi: u8,
}

impl MountinfoUtf8 {
    /// Feeds one byte; false when the byte is invalid in sequence.
    fn next(&mut self, byte: u8) -> bool {
        if self.remaining == 0 {
            if byte < 0x80 {
                return true;
            }
            let (remaining, lo, hi) = match byte {
                0xC2..=0xDF => (1, 0x80, 0xBF),
                0xE0 => (2, 0xA0, 0xBF),
                0xE1..=0xEC | 0xEE..=0xEF => (2, 0x80, 0xBF),
                0xED => (2, 0x80, 0x9F),
                0xF0 => (3, 0x90, 0xBF),
                0xF1..=0xF3 => (3, 0x80, 0xBF),
                0xF4 => (3, 0x80, 0x8F),
                _ => return false,
            };
            self.remaining = remaining;
            self.lo = lo;
            self.hi = hi;
            true
        } else if self.lo <= byte && byte <= self.hi {
            self.remaining -= 1;
            self.lo = 0x80;
            self.hi = 0xBF;
            true
        } else {
            false
        }
    }

    fn complete(&self) -> bool {
        self.remaining == 0
    }
}

pub(crate) fn read_mountinfo<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
) -> Result<String, String> {
    read_mountinfo_with(
        reader,
        budget,
        READ_CHUNK,
        CaptureWorkBudget::check_deadline_now,
    )
}

pub(crate) fn read_mountinfo_with<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    chunk_size: usize,
    deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
) -> Result<String, String> {
    let mut progress = MountinfoProgress::default();
    match read_mountinfo_pass(
        reader,
        budget,
        chunk_size,
        deadline,
        &mut progress,
        MountinfoBound::OneShot,
    )? {
        MountinfoStep::Complete(text) => Ok(text),
        // A one-shot read refuses at its leg inside the pass loop.
        MountinfoStep::LegReached => Err(MOUNTINFO_CEILING_REASON.into()),
        // A one-shot read returns budget stops as errors inside the loop.
        MountinfoStep::Stopped(reason) => Err(reason),
    }
}

/// One pass of a resumable mount-table read: continues `progress` and
/// stops at this pass's per-object leg ([`MountinfoStep::LegReached`])
/// instead of refusing, so the caller can park the read and resume it next
/// pass. The 64 MiB absolute cap and the entry cap still refuse.
pub(crate) fn read_mountinfo_resumable<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    progress: &mut MountinfoProgress,
) -> Result<MountinfoStep, String> {
    read_mountinfo_resumable_with(
        reader,
        budget,
        READ_CHUNK,
        CaptureWorkBudget::check_deadline_now,
        progress,
    )
}

pub(crate) fn read_mountinfo_resumable_with<R: Read>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    chunk_size: usize,
    deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    progress: &mut MountinfoProgress,
) -> Result<MountinfoStep, String> {
    read_mountinfo_pass(
        reader,
        budget,
        chunk_size,
        deadline,
        progress,
        MountinfoBound::Resumable,
    )
}

/// The bytes and line counters of one mount-table read so far. A one-shot
/// read starts and ends empty-handed within one call; a resumable read
/// keeps this across passes beside its open table fd.
#[derive(Debug, Default)]
pub(crate) struct MountinfoProgress {
    table: Vec<u8>,
    observed_lines: usize,
    newline_count: usize,
    /// Incremental UTF-8 validator state over `table`: persists across
    /// resumable legs so a multi-byte sequence split by a leg boundary
    /// still validates (and refuses) exactly once.
    encoding: MountinfoUtf8,
    /// Scan cursor: bytes of `table` fully scanned (validated and
    /// stride-charged). A parked mid-chunk stop leaves
    /// `scanned < table.len()`; the next pass scans from the cursor
    /// before reading more, so no byte is skipped, repeated, or
    /// published unvalidated.
    scanned: usize,
    /// Counted-but-uncharged lines (an incomplete stride): persists
    /// across a parked stop and drains at the next stride boundary.
    pending_lines: usize,
    /// Byte meter within the current byte stride: persists across a
    /// parked stop, resets at each drain and byte-stride spend.
    byte_stride_used: usize,
    /// Line charges already spent this segment: persists across a
    /// parked stop and folds into `observed_lines` at the drain.
    lines_charged: usize,
    /// Newlines scanned in the current logical chunk: folds into
    /// `newline_count` when the chunk drains, persists across a park.
    chunk_newlines: usize,
}

impl MountinfoProgress {
    /// Bytes read so far (the parked remainder starts after them).
    pub(crate) fn bytes_read(&self) -> u64 {
        u64::try_from(self.table.len()).unwrap_or(u64::MAX)
    }

    /// Bytes this progress holds in memory (its buffer's capacity), the
    /// charge a parked read must reserve while it waits for the next pass.
    pub(crate) fn held_bytes(&self) -> usize {
        self.table.capacity()
    }
}

/// How one mount-table read pass ended without an error.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MountinfoStep {
    /// EOF proved the table complete.
    Complete(String),
    /// A resumable read met this pass's per-object leg before EOF.
    LegReached,
    /// A resumable read met a controller-healable budget stop (exactly
    /// the deadline, I/O-ceiling and work-ceiling stops, ruling N4)
    /// before EOF. Every byte the fd already returned is kept in the
    /// progress, so the caller parks the read and resumes it next pass;
    /// only a refusal (the `Err` arm — terminal stops included) or a
    /// generation change discards it. A one-shot read never returns
    /// this: its budget stops stay errors.
    Stopped(String),
}

/// The bound a mount-table read pass applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountinfoBound {
    /// The whole table within `min(per_object, 64 MiB)` in one call; one
    /// byte past it refuses with the excess byte charged.
    OneShot,
    /// At most the per-object leg (plus the one-byte EOF probe) per call,
    /// the whole table within 64 MiB across calls; the leg parks.
    Resumable,
}

/// Whether a mount-table stop reason re-parks a resumable read
/// (controller ruling N4): exactly the deadline, I/O-ceiling and
/// work-ceiling stops. Every other stop — the terminal collection stop
/// above all, plus clock and decode-allowance stops — refuses with its
/// reason, so it never holds the parked fd and bytes across passes.
/// Callers still classify waits from the refusal text through the
/// existing budget-stop rules.
fn mountinfo_stop_parks(reason: &str) -> bool {
    matches!(
        reason,
        SCAN_DEADLINE_REASON | IO_CEILING_REASON | WORK_CEILING_REASON
    )
}

/// Scan `progress.table[progress.scanned..]` (freshly appended bytes or a
/// parked tail): validate UTF-8 incrementally, charge 64-line strides and
/// 8 KiB byte strides with stop polls between them, and advance the
/// cursor past every scanned byte. A stop returns it through `stop`
/// (parked, or refused for terminal stops) with the cursor and stride
/// meters persisted; the next pass resumes the stride checks exactly
/// where this one stopped, so every line charges exactly once. Invalid
/// bytes refuse at their exact position. `Continue(())` scanned the
/// whole range; `Break(outcome)` is the pass's return value.
fn scan_mountinfo_segment(
    progress: &mut MountinfoProgress,
    budget: &mut CaptureWorkBudget,
    deadline: &mut impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    stop: &impl Fn(&str) -> Result<MountinfoStep, String>,
) -> std::ops::ControlFlow<Result<MountinfoStep, String>> {
    use std::ops::ControlFlow::{Break, Continue};
    // A newline first completes the prior partial for free; the freebie
    // is spent once the segment scanned any newline, so a resume
    // derives it from the persisted newline count instead of
    // re-granting it.
    let mut first_newline_free =
        progress.observed_lines > progress.newline_count && progress.chunk_newlines == 0;
    while progress.scanned < progress.table.len() {
        let at = progress.scanned;
        let byte = progress.table[at];
        // Invalid input fails fast before the stride spend below, so a
        // bad byte never charges its boundary credit — but the probe runs
        // on a copy: a stop inside the stride checks below parks with the
        // validator exactly at the cursor, so the resume re-validates the
        // boundary byte from the right state instead of double-stepping a
        // split multibyte sequence. Probing computes the step without
        // committing it: validation is uncharged work, so looking at the
        // boundary byte before its stride pays or polls changes no
        // accounting — only committed bytes (cursor, counters, charges)
        // define the stop position the tests pin.
        let mut probe = progress.encoding;
        if !probe.next(byte) {
            return Break(Err(format!(
                "mount table is not valid UTF-8: invalid sequence at byte {at}"
            )));
        }
        if progress.pending_lines == MOUNTINFO_STRIDE {
            if progress
                .observed_lines
                .checked_add(progress.lines_charged)
                .and_then(|lines| lines.checked_add(MOUNTINFO_STRIDE))
                .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
            {
                return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
            }
            if let Err(reason) = budget.spend(u64::try_from(MOUNTINFO_STRIDE).unwrap_or(u64::MAX)) {
                return Break(stop(reason));
            }
            progress.lines_charged += MOUNTINFO_STRIDE;
            progress.pending_lines = 0;
            progress.byte_stride_used = 0;
            // No stopped_reason poll here: a successful spend proves
            // nothing is latched (`charge_work` fails when a stop is
            // already set, and the budget is `&mut`-borrowed so no
            // other thread can latch behind us). Only the deadline
            // closure below observes fresh state.
            if let Some(reason) = deadline(budget) {
                return Break(stop(reason));
            }
        }
        if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE {
            if let Err(reason) = budget.spend(1) {
                return Break(stop(reason));
            }
            progress.byte_stride_used = 0;
            // Same: the successful spend proves the latch clear; only
            // the deadline observes fresh state.
            if let Some(reason) = deadline(budget) {
                return Break(stop(reason));
            }
        }
        #[cfg(test)]
        READER_BYTES_SCANNED.with(|counter| counter.set(counter.get() + 1));
        progress.encoding = probe;
        progress.byte_stride_used += 1;
        progress.scanned += 1;
        if byte == b'\n' {
            #[cfg(test)]
            READER_NEWLINES_SCANNED.with(|counter| counter.set(counter.get() + 1));
            progress.chunk_newlines += 1;
            if first_newline_free {
                first_newline_free = false;
            } else {
                progress.pending_lines += 1;
            }
        }
    }
    Continue(())
}

/// Drain one scanned segment: count its trailing partial line, charge the
/// remaining counted lines in strides, fold the segment into the pass
/// totals, and apply the per-object leg. The segment meters reset, so the
/// next segment starts clean. `Break` carries a spend-stop (parked through
/// `stop`, or refused for terminal stops), a ceiling refusal, or the leg
/// outcome.
///
/// The trailing partial stays out of `pending_lines` and charges last, on
/// its own: a stop inside the newline strides then parks newline
/// remainder only, and the resume re-derives the still-uncounted trailing
/// from scratch instead of double-counting a parked counted-but-uncharged
/// partial (or counting its completing newline as new). Every spend
/// failure first folds the completed counts (`newline_count` advances past
/// every scanned newline, `observed_lines` past every paid charge), so the
/// parked state keeps the pass shape: every scanned newline folded, every
/// paid charge observed, the uncharged remainder in `pending_lines`, and at
/// most one open partial at the table end.
fn drain_mountinfo_segment(
    progress: &mut MountinfoProgress,
    budget: &mut CaptureWorkBudget,
    stop: &impl Fn(&str) -> Result<MountinfoStep, String>,
    bound: MountinfoBound,
    leg: u64,
    pass_start: usize,
    table_cap: u64,
) -> std::ops::ControlFlow<Result<MountinfoStep, String>> {
    use std::ops::ControlFlow::{Break, Continue};
    // A trailing partial line is new unless it continues the same
    // prior partial (no newline in this segment while the previous
    // segment ended mid-line): a newline first completes the prior
    // partial for free, leaving the new trailing bytes uncounted.
    let prev_partial = progress.observed_lines > progress.newline_count;
    let trailing_new = progress.table.last().is_some_and(|last| *last != b'\n')
        && (progress.chunk_newlines > 0 || !prev_partial);
    let Some(next_newline_count) = progress.newline_count.checked_add(progress.chunk_newlines)
    else {
        return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
    };
    // Fold the completed counts before parking on a spend failure: the
    // scanned newlines are final and the paid charges must survive, while
    // the uncharged remainder (`pending_lines`) and the byte meter resume
    // untouched. `None` is unreachable in practice — every folded add was
    // pre-checked below — but the caller refuses closed on it.
    let fold_for_stop = |progress: &mut MountinfoProgress| -> Option<()> {
        progress.newline_count = next_newline_count;
        progress.observed_lines = progress
            .observed_lines
            .checked_add(progress.lines_charged)?;
        progress.lines_charged = 0;
        progress.chunk_newlines = 0;
        Some(())
    };
    // Park on a spend failure, refusing closed when the stop fold itself
    // overflows (unreachable: every folded add was pre-checked).
    let park_on_spend_stop = |progress: &mut MountinfoProgress, reason: &'static str| {
        if fold_for_stop(progress).is_none() {
            Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()))
        } else {
            Break(stop(reason))
        }
    };
    while progress.pending_lines > 0 {
        let stride = progress.pending_lines.min(MOUNTINFO_STRIDE);
        if progress
            .observed_lines
            .checked_add(progress.lines_charged)
            .and_then(|lines| lines.checked_add(stride))
            .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
        {
            return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
        }
        if let Err(reason) = budget.spend(u64::try_from(stride).unwrap_or(u64::MAX)) {
            return park_on_spend_stop(progress, reason);
        }
        progress.lines_charged += stride;
        progress.pending_lines -= stride;
    }
    if trailing_new {
        if progress
            .observed_lines
            .checked_add(progress.lines_charged)
            .and_then(|lines| lines.checked_add(1))
            .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
        {
            return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
        }
        if let Err(reason) = budget.spend(1) {
            return park_on_spend_stop(progress, reason);
        }
        progress.lines_charged += 1;
    }
    // A segment ending exactly on a byte-stride edge still pays the
    // boundary byte stride: one conservative unit, since the line
    // charges above do not reset the byte meter.
    if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE
        && let Err(reason) = budget.spend(1)
    {
        return park_on_spend_stop(progress, reason);
    }
    if u64::try_from(progress.table.len()).unwrap_or(u64::MAX) > table_cap {
        return Break(Err(MOUNTINFO_CEILING_REASON.into()));
    }
    let Some(next_lines) = progress.observed_lines.checked_add(progress.lines_charged) else {
        return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
    };
    if next_lines > MAX_MOUNTINFO_ENTRIES {
        return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
    }
    progress.newline_count = next_newline_count;
    progress.observed_lines = next_lines;
    progress.pending_lines = 0;
    progress.byte_stride_used = 0;
    progress.lines_charged = 0;
    progress.chunk_newlines = 0;
    if bound == MountinfoBound::Resumable
        && u64::try_from(progress.table.len().saturating_sub(pass_start)).unwrap_or(u64::MAX) > leg
    {
        // The probe byte past the leg proved more table: keep every
        // byte read (the fd position moved past them) and park.
        return Break(Ok(MountinfoStep::LegReached));
    }
    Continue(())
}

fn read_mountinfo_pass<R: Read>(
    mut reader: R,
    budget: &mut CaptureWorkBudget,
    chunk_size: usize,
    mut deadline: impl FnMut(&mut CaptureWorkBudget) -> Option<&'static str>,
    progress: &mut MountinfoProgress,
    bound: MountinfoBound,
) -> Result<MountinfoStep, String> {
    // The mount table is bounded by the per-object leg and the
    // absolute byte cap together (controller ruling 18:58, A): the
    // bound is min(per_object, 64 MiB) per pass, never raised. A table
    // larger than the leg resumes across passes (resumable reads), never
    // takes a bigger single bound. A zero leg admits nothing.
    let leg = budget.limits().per_object_bytes;
    if leg.min(MAX_MOUNTINFO_BYTES) == 0 {
        return Err(MOUNTINFO_CEILING_REASON.into());
    }
    let table_cap = match bound {
        MountinfoBound::OneShot => leg.min(MAX_MOUNTINFO_BYTES),
        MountinfoBound::Resumable => MAX_MOUNTINFO_BYTES,
    };
    let pass_start = progress.table.len();
    // Budget stops heal: a resumable read keeps its progress and parks,
    // a one-shot read refuses as before. Only the controller-named
    // healable stops park (ruling N4); every other stop refuses even
    // when resumable, so a terminal stop never holds the slot.
    let stop = |reason: &str| match bound {
        MountinfoBound::OneShot => Err(reason.to_string()),
        MountinfoBound::Resumable if mountinfo_stop_parks(reason) => {
            Ok(MountinfoStep::Stopped(reason.to_string()))
        }
        MountinfoBound::Resumable => Err(reason.to_string()),
    };

    use std::ops::ControlFlow::Break;
    let mut chunk = vec![0; chunk_size.max(1)];
    loop {
        // Resume: scan the parked tail (bytes the fd already returned
        // past the cursor) and drain it before reading more. The stride
        // checks pick up exactly where the parked pass stopped, so a
        // stop mid-chunk neither skips nor double-charges any line.
        if progress.scanned < progress.table.len() {
            if let Break(outcome) = scan_mountinfo_segment(progress, budget, &mut deadline, &stop) {
                return outcome;
            }
            if let Break(outcome) =
                drain_mountinfo_segment(progress, budget, &stop, bound, leg, pass_start, table_cap)
            {
                return outcome;
            }
        }
        if let Some(reason) = budget.stopped_reason() {
            return stop(reason);
        }
        if let Some(reason) = deadline(budget) {
            return stop(reason);
        }

        let capture_left = budget.remaining_window_io().unwrap_or(0);
        if capture_left == 0 {
            if matches!(budget.policy(), DiscoveryPolicy::Inventory(_)) {
                budget.pass_owner().set_scan_stop(IO_CEILING_REASON);
            }
            return stop(IO_CEILING_REASON);
        }
        let table_bytes = u64::try_from(progress.table.len()).unwrap_or(u64::MAX);
        let table_left = table_cap.saturating_sub(table_bytes);
        let mut wanted = u64::try_from(chunk.len())
            .unwrap_or(u64::MAX)
            .min(capture_left)
            .min(table_left.saturating_add(1));
        if bound == MountinfoBound::Resumable {
            let pass_bytes = u64::try_from(progress.table.len() - pass_start).unwrap_or(u64::MAX);
            wanted = wanted.min(leg.saturating_sub(pass_bytes).saturating_add(1));
        }
        let wanted = usize::try_from(wanted).unwrap_or(chunk.len());
        if wanted == 0 {
            return Err(MOUNTINFO_CEILING_REASON.into());
        }
        if let Err(reason) = budget.spend(1) {
            return stop(reason);
        }

        let read = match reader.read(&mut chunk[..wanted]) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("cannot read mount table: {error}")),
        };
        budget.record_io(read);
        if read == 0 {
            if let Some(reason) = deadline(budget) {
                return stop(reason);
            }
            // The table ends here: the incremental validator must be at
            // a character boundary, else the table ends mid-sequence.
            if !progress.encoding.complete() {
                return Err(
                    "mount table is not valid UTF-8: incomplete sequence at end of table".into(),
                );
            }
            // Lines a stopped pass read but could not charge are owed:
            // charge them before the table is published. The drain folds
            // its segment newlines even when its spends fail, so the
            // unfolded term below is always zero here; it stays as a
            // fail-closed exact count, pinned by the assert.
            let lines = progress
                .newline_count
                .saturating_add(progress.chunk_newlines)
                .saturating_add(usize::from(
                    progress.table.last().is_some_and(|byte| *byte != b'\n'),
                ));
            let owed = lines.saturating_sub(progress.observed_lines);
            if owed > 0 {
                if let Err(reason) = budget.spend(u64::try_from(owed).unwrap_or(u64::MAX)) {
                    return stop(reason);
                }
                progress.observed_lines = lines;
            }
            debug_assert!(
                progress.scanned == progress.table.len(),
                "mount-table EOF with unscanned bytes"
            );
            debug_assert!(
                progress.chunk_newlines == 0,
                "mount-table EOF with an unfolded segment"
            );
            return String::from_utf8(std::mem::take(&mut progress.table))
                .map(MountinfoStep::Complete)
                .map_err(|error| format!("mount table is not valid UTF-8: {error}"));
        }

        // INV-2: the chunk is scanned in bounded strides — at most
        // MOUNTINFO_STRIDE new lines or MOUNTINFO_BYTE_STRIDE bytes per
        // credit, with a stop poll before looking past each boundary —
        // so a stop landing mid-chunk parks with a scan cursor instead
        // of charging the whole chunk in one spend. Line totals match
        // the old whole-chunk scan exactly.
        progress
            .table
            .len()
            .checked_add(read)
            .ok_or_else(|| MOUNTINFO_CEILING_REASON.to_string())?;
        progress.table.extend_from_slice(&chunk[..read]);
        if let Break(outcome) = scan_mountinfo_segment(progress, budget, &mut deadline, &stop) {
            return outcome;
        }
        if let Break(outcome) =
            drain_mountinfo_segment(progress, budget, &stop, bound, leg, pass_start, table_cap)
        {
            return outcome;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub per_object_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryWindowLimits {
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) decoded_tables: usize,
    pub(crate) decoded_entries: usize,
    pub(crate) interfaces: usize,
}

impl InventoryWindowLimits {
    pub fn new(
        io_bytes: u64,
        work_units: u64,
        decoded_tables: usize,
        decoded_entries: usize,
        interfaces: usize,
    ) -> Result<Self, String> {
        if io_bytes == 0
            || work_units == 0
            || decoded_tables == 0
            || decoded_entries == 0
            || interfaces == 0
        {
            return Err("inventory discovery window limits must all be non-zero".into());
        }
        Ok(Self {
            io_bytes,
            work_units,
            decoded_tables,
            decoded_entries,
            interfaces,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryRetainedLimits {
    table_keys: usize,
    runtime_keys: usize,
    interface_keys: usize,
    inspection_cache_entries: usize,
    export_cache_entries: usize,
    /// Accounted key/value payload bytes. This excludes allocator and BTree
    /// node overhead and is not a heap or RSS measurement.
    cache_bytes: u64,
}

impl InventoryRetainedLimits {
    pub fn new(
        table_keys: usize,
        runtime_keys: usize,
        interface_keys: usize,
        inspection_cache_entries: usize,
        export_cache_entries: usize,
        cache_bytes: u64,
    ) -> Result<Self, String> {
        if table_keys == 0
            || runtime_keys == 0
            || interface_keys == 0
            || inspection_cache_entries == 0
            || export_cache_entries == 0
            || cache_bytes == 0
        {
            return Err("inventory retained discovery limits must all be non-zero".into());
        }
        Ok(Self {
            table_keys,
            runtime_keys,
            interface_keys,
            inspection_cache_entries,
            export_cache_entries,
            cache_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryDiscoveryLimits {
    pub(crate) per_operation_bytes: u64,
    pub(crate) window: InventoryWindowLimits,
    retained: InventoryRetainedLimits,
}

impl InventoryDiscoveryLimits {
    /// The retained-file ceilings, for pass-limit reshaping that keeps
    /// the run's retained maps.
    #[cfg(test)]
    pub(crate) fn retained(&self) -> InventoryRetainedLimits {
        self.retained
    }

    pub fn new(
        per_operation_bytes: u64,
        window: InventoryWindowLimits,
        retained: InventoryRetainedLimits,
    ) -> Result<Self, String> {
        if per_operation_bytes == 0 {
            return Err("inventory per-operation byte limit must be non-zero".into());
        }
        if per_operation_bytes > window.io_bytes {
            return Err(format!(
                "inventory per-operation byte limit {per_operation_bytes} exceeds the {}-byte window",
                window.io_bytes
            ));
        }
        Ok(Self {
            per_operation_bytes,
            window,
            retained,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryPolicy {
    DetailedLegacy,
    Inventory(InventoryDiscoveryLimits),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowId(u64);

impl WindowId {
    pub const fn new(id: u64) -> Self {
        Self(id)
    }
}

#[derive(Debug)]
pub(crate) struct BudgetDomain;

#[derive(Debug, Clone)]
pub struct WindowToken {
    pub(crate) domain: Arc<BudgetDomain>,
    pub(crate) id: WindowId,
}

impl PartialEq for WindowToken {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.domain, &other.domain)
    }
}

impl Eq for WindowToken {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCheckpoint {
    pub(crate) token: WindowToken,
    pub(crate) serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowReceipt {
    pub(crate) id: WindowId,
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) stop_reason: Option<&'static str>,
}

impl WindowReceipt {
    pub const fn id(&self) -> WindowId {
        self.id
    }

    pub const fn io_bytes(&self) -> u64 {
        self.io_bytes
    }

    pub const fn work_units(&self) -> u64 {
        self.work_units
    }

    pub const fn stop_reason(&self) -> Option<&'static str> {
        self.stop_reason
    }
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            // v0.8.0: both allowances are time/progress budgets enforced
            // incrementally as bytes stream, never whole-size gates (no
            // object is refused for its own size). 256 MiB bounds one
            // operation's reads (a snapshot, a hash, one module's data
            // pages); the 512 MiB total bounds the capture. Measured
            // (cgroup-256 Task 5, 2026-09-17): libxul.so is 183,575,264
            // bytes on disk with 63,639,548 readable data bytes, so the
            // old 64 MiB allowance starved its snapshots; 256 MiB holds
            // it with margin while still bounding the worst case.
            // Numeric literal: the artifact contract parses this
            // expression to check the docs quote it.
            per_object_bytes: 256 * 1024 * 1024,
            total_bytes: DETAILED_CAPTURE_IO_BYTES,
        }
    }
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
fn runtime_content_hash(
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
fn interface_identity(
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
fn stored_table_content_hash(table: &ScannedTable, version_word: u64, usable: usize) -> u64 {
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

fn observed_interface_identity(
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

/// The cached inspection of one file: exactly what `inspect_file_with_reader`
/// returns. Only the digest-sized result is kept, never the file bytes.
pub(crate) type InspectedFile = InspectedObject;

/// Identity of one inspected file: the maps-comparable (device, inode) plus the
/// `(ino, size, ctime)` pin the inspection was read under, plus the held
/// fd's own `st_dev`. The maps half alone cannot tell apart two Btrfs
/// subvolume files (one maps device for every subvolume) that share an
/// inode number, size and change time; the fd device (the subvolume's
/// anonymous device) can. Both store and lookup read it from the opened
/// fd, so the comparison is like-for-like. A repeat pin of the unchanged
/// file reuses the cached inspection with zero reads; a changed file
/// misses and is read (and charged) again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InspectedFileKey {
    pub(crate) device: Device,
    pub(crate) inode: u64,
    pub(crate) pin: Pin,
    pub(crate) fd_dev: u64,
}

impl InspectedFileKey {
    /// The key for one held fd from a single `fstat` of it: the pin and
    /// the fd's own `st_dev` come from the same result.
    pub(crate) fn of_stat(stat: &libc::stat, device: Device, inode: u64) -> Self {
        Self {
            device,
            inode,
            pin: crate::discovery::identity::pin_from_stat(stat),
            fd_dev: stat.st_dev,
        }
    }

    /// The cache key for one opened file: the maps-comparable (device,
    /// inode) the caller validated, the pin the inspection was read
    /// under, and the held fd's own `st_dev`.
    pub(crate) fn for_open_file(
        file: &File,
        device: Device,
        inode: u64,
        pin: Pin,
    ) -> Result<Self, String> {
        #[cfg(test)]
        crate::discovery::identity::provider_metadata_read_test::metadata_read();
        let fd_dev = file
            .metadata()
            .map_err(|error| format!("fstat failed: {error}"))?
            .dev();
        Ok(Self {
            device,
            inode,
            pin,
            fd_dev,
        })
    }
}

/// 9p filesystem magic: the vng guest rootfs. 9p inodes are not unique
/// (`NONUNIQUE_INODE_FILESYSTEMS`), so the post-open facts cache never
/// stores there and every scan re-opens, re-proves and re-parses every
/// mapping — over 9p round-trips that collapses admission throughput.
pub(crate) const NINE_P_MAGIC: u64 = 0x0102_1997;

/// Whether the pre-open facts consult may run for a range on this
/// filesystem: overlayfs (any mode) or 9p read-only mounts. Overlay
/// layers change identity on copy-up (a miss) and carry kernel ctime
/// (an overwrite misses), so the generation key stays exact; 9p needs
/// read-only as well because a loose-cache client could serve stale
/// attributes. Read-only 9p bytes cannot change under the key (a remount
/// shows new flags on the next consult). Every other filesystem keeps
/// the existing open-first flow byte-identical.
pub(crate) fn preopen_consult_eligible(fs_magic: Option<u64>, read_only: bool) -> bool {
    fs_magic.is_some_and(|magic| {
        magic == p11scope_manifest::identity::OVERLAYFS_SUPER_MAGIC
            || (magic == NINE_P_MAGIC && read_only)
    })
}

/// How long one pre-open entry stays valid: 60 s, the NFS attribute-cache
/// worst case, so a stale-underlay hit can never outlive the staleness
/// the open-first flow already accepts there. Fresh mounts (9p default,
/// local disks) never notice it; entries simply re-prove once a minute.
pub(crate) const PREOPEN_ENTRY_TTL_NS: u64 = 60_000_000_000;

/// Whether an entry stored at `stored_ns` is still fresh at `now_ns`.
pub(crate) fn preopen_entry_fresh(stored_ns: u64, now_ns: u64) -> bool {
    now_ns.saturating_sub(stored_ns) <= PREOPEN_ENTRY_TTL_NS
}

/// One retained pre-open entry: proven facts plus the monotonic instant
/// they were stored, for the TTL bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreopenEntry {
    pub(crate) facts: ElfExportFacts,
    pub(crate) stored_ns: u64,
}

/// Pre-open cache key: the mount namespace (the consult runs only under
/// the same mount namespace and root, so identity never crosses either),
/// the maps (device, inode) the group was keyed by, and the target file's
/// pin plus `st_dev` read from the usable path itself before any open. A
/// hit reuses facts a full examination proved for this exact generation;
/// any replacement, overwrite, remount or copy-up misses and takes the
/// full path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PreopenFileKey {
    mount_ns: (u64, u64),
    maps_device: Device,
    maps_inode: u64,
    pin: Pin,
    fd_dev: u64,
}

impl PreopenFileKey {
    pub(crate) fn for_target(
        mount_ns: MountNamespaceId,
        maps_device: Device,
        maps_inode: u64,
        target: &std::fs::Metadata,
    ) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            mount_ns: (mount_ns.device, mount_ns.inode),
            maps_device,
            maps_inode,
            pin: crate::discovery::identity::pin_from_metadata(target),
            fd_dev: target.dev(),
        }
    }
}

/// Filesystem identity of one usable mapping path: magic plus
/// read-only flag. Read first so ineligible filesystems pay one syscall
/// pair, not the full consult; `None` on any failure falls back.
fn preopen_target_fs(path: &std::path::Path) -> Option<(Option<u64>, bool)> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = path.as_os_str().as_bytes();
    let cpath = std::ffi::CString::new(bytes).ok()?;
    // Filesystem magic via `statfs`, like `map_files_entry_file`.
    let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `statfs` fills `buf` for a valid C path; read only on success.
    let magic = (unsafe { libc::statfs(cpath.as_ptr(), fs.as_mut_ptr()) } == 0).then(|| {
        // SAFETY: initialized by the successful `statfs`.
        let fs = unsafe { fs.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        let magic = fs.f_type as u64 & 0xffff_ffff;
        magic
    });
    // Mount flags via `statvfs` (x86_64 `statfs` omits them). An
    // unreadable filesystem is never read-only for the gate.
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `statvfs` fills `buf` for a valid C path; read only on success.
    let read_only = if unsafe { libc::statvfs(cpath.as_ptr(), vfs.as_mut_ptr()) } == 0 {
        // SAFETY: initialized by the successful `statvfs`.
        let vfs = unsafe { vfs.assume_init() };
        vfs.f_flag & libc::ST_RDONLY != 0
    } else {
        false
    };
    Some((magic, read_only))
}

/// Whether the scanned view shares the observer's mount namespace: the
/// pre-open consult resolves usable paths in the observer root, which
/// can name the target's file only under the same namespace (and, see
/// below, the same root). Read once per scan; unreadable means no
/// consult.
fn preopen_same_mount_ns(view: &ProcessView) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let retained = view.mount_namespace();
    std::fs::metadata("/proc/self/ns/mnt")
        .is_ok_and(|current| current.dev() == retained.device && current.ino() == retained.inode)
}

/// Whether two root paths name the same directory: the `(dev, ino)`
/// comparison behind the same-root consult gate. Unreadable means
/// different (fail closed).
fn preopen_roots_match(observer_root: &std::path::Path, target_root: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (
        std::fs::metadata(observer_root),
        std::fs::metadata(target_root),
    ) {
        (Ok(observer), Ok(target)) => {
            observer.dev() == target.dev() && observer.ino() == target.ino()
        }
        _ => false,
    }
}

/// Whether the scanned view shares the observer's root directory: the
/// same mount namespace does not imply the observer path names the
/// target's file (a chrooted target keeps its namespace but resolves
/// the same path to a different file). The consult stats the usable
/// path in the observer root, so differing roots must re-prove via the
/// full path, never reuse. Read once per scan; unreadable means no
/// consult.
fn preopen_same_root(view: &ProcessView) -> bool {
    preopen_roots_match(
        std::path::Path::new("/proc/self/root"),
        std::path::Path::new(&format!("/proc/{}/root", view.pid())),
    )
}

/// Whether the pre-open consult is forced on (tests only; production
/// reads the thread-local default of false).
fn preopen_consult_forced() -> bool {
    #[cfg(test)]
    {
        FORCE_PREOPEN_FACTS_CONSULT.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        false
    }
}

/// Whether every range in the group resolves to one file path: the
/// consult stats a single path, so a group spanning distinct paths
/// (hardlinks, or same-key different files on exotic filesystems) keeps
/// the full path, whose guards sort out each range.
fn preopen_group_single_path(group: &[&MapEntry], map_index: &MapIndex<'_>) -> bool {
    let mut paths = group
        .iter()
        .filter_map(|entry| match map_index.resolve(entry.start) {
            Resolved::File {
                path: MappedPath::Usable(path),
                ..
            } => Some(path),
            _ => None,
        });
    match paths.next() {
        None => false,
        Some(first) => paths.all(|path| path == first),
    }
}

/// Whether the pre-open consult may run for this group at the call
/// site: replaced-file joins, narrowed runs, custody offers, hinted runs
/// and excluded runs all keep the full path (their attribution needs
/// the open file). Each clause is a fail-closed guard with its own twin.
fn preopen_call_site_eligible(
    deleted_open: bool,
    narrowed_out: bool,
    custody_present: bool,
    hints_empty: bool,
    exclude_paths_empty: bool,
    exclude_names_empty: bool,
) -> bool {
    !deleted_open
        && !narrowed_out
        && !custody_present
        && hints_empty
        && exclude_paths_empty
        && exclude_names_empty
}

/// Whether the pre-open consult stores proven facts: a Miss key, a
/// cleanly guarded examination, and a readable clock. Unproven-overlay
/// files resolve later via the witness and never store.
fn preopen_should_store(
    preopen_key: Option<PreopenFileKey>,
    guarded: GuardOutcome,
    now_ns: Option<u64>,
) -> Option<(PreopenFileKey, u64)> {
    match (preopen_key, guarded, now_ns) {
        (Some(key), GuardOutcome::Proven, Some(now)) => Some((key, now)),
        _ => None,
    }
}

/// Outcome of one pre-open facts consult for a usable-path group.
enum PreopenConsult {
    /// No consult ran (gated out, unreadable, or the budget refused the
    /// lookup step): take the full path exactly as without the consult.
    Skip,
    /// No entry for this generation: take the full path, then store
    /// proven non-provider facts under the returned key.
    Miss(PreopenFileKey),
    /// Proven facts plus the target identity to synthesize the examined
    /// entry from: non-provider files skip the open entirely, while
    /// hook-bearing files still fall through to the full path.
    Hit(ElfExportFacts, MappedFile),
}

/// Consult proven facts before opening: on eligible mounts (overlayfs,
/// 9p read-only; or forced in tests), reuse a previous full examination
/// of this exact file generation instead of reopening, re-proving and
/// re-parsing it. The caller keeps narrowed, deleted, custody-held,
/// hinted and excluded groups on the full path; inside, multi-path
/// groups, foreign namespaces, differing roots, getter matches,
/// unreadable inputs and budget refusals of the lookup step itself also
/// fall back.
#[allow(clippy::too_many_arguments)]
fn preopen_consult(
    view: &ProcessView,
    key: ObjectKey,
    group: &[&MapEntry],
    map_index: &MapIndex<'_>,
    usable: &std::path::Path,
    budget: &mut CaptureWorkBudget,
    same_mount_ns: bool,
    same_root: bool,
) -> PreopenConsult {
    use std::os::unix::fs::MetadataExt as _;
    if !(same_mount_ns && same_root && preopen_group_single_path(group, map_index)) {
        return PreopenConsult::Skip;
    }
    let forced = preopen_consult_forced();
    // Filesystem first: ineligible filesystems fall back before paying
    // for identity. Forced tests skip the gate (their tmpfs never has
    // it) but still read real identity below.
    let (magic, read_only) = match preopen_target_fs(usable) {
        Some(identity) => identity,
        None if forced => (None, false),
        None => {
            return PreopenConsult::Skip;
        }
    };
    if !(forced || preopen_consult_eligible(magic, read_only)) {
        return PreopenConsult::Skip;
    }
    let Ok(target) = std::fs::metadata(usable) else {
        return PreopenConsult::Skip;
    };
    if budget
        .getter_objects
        .contains(&(target.dev(), target.ino()))
    {
        return PreopenConsult::Skip;
    }
    if budget.spend(1).is_err() {
        return PreopenConsult::Skip;
    }
    let candidate =
        PreopenFileKey::for_target(view.mount_namespace(), key.device, key.inode, &target);
    let Some(now_ns) = crate::attach::monotonic_ns() else {
        return PreopenConsult::Skip;
    };
    match budget.preopen_facts_for(&candidate, now_ns) {
        Some(facts) => {
            let mapped = MappedFile {
                identity: FileIdentity {
                    dev: target.dev(),
                    ino: target.ino(),
                },
                fs_magic: magic,
            };
            #[cfg(test)]
            {
                budget.preopen_hits = budget.preopen_hits.saturating_add(1);
            }
            PreopenConsult::Hit(facts, mapped)
        }
        None => PreopenConsult::Miss(candidate),
    }
}

/// The digest-sized facts one ELF contributes to every scan: its ABI plus the
/// `(name, file offset)` exports matching the capture's hook names. File-derived
/// only — safe to share across views the way the raw snapshot never is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElfExportFacts {
    pub(crate) abi: ElfAbi,
    pub(crate) exports: Vec<(String, u64)>,
    /// A 3.x interface getter name appears among the image's dynamic
    /// symbols in any symbol type, including non-definitions absent from
    /// `exports` (see `RawScanElfFacts`).
    pub(crate) getter_present: bool,
    /// Sticky: the exports walk skipped a symbol, so `exports` may be
    /// incomplete (see `RawScanElfFacts`).
    pub(crate) witness_fault: bool,
    pub(crate) excluded_anchor_ranges: Vec<(u64, u64)>,
}

/// Identity of one dynamic loader file whose ELF facts loader arming read: the
/// opened descriptor's own `st_dev` plus its `(ino, size, ctime)` pin. Both
/// the reading and the reusing side key on `fstat` of an opened descriptor,
/// so the comparison is like-for-like; any change to the file moves its
/// ctime and misses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LoaderFactsKey {
    pub(crate) device: u64,
    pub(crate) pin: Pin,
}

/// The file-derived facts loader arming and its revalidation take from one
/// dynamic loader ELF: its ABI, its executable `_dl_debug_state` hook and its
/// `r_state` address, each with the exact decode error the snapshot gave.
/// Only these few words are kept, never the file bytes. Nothing here comes
/// from a target process, so the facts are safe to share across views the
/// way the scan's export facts are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoaderElfFacts {
    pub(crate) abi: ElfAbi,
    pub(crate) hook: Result<Option<SymbolFact>, String>,
    pub(crate) state_address: Result<Option<u64>, String>,
}

fn loader_cache_bytes(key: &LoaderFactsKey, value: &LoaderElfFacts) -> u64 {
    let dynamic = value
        .hook
        .as_ref()
        .err()
        .map_or(0, String::len)
        .saturating_add(value.state_address.as_ref().err().map_or(0, String::len));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(dynamic),
    )
    .unwrap_or(u64::MAX)
}

fn inspected_cache_bytes(key: &InspectedFileKey, value: &InspectedFile) -> u64 {
    let dynamic = value
        .identity
        .value
        .as_ref()
        .map_or(0, String::len)
        .saturating_add(value.identity.sha256.as_ref().map_or(0, String::len))
        .saturating_add(value.identity.note.as_ref().map_or(0, String::len))
        .saturating_add(
            value
                .executable_ranges
                .len()
                .saturating_mul(std::mem::size_of::<(u64, u64)>()),
        )
        .saturating_add(value.exports.iter().fold(0usize, |bytes, (name, _)| {
            bytes
                .saturating_add(name.len())
                .saturating_add(std::mem::size_of::<(String, u64)>())
        }));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(dynamic),
    )
    .unwrap_or(u64::MAX)
}

fn table_refusal_cache_bytes(key: &InspectedFileKey, value: &str) -> u64 {
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(value.len()),
    )
    .unwrap_or(u64::MAX)
}

fn export_cache_bytes(key: &InspectedFileKey, value: &ElfExportFacts) -> u64 {
    let dynamic = value
        .exports
        .iter()
        .fold(0usize, |bytes, (name, _)| bytes.saturating_add(name.len()));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(
                value
                    .exports
                    .len()
                    .saturating_mul(std::mem::size_of::<(String, u64)>()),
            )
            .saturating_add(dynamic)
            .saturating_add(
                value
                    .excluded_anchor_ranges
                    .len()
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            ),
    )
    .unwrap_or(u64::MAX)
}

/// Retained bytes of one pre-open entry: same accounting as the export
/// facts, under the pre-open key.
fn preopen_cache_bytes(key: &PreopenFileKey, value: &PreopenEntry) -> u64 {
    let dynamic = value
        .facts
        .exports
        .iter()
        .fold(0usize, |bytes, (name, _)| bytes.saturating_add(name.len()));
    u64::try_from(
        std::mem::size_of_val(key)
            .saturating_add(std::mem::size_of_val(value))
            .saturating_add(
                value
                    .facts
                    .exports
                    .len()
                    .saturating_mul(std::mem::size_of::<(String, u64)>()),
            )
            .saturating_add(dynamic)
            .saturating_add(
                value
                    .facts
                    .excluded_anchor_ranges
                    .len()
                    .saturating_mul(std::mem::size_of::<(u64, u64)>()),
            ),
    )
    .unwrap_or(u64::MAX)
}

/// File-derived facts one inventory pass retains for its successor: the
/// inspection, export facts, table-cap refusal and loader facts read from
/// opened files. Every map is keyed by the opened file's identity and its
/// `(ino, size, ctime)` pin (the loader map by its own descriptor pin), so
/// an unchanged file costs no reads on the next pass while a changed file
/// misses and is read again. Nothing here comes from a target process or
/// from a generation-scoped view, so the facts stay valid in a later pass
/// of the same run; the engine budget used for native-owner scans keeps
/// its caches across passes, while the `--system` deep-scan collector
/// starts each pass with a fresh budget. Byte accounting shares the one
/// retained-cache ceiling the budget already enforces, and an insertion
/// reclaims a carried entry this pass did not touch rather than pinning
/// a full map on dead keys. The producing pass's touched keys travel with
/// the bundle, so the next pass reclaims an entry dead in both passes
/// before one a later member may still reach.
#[derive(Debug, Default)]
pub(crate) struct RetainedFileFacts {
    inspected_files: BTreeMap<InspectedFileKey, InspectedFile>,
    elf_export_facts: BTreeMap<InspectedFileKey, ElfExportFacts>,
    table_cap_refusals: BTreeMap<InspectedFileKey, String>,
    loader_elf_facts: BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    preopen_file_facts: BTreeMap<PreopenFileKey, PreopenEntry>,
    /// Resumable per-object decode cursors: unfinished work continues
    /// next pass from its frontier instead of restarting, and completed
    /// objects re-emit their cached tables at ~zero work while they
    /// validate unchanged. Keyed by file identity plus the target
    /// generation; anything else misses and scans fresh.
    decode_cursors: super::scan_pass::DecodeCursorStore,
    retained_cache_bytes: u64,
    /// Keys the producing pass looked up or inserted. A later pass that
    /// has not reached one of these entries yet must not reclaim it ahead
    /// of an entry dead in both passes.
    touched_inspected_files: BTreeSet<InspectedFileKey>,
    touched_loader_elf_facts: BTreeSet<LoaderFactsKey>,
    touched_preopen_files: BTreeSet<PreopenFileKey>,
}

/// The accounted bytes of the five file-fact maps, recomputed from the
/// entries themselves. Install re-derives the carried counter with it, and
/// twins pin eviction accounting against it.
fn file_fact_bytes(
    inspected_files: &BTreeMap<InspectedFileKey, InspectedFile>,
    elf_export_facts: &BTreeMap<InspectedFileKey, ElfExportFacts>,
    table_cap_refusals: &BTreeMap<InspectedFileKey, String>,
    loader_elf_facts: &BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    preopen_file_facts: &BTreeMap<PreopenFileKey, PreopenEntry>,
) -> u64 {
    let inspected = inspected_files.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(inspected_cache_bytes(key, value))
    });
    let exports = elf_export_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(export_cache_bytes(key, value))
    });
    let refusals = table_cap_refusals.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(table_refusal_cache_bytes(key, value))
    });
    let loaders = loader_elf_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(loader_cache_bytes(key, value))
    });
    let preopen = preopen_file_facts.iter().fold(0u64, |bytes, (key, value)| {
        bytes.saturating_add(preopen_cache_bytes(key, value))
    });
    inspected
        .saturating_add(exports)
        .saturating_add(refusals)
        .saturating_add(loaders)
        .saturating_add(preopen)
}

/// Entry counts plus accounted bytes for the carried file-fact maps,
/// for twins that assert the carried map is genuinely full. A named
/// struct (never a positional tuple): adding a map must break every
/// reader at compile time instead of silently shifting an index.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetainedFileCounts {
    pub(crate) inspection: usize,
    pub(crate) export: usize,
    pub(crate) refusal: usize,
    pub(crate) loader: usize,
    pub(crate) preopen: usize,
    pub(crate) bytes: u64,
}

/// Carried decode-cursor counts. Named for the same reason as
/// [`RetainedFileCounts`]: positional indexing would silently survive
/// a shape change.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CursorCounts {
    pub(crate) cursors: usize,
    pub(crate) unfinished: usize,
}

impl RetainedFileFacts {
    #[cfg(test)]
    pub(crate) fn counts(&self) -> RetainedFileCounts {
        RetainedFileCounts {
            inspection: self.inspected_files.len(),
            export: self.elf_export_facts.len(),
            refusal: self.table_cap_refusals.len(),
            loader: self.loader_elf_facts.len(),
            preopen: self.preopen_file_facts.len(),
            bytes: self.retained_cache_bytes,
        }
    }

    /// Test-only: whether the carried byte counter equals its entries
    /// (the invariant the next install asserts).
    #[cfg(test)]
    pub(crate) fn bytes_match_entries_for_test(&self) -> bool {
        self.retained_cache_bytes
            == file_fact_bytes(
                &self.inspected_files,
                &self.elf_export_facts,
                &self.table_cap_refusals,
                &self.loader_elf_facts,
                &self.preopen_file_facts,
            )
            .saturating_add(decode_cursor_bytes_total(&self.decode_cursors))
    }

    #[cfg(test)]
    pub(crate) fn cursor_counts(&self) -> CursorCounts {
        CursorCounts {
            cursors: self.decode_cursors.len(),
            unfinished: self
                .decode_cursors
                .values()
                .filter(|cursor| !cursor.complete)
                .count(),
        }
    }

    /// Test-only: the `(pid, start_time)` of every remembered resume
    /// history pair.
    #[cfg(test)]
    pub(crate) fn resume_history_pairs_for_test(&self) -> Vec<(u32, u64)> {
        self.decode_cursors.history_generations_for_test()
    }

    /// Test-only: every carried decode cursor with its key, so twins can
    /// assert frontiers, cached rows and completeness pass by pass.
    #[cfg(test)]
    pub(crate) fn decode_cursors_for_test(&self) -> Vec<(DecodeCursorKey, DecodeCursor)> {
        self.decode_cursors
            .iter()
            .map(|(key, cursor)| (key.clone(), cursor.clone()))
            .collect()
    }

    /// Test-only: a carried bundle whose snapshot resume history refused
    /// one unfinished record, built through the production budget path:
    /// the full cursor cap of unfinished cursors (fake pids), one pid's
    /// cursor dropped from the live map (its history pair stays), then a
    /// new unfinished record that fits the map but not the history.
    #[cfg(test)]
    pub(crate) fn saturated_resume_history_for_test() -> Self {
        let file = std::fs::File::open("/bin/sh").unwrap();
        let pin = super::identity::pin_of(&file).unwrap();
        let key = |pid: u32| DecodeCursorKey {
            pid,
            start_time: 9,
            file: InspectedFileKey {
                device: Device { major: 8, minor: 1 },
                inode: 11,
                pin,
                fd_dev: 7,
            },
            exec: None,
        };
        let cursor = || DecodeCursor {
            fingerprint: Vec::new(),
            tables: super::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 1,
            },
            interfaces: super::scan_pass::SweepFrontier {
                snapshot: 0,
                word: 0,
            },
            tables_reprove_below: None,
            anchors: None,
            cached_tables: Vec::new(),
            cached_interfaces: Vec::new(),
            unlinked: Vec::new(),
            targets: Vec::new(),
            complete: false,
            validated: false,
            seq: 0,
        };
        let mut budget =
            CaptureWorkBudget::default().with_retained_file_facts(RetainedFileFacts::default());
        for index in 0..super::scan_pass::MAX_DECODE_CURSORS as u32 {
            assert!(budget.record_decode_cursor(key(4_000_000 + index), cursor()));
        }
        budget.drop_decode_cursors_for_pid(4_000_000);
        assert!(budget.record_decode_cursor(key(4_100_000), cursor()));
        budget.take_retained_file_facts()
    }

    /// Entries a departed-generation prune over this bundle visits
    /// (every cursor plus every resume-history entry its forget walks):
    /// what the caller charges for it.
    pub(crate) fn decode_prune_extent(&self) -> usize {
        self.decode_cursors.prune_extent()
    }

    /// Drop every unfinished decode cursor of a generation `departed`
    /// proves gone, and the resume-history pairs `history` selects,
    /// keeping the shared retained-byte account exact. Returns what the
    /// prune removed, including the per-generation object counts the
    /// caller names its unfinished scans from, and the entries it
    /// visited.
    pub(crate) fn drop_departed_decode_generations(
        &mut self,
        departed: &mut dyn FnMut(u32, u64) -> bool,
        history: super::scan_pass::HistoryPrune,
    ) -> super::scan_pass::DepartedPruneOutcome {
        let outcome = self
            .decode_cursors
            .drop_departed_generations(departed, history);
        self.retained_cache_bytes = self
            .retained_cache_bytes
            .saturating_sub(outcome.freed_bytes);
        outcome
    }

    /// Whether the carried bundle holds any decode cursor: a bundle
    /// without cursors keeps the legacy collection-gap verdict path
    /// verbatim, so single-shot postures never see the progress states.
    pub(crate) fn has_decode_cursors(&self) -> bool {
        !self.decode_cursors.is_empty()
    }

    /// This pass's snapshot resume summary, kept by the cursor store
    /// where each cursor was recorded: whether any cursor is unfinished,
    /// whether the pass's progress rose past covered ground, and the
    /// run's history capacity refusals. `O(1)`: publication never
    /// revisits the carried cursors.
    pub(crate) fn resume_observation(&self) -> super::scan_pass::ResumeObservation {
        self.decode_cursors.resume_observation()
    }

    /// `(done, total, tables)` over the whole carried bundle: completed
    /// objects, cursor-known objects, and cached tables decoded so far.
    /// `None` when no cursor is unfinished (no live in-progress gap to
    /// name). Totals only — per-view wording stays with the scan. `O(1)`:
    /// the store keeps the totals incrementally.
    pub(crate) fn scan_progress_totals(&self) -> Option<(usize, usize, usize)> {
        self.decode_cursors.progress_totals()
    }
}

/// Accounted bytes of the carried decode-cursor map. Kept separate from
/// [`file_fact_bytes`] so the file-map twins keep their shape.
fn decode_cursor_bytes_total(cursors: &BTreeMap<DecodeCursorKey, DecodeCursor>) -> u64 {
    cursors.iter().fold(0u64, |bytes, (key, cursor)| {
        bytes.saturating_add(super::scan_pass::decode_cursor_bytes(key, cursor))
    })
}

/// End-of-view continuation naming: while the view holds unfinished
/// cursors, drop its raw pass-budget stops (they continue next pass)
/// and return the in-progress gap to push; without unfinished cursors
/// every gap stays verbatim (`None`), so a stall keeps its exact raw
/// wording. Runs after the bracket validation, so compositions name
/// through the same rule as take sites and spend failures.
fn continued_view_gap(
    skipped: &mut Vec<Skipped>,
    budget: &CaptureWorkBudget,
    pid: u32,
    start_time: Option<u64>,
) -> Option<(String, String)> {
    let gap = budget.view_in_progress_gap(pid, start_time)?;
    skipped.retain(|skip| scan_stop_kind(&skip.reason, Some(pid)).is_none());
    Some(gap)
}

#[derive(Debug, Clone)]
pub(crate) struct ActiveInventoryWindow {
    pub(crate) token: WindowToken,
    pub(crate) limits: InventoryWindowLimits,
    pub(crate) deadline_ns: u64,
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) decoded_tables: usize,
    pub(crate) decoded_entries: usize,
    pub(crate) interfaces: usize,
    pub(crate) stop_reason: Option<&'static str>,
}

/// Cooperative collection control and shared work, used by the cgroup
/// serial collector. Returning false is sticky within the scan budget.
#[derive(Clone)]
pub(crate) struct CollectionWork(pub(crate) Arc<dyn Fn(u64) -> bool + Send + Sync>);
impl std::fmt::Debug for CollectionWork {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("CollectionWork")
    }
}
impl CollectionWork {
    pub(crate) fn new(checkpoint: impl Fn(u64) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(checkpoint))
    }
}

/// Capture-path (DetailedLegacy) retained file-cache ceilings. A long
/// `--system` capture scans thousands of distinct files (build artifacts,
/// browser components, churn binaries across mount namespaces) and must not
/// retain every file's inspection facts and export list forever: without
/// these ceilings every distinct scanned file stayed cached without bound
/// (failing tests admitted 4096 entries / ~206 MB of accounted cache before
/// the ceilings refused). Sized above the inventory ceilings for capture's
/// wider file population and longer horizons; the hot rescan set (provider,
/// loaders, system libraries — dozens of files, single-digit MiB) fits with
/// wide margin, while the cold single-scan tail is refused. Callers ignore
/// the refusal signal and proceed with the just-read value, so refusal only
/// costs re-read I/O on a later miss, never coverage. The loader map shares
/// the export ceiling.
pub(crate) const CAPTURE_INSPECTION_CACHE_ENTRIES: usize = 1024;
pub(crate) const CAPTURE_EXPORT_CACHE_ENTRIES: usize = 1024;
pub(crate) const CAPTURE_RETAINED_CACHE_BYTES: u64 = 64 << 20;

/// One capture's concrete discovery allowance. Memory snapshots and file hashes
/// spend the same byte total; cardinality counters stop decoded-record amplification.
///
/// The pass budget itself (allowances, stops, windows, cursor) lives in
/// the owned [`super::scan_pass::ScanPassOwner`]; this struct keeps the
/// retained caches, identity stores and disclosure tallies and delegates
/// every budget interaction to it.
#[derive(Debug)]
pub struct CaptureWorkBudget {
    pass: super::scan_pass::ScanPassOwner,
    retained_mapped: crate::discovery::identity::RetainedMappedIdentities,
    kernel_anchor_exclusions: crate::discovery::kernel_identity::KernelAnchorExclusions,
    table_candidates: usize,
    decoded_table_entries: usize,
    admitted_tables: BTreeSet<TableIdentity>,
    /// Earlier passes' cached tables recognized as already admitted: the
    /// resumed sweep re-examines the read overlap, and a cached row
    /// re-decoded there is a repeat, not a new record. A side set, never
    /// capacity-counted.
    resumed_tables: BTreeSet<TableIdentity>,
    admitted_runtime_tables: BTreeSet<RuntimeTableIdentity>,
    // One current fingerprint per admitted runtime table position. This
    // map is bounded by admitted_runtime_tables, including invalid words
    // without placing their values in diagnostic/output records.
    runtime_table_contents: BTreeMap<(ProcessViewId, u64, u64, usize), (u64, u64)>,
    inspected_files: BTreeMap<InspectedFileKey, InspectedFile>,
    elf_export_facts: BTreeMap<InspectedFileKey, ElfExportFacts>,
    /// Over-cap ELF header-table refusals by file identity: a repeat
    /// scan of the unchanged file reuses the named refusal with zero
    /// reads instead of re-probing its header every pass.
    table_cap_refusals: BTreeMap<InspectedFileKey, String>,
    /// Dynamic loader facts one completed loader arm read and revalidated.
    /// A later arm of the same unchanged loader file reuses them instead of
    /// re-reading the whole loader for its locator, snapshot and both
    /// revalidation brackets.
    loader_elf_facts: BTreeMap<LoaderFactsKey, LoaderElfFacts>,
    /// Export facts one completed examination proved, keyed before any
    /// open (mount namespace plus maps and target identity). The pre-open
    /// consult hits here for unchanged files where the post-open cache
    /// never stores; every other filesystem never consults and never
    /// stores, keeping its flow byte-identical. Entries share the
    /// retained byte ceiling with the other file-fact maps (separate
    /// entry count, like the refusal map).
    preopen_file_facts: BTreeMap<PreopenFileKey, PreopenEntry>,
    /// Keys of this pass's file-fact maps that a lookup hit or an insertion
    /// touched. Carried entries missing here are dead for this pass (a
    /// changed pin, a replaced library, a remounted overlay) and are the
    /// only entries an insertion may reclaim. Taken into the carried
    /// `RetainedFileFacts` at the end of the pass so the next pass can
    /// prefer entries dead since then.
    touched_inspected_files: BTreeSet<InspectedFileKey>,
    touched_loader_elf_facts: BTreeSet<LoaderFactsKey>,
    touched_preopen_files: BTreeSet<PreopenFileKey>,
    /// The previous pass's touched keys, installed with a carried bundle.
    /// An entry the previous pass used but this pass has not reached yet
    /// is still live for a member walked later, so it is only a fallback
    /// eviction candidate; an entry untouched in both passes is reclaimed
    /// first.
    previous_touched_inspected_files: BTreeSet<InspectedFileKey>,
    previous_touched_loader_elf_facts: BTreeSet<LoaderFactsKey>,
    previous_touched_preopen_files: BTreeSet<PreopenFileKey>,
    /// Whether this budget installed a non-empty carried bundle. Only
    /// such a budget can hold a carried entry this pass has not touched;
    /// every other budget's entries were inserted here and are touched,
    /// so it refuses a full map or byte ceiling without scanning.
    carries_file_facts: bool,
    /// Test-only: pre-open consult hits served. Twins assert reuse
    /// counts through this without depending on byte or timing noise.
    #[cfg(test)]
    preopen_hits: u64,
    /// Test-only: insertion refusals that ran the untouched-entry
    /// eviction scan. Capture and engine budgets never carry file facts
    /// and must keep the O(1) refusal.
    #[cfg(test)]
    eviction_scans: u64,
    interface_records: usize,
    admitted_interfaces: BTreeSet<InterfaceIdentity>,
    /// Earlier passes' cached interfaces recognized as already admitted,
    /// like [`Self::resumed_tables`].
    resumed_interfaces: BTreeSet<InterfaceIdentity>,
    /// New distinct candidates refused by the cardinality ceilings. Sticky
    /// and never reset: the engine snapshots the pair around each scan, and
    /// a delta proves that scan refused something new (bounded/incomplete)
    /// even when the one-time exhaustion evidence was already published by
    /// an earlier scan. Repeat recognition never touches these.
    table_refusals: u64,
    interface_refusals: u64,
    table_exhaustion_reported: bool,
    interface_exhaustion_reported: bool,
    /// Deep scans this pass classified as kernel threads with no user
    /// memory (verified absence, never a refusal). Sticky and never reset:
    /// the pass summary discloses the count once instead of repeating one
    /// gap per thread.
    kernel_thread_absences: u64,
    retained_cache_bytes: u64,
    /// Processes whose memory re-scan failed while exiting (see
    /// [`crate::discovery::exit_rescan`]): capture-lifetime, read by the
    /// engine. It rides this budget because every production scan
    /// threads the capture's one budget.
    exit_rescans: crate::discovery::exit_rescan::ExitRescanLedger,
    /// `--exclude-module` inputs for this capture (set once before scanning,
    /// read by every member scan). Empty means "exclude nothing".
    excludes: Vec<PathBuf>,
    /// Files skipped as excluded by the operator, one record per (pid, file)
    /// encounter. Accumulated across member scans; the caller aggregates by
    /// file identity for process counts after all scans complete.
    excluded: Vec<ExcludedRecord>,
    /// `--forwarding-module` inputs for this capture (set once before
    /// scanning). Unlike excludes they filter nothing: evidence assembly
    /// matches them against mapped files to mark declared layers.
    forwarding: Vec<PathBuf>,
    /// File identities (`st_dev`, `st_ino`) of the program objects named
    /// by accepted manifests that hook table getters. Unlike `--module`
    /// they narrow nothing: a mapped file with one of these identities is
    /// memory-scanned for function tables like a provider, so a process
    /// that fetched its table before the capture is still counted.
    getter_objects: Vec<(u64, u64)>,
    /// Explicit `--identity-backend userspace`: the deep-scan witness
    /// stays off (no BPF load) and refused overlay ranges keep a named
    /// reason instead of proving.
    explicit_userspace: bool,
    /// Whether the view this scan examines is currently member-stop-held
    /// (frozen by this capture's first-map stop, likely mid-loader): an
    /// empty table decode under a freeze proves no absence, so completion
    /// and the verified-absence row withhold until a later pass re-reads.
    /// Set by the engine scan funnels per scan (never by the scan itself);
    /// inspect/probe budgets never hold and keep the default.
    scan_view_held: bool,
}

/// One `--exclude-module` hit: a mapped file the scan skipped by operator
/// choice, never a loss. The identity is the opened file's fstat
/// (device + inode), comparable across views; the path is the target-view
/// label for display; `via` is the exclusion input that matched it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExcludedRecord {
    pub pid: u32,
    pub path: String,
    pub dev: u64,
    pub ino: u64,
    pub via: PathBuf,
}

/// Whether one file-fact insertion fits: the entry ceiling applies only to
/// a new key, the byte ceiling to the resulting accounted total.
fn cache_admits(
    retained_cache_bytes: u64,
    old_bytes: Option<u64>,
    new_bytes: u64,
    entries: usize,
    entry_limit: Option<usize>,
    byte_limit: u64,
) -> bool {
    if old_bytes.is_none() && entry_limit.is_some_and(|limit| entries >= limit) {
        return false;
    }
    retained_cache_bytes
        .checked_sub(old_bytes.unwrap_or(0))
        .and_then(|bytes| bytes.checked_add(new_bytes))
        .is_some_and(|bytes| bytes <= byte_limit)
}

/// Drop one carried entry this pass did not touch, preferring one the
/// previous pass also did not touch, and return its accounted bytes.
/// Entries the current pass looked up or inserted are never candidates,
/// so a pass that stops early keeps what it used. A key only the previous
/// pass used is still dead for this pass, but a member walked later may
/// still reach it, so it is reclaimed only when no key is dead in both
/// passes. Deterministic `BTreeMap` order with the key as the tie-breaker.
fn evict_untouched<K, V>(
    map: &mut BTreeMap<K, V>,
    touched: &BTreeSet<K>,
    touched_previous: &BTreeSet<K>,
    bytes_of: &impl Fn(&K, &V) -> u64,
) -> Option<u64>
where
    K: Ord + Clone,
{
    let key = map
        .keys()
        .find(|key| !touched.contains(*key) && !touched_previous.contains(*key))
        .or_else(|| map.keys().find(|key| !touched.contains(*key)))
        .cloned()?;
    let value = map.remove(&key)?;
    Some(bytes_of(&key, &value))
}

/// One file-fact map's touch bookkeeping: keys this pass used and keys
/// the previous pass used. Reclamation never takes a current key, and it
/// prefers a key the previous pass did not use either.
struct TouchedKeys<'a, K> {
    current: &'a mut BTreeSet<K>,
    previous: &'a BTreeSet<K>,
}

/// One file-fact map's insertion accounting: the shared byte counter and
/// this map's ceilings. `retain` keeps the counter exact across an
/// eviction by subtracting the reclaimed entry's accounted bytes.
struct FileFactRetention<'a> {
    retained_cache_bytes: &'a mut u64,
    #[cfg(test)]
    eviction_scans: &'a mut u64,
    byte_limit: u64,
    entry_limit: Option<usize>,
    carries_file_facts: bool,
}

impl FileFactRetention<'_> {
    /// Whether evicting every entry this pass did not touch could admit
    /// the insertion: the entry dimension must have room afterwards, and
    /// the reclaimed bytes must cover the byte shortfall. Checked before
    /// the first eviction so a refusal never destroys a carried entry for
    /// nothing.
    fn eviction_can_admit<K, V>(
        &self,
        map: &BTreeMap<K, V>,
        touched: &BTreeSet<K>,
        key: &K,
        old_bytes: Option<u64>,
        new_bytes: u64,
        bytes_of: &impl Fn(&K, &V) -> u64,
    ) -> bool
    where
        K: Ord,
    {
        let mut untouched_entries = 0usize;
        let mut untouched_bytes = 0u64;
        for (candidate, value) in map {
            if touched.contains(candidate) {
                continue;
            }
            untouched_entries = untouched_entries.saturating_add(1);
            untouched_bytes = untouched_bytes.saturating_add(bytes_of(candidate, value));
        }
        let old_bytes_kept = match old_bytes {
            Some(old) if touched.contains(key) => old,
            _ => 0,
        };
        let entries_after = map
            .len()
            .saturating_sub(untouched_entries)
            .saturating_add(usize::from(old_bytes.is_none() || !touched.contains(key)));
        let entries_fit = self.entry_limit.is_none_or(|limit| entries_after <= limit);
        let bytes_after = self
            .retained_cache_bytes
            .saturating_sub(untouched_bytes)
            .saturating_sub(old_bytes_kept)
            .saturating_add(new_bytes);
        entries_fit && bytes_after <= self.byte_limit
    }

    fn retain<K, V>(
        &mut self,
        map: &mut BTreeMap<K, V>,
        touched: TouchedKeys<'_, K>,
        key: K,
        value: V,
        bytes: u64,
        bytes_of: impl Fn(&K, &V) -> u64,
    ) -> bool
    where
        K: Ord + Clone,
    {
        let mut old_bytes = map.get(&key).map(|old| bytes_of(&key, old));
        if !cache_admits(
            *self.retained_cache_bytes,
            old_bytes,
            bytes,
            map.len(),
            self.entry_limit,
            self.byte_limit,
        ) {
            // Every entry in a budget that never carried facts was
            // inserted by this pass and is therefore touched, so no
            // eviction can help; keep the O(1) refusal.
            if !self.carries_file_facts {
                return false;
            }
            #[cfg(test)]
            {
                *self.eviction_scans = self.eviction_scans.saturating_add(1);
            }
            if !self.eviction_can_admit(map, touched.current, &key, old_bytes, bytes, &bytes_of) {
                return false;
            }
            loop {
                let Some(freed) =
                    evict_untouched(map, touched.current, touched.previous, &bytes_of)
                else {
                    return false;
                };
                *self.retained_cache_bytes = self.retained_cache_bytes.saturating_sub(freed);
                old_bytes = map.get(&key).map(|old| bytes_of(&key, old));
                if cache_admits(
                    *self.retained_cache_bytes,
                    old_bytes,
                    bytes,
                    map.len(),
                    self.entry_limit,
                    self.byte_limit,
                ) {
                    break;
                }
            }
        }
        let old = map
            .insert(key.clone(), value)
            .map_or(0, |old| bytes_of(&key, &old));
        *self.retained_cache_bytes = self
            .retained_cache_bytes
            .saturating_sub(old)
            .saturating_add(bytes);
        touched.current.insert(key);
        true
    }
}

/// Retained-cache entry counts plus accounted bytes on a live
/// budget. A named struct (never a positional tuple): adding a cache
/// must break every reader at compile time, like
/// [`RetainedFileCounts`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BudgetRetainedCounts {
    pub(crate) tables: usize,
    pub(crate) runtime_tables: usize,
    pub(crate) interfaces: usize,
    pub(crate) inspected: usize,
    pub(crate) exports: usize,
    pub(crate) bytes: u64,
}

impl CaptureWorkBudget {
    pub fn new(limits: ScanLimits) -> Self {
        Self {
            pass: super::scan_pass::ScanPassOwner::from_limits(limits),
            retained_mapped: crate::discovery::identity::RetainedMappedIdentities::default(),
            kernel_anchor_exclusions:
                crate::discovery::kernel_identity::KernelAnchorExclusions::default(),
            table_candidates: 0,
            decoded_table_entries: 0,
            admitted_tables: BTreeSet::new(),
            resumed_tables: BTreeSet::new(),
            admitted_runtime_tables: BTreeSet::new(),
            runtime_table_contents: BTreeMap::new(),
            inspected_files: BTreeMap::new(),
            elf_export_facts: BTreeMap::new(),
            table_cap_refusals: BTreeMap::new(),
            loader_elf_facts: BTreeMap::new(),
            preopen_file_facts: BTreeMap::new(),
            touched_inspected_files: BTreeSet::new(),
            touched_loader_elf_facts: BTreeSet::new(),
            touched_preopen_files: BTreeSet::new(),
            previous_touched_inspected_files: BTreeSet::new(),
            previous_touched_loader_elf_facts: BTreeSet::new(),
            previous_touched_preopen_files: BTreeSet::new(),
            carries_file_facts: false,
            #[cfg(test)]
            preopen_hits: 0,
            #[cfg(test)]
            eviction_scans: 0,
            interface_records: 0,
            admitted_interfaces: BTreeSet::new(),
            resumed_interfaces: BTreeSet::new(),
            table_refusals: 0,
            interface_refusals: 0,
            table_exhaustion_reported: false,
            interface_exhaustion_reported: false,
            kernel_thread_absences: 0,
            retained_cache_bytes: 0,
            exit_rescans: Default::default(),
            excludes: Vec::new(),
            excluded: Vec::new(),
            forwarding: Vec::new(),
            getter_objects: Vec::new(),
            explicit_userspace: false,
            scan_view_held: false,
        }
    }

    pub(crate) fn exit_rescans(&self) -> &crate::discovery::exit_rescan::ExitRescanLedger {
        &self.exit_rescans
    }

    pub(crate) fn exit_rescans_mut(
        &mut self,
    ) -> &mut crate::discovery::exit_rescan::ExitRescanLedger {
        &mut self.exit_rescans
    }

    /// Mark this budget explicit-userspace: the deep-scan witness stays
    /// off and loads no BPF. Inventory sets it before collecting when
    /// `--identity-backend userspace` was selected.
    pub(crate) fn set_explicit_userspace(&mut self) {
        self.explicit_userspace = true;
    }

    /// Whether explicit userspace disables the deep-scan witness.
    pub(crate) fn explicit_userspace(&self) -> bool {
        self.explicit_userspace
    }

    /// Mark the view the next scan examines member-stop-held (or clear
    /// the mark). The scan takes (and clears) the mark on entry, so a
    /// mark never leaks into a later scan. Engine scan sites only.
    pub(crate) fn set_scan_view_held(&mut self, held: bool) {
        self.scan_view_held = held;
    }

    /// Take the member-stop-held mark for the scan now starting,
    /// clearing it. The first thing the scan does, on every path, so
    /// each mark is consumed exactly once, by exactly one scan.
    pub(crate) fn take_scan_view_held(&mut self) -> bool {
        std::mem::take(&mut self.scan_view_held)
    }

    /// Set the capture's `--exclude-module` inputs before scanning.
    pub(crate) fn set_excludes(&mut self, excludes: Vec<PathBuf>) {
        self.excludes = excludes;
    }

    /// Set the capture's `--forwarding-module` inputs before scanning.
    pub(crate) fn set_forwarding(&mut self, forwarding: Vec<PathBuf>) {
        self.forwarding = forwarding;
    }

    pub(crate) fn forwarding(&self) -> &[PathBuf] {
        &self.forwarding
    }

    /// Set the getter manifests' program-object identities before
    /// scanning (see `getter_objects`).
    pub(crate) fn set_getter_objects(&mut self, objects: Vec<(u64, u64)>) {
        self.getter_objects = objects;
    }

    /// Whether `file` is a getter manifest's program object, which the
    /// scan reads for tables although it exports no hooked symbol.
    pub(crate) fn scans_getter_object(&self, file: &File) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        !self.getter_objects.is_empty()
            && file
                .metadata()
                .is_ok_and(|meta| self.getter_objects.contains(&(meta.dev(), meta.ino())))
    }

    pub(crate) fn excludes(&self) -> &[PathBuf] {
        &self.excludes
    }

    pub(crate) fn push_excluded(&mut self, record: ExcludedRecord) {
        self.excluded.push(record);
    }

    pub(crate) fn excluded(&self) -> &[ExcludedRecord] {
        &self.excluded
    }

    pub(crate) fn set_collection_work(&mut self, work: CollectionWork) {
        self.pass.set_collection_work(work);
    }

    pub(crate) fn with_retained_mapped_identities(
        mut self,
        retained: crate::discovery::identity::RetainedMappedIdentities,
    ) -> Self {
        self.retained_mapped = retained;
        self
    }

    pub(crate) fn retained_mapped_identity(
        &self,
        file: &File,
    ) -> Option<crate::discovery::identity::MappedFile> {
        self.retained_mapped.identity_for(file)
    }

    pub(crate) fn with_kernel_anchor_exclusions(
        mut self,
        exclusions: crate::discovery::kernel_identity::KernelAnchorExclusions,
    ) -> Self {
        self.kernel_anchor_exclusions = exclusions;
        self
    }

    pub(crate) fn kernel_anchor_exclusions(
        &self,
    ) -> &crate::discovery::kernel_identity::KernelAnchorExclusions {
        &self.kernel_anchor_exclusions
    }

    pub(crate) fn has_collection_work(&self) -> bool {
        self.pass.has_collection_work()
    }
    pub(crate) fn poll_collection(&mut self, units: u64) -> bool {
        self.pass.poll_collection(units)
    }

    /// Set the work ceiling (tests of where a ceiling stops).
    #[cfg(test)]
    pub(crate) fn set_work_ceiling_for_test(&mut self, units: u64) {
        self.pass.set_work_ceiling_for_test(units);
    }

    /// A default budget whose work ceiling is `units` (tests of where a
    /// ceiling stops).
    #[cfg(test)]
    pub(crate) fn with_work_ceiling(units: u64) -> Self {
        let mut budget = Self::default();
        budget.pass.set_work_ceiling_for_test(units);
        budget
    }

    /// Set charged work directly (overflow tests). Tests only.
    #[cfg(test)]
    pub(crate) fn set_work_units_for_test(&mut self, units: u64) {
        self.pass.set_work_units_for_test(units);
    }

    /// Set the scan serial directly (overflow tests). Tests only.
    #[cfg(test)]
    pub(crate) fn set_next_scan_serial_for_test(&mut self, serial: u64) {
        self.pass.set_next_scan_serial_for_test(serial);
    }

    pub fn for_inventory(limits: InventoryDiscoveryLimits) -> Self {
        let mut budget = Self::new(ScanLimits {
            per_object_bytes: limits.per_operation_bytes,
            total_bytes: limits.window.io_bytes,
        });
        budget.pass = super::scan_pass::ScanPassOwner::inventory(limits);
        budget
    }

    pub fn policy(&self) -> DiscoveryPolicy {
        self.pass.policy()
    }

    /// The owned per-pass budget: allowances, stops, windows and the
    /// resume cursor. Pass boundaries renew through it.
    pub(crate) fn pass_owner(&mut self) -> &mut super::scan_pass::ScanPassOwner {
        &mut self.pass
    }

    /// The owned per-pass budget, shared read.
    pub(crate) fn pass_owner_ref(&self) -> &super::scan_pass::ScanPassOwner {
        &self.pass
    }

    pub fn begin_window(&mut self, id: WindowId, deadline_ns: u64) -> Result<WindowToken, String> {
        self.pass.begin_window(id, deadline_ns)
    }

    pub fn begin_window_with_limits(
        &mut self,
        id: WindowId,
        window_limits: InventoryWindowLimits,
        deadline_ns: u64,
    ) -> Result<WindowToken, String> {
        self.pass
            .begin_window_with_limits(id, window_limits, deadline_ns)
    }

    pub fn checkpoint(&mut self, token: WindowToken) -> Result<ScanCheckpoint, String> {
        self.pass.checkpoint(token)
    }

    pub fn finish_scan(&mut self, checkpoint: ScanCheckpoint) -> Result<(), String> {
        self.pass.finish_scan(checkpoint)
    }

    pub fn finish_window(&mut self, token: WindowToken) -> Result<WindowReceipt, String> {
        self.pass.finish_window(token)
    }

    fn may_mutate_retained_state(&self) -> bool {
        self.pass.may_mutate_retained_state()
    }

    /// The byte ceiling the file-fact maps share. Capture scans
    /// (DetailedLegacy) enforce the capture ceiling; without it every
    /// distinct scanned file stayed cached forever (v070-musl-rss).
    fn retained_byte_limit(&self) -> u64 {
        self.pass
            .inventory_limits()
            .map_or(CAPTURE_RETAINED_CACHE_BYTES, |limits| {
                limits.retained.cache_bytes
            })
    }

    pub(crate) fn window_exhaustions(&self) -> u64 {
        self.pass.window_exhaustions()
    }

    pub fn limits(&self) -> ScanLimits {
        self.pass.limits()
    }

    pub fn work_ceiling(&self) -> u64 {
        self.pass.work_ceiling()
    }

    pub fn attempted_io_bytes(&self) -> u64 {
        self.pass.attempted_io_bytes()
    }

    pub fn remaining_window_io(&self) -> Result<u64, String> {
        self.pass.remaining_window_io()
    }

    pub(crate) fn allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize {
        self.pass.allowed_io(operation_bytes, wanted)
    }

    /// The named gap for a zero allowance at this operation position:
    /// the per-object reason when only the per-object leg is spent,
    /// else the capture I/O ceiling. Agrees with `allowed_io`'s stop:
    /// the ceiling stops the pass, the per-object shortfall never does.
    pub(crate) fn io_shortfall_reason(&self, operation_bytes: u64) -> &'static str {
        self.pass.io_shortfall_reason(operation_bytes)
    }

    /// A metadata reader could not obtain its complete proof within the
    /// allowance returned by allowed_io. Keep the actual resource refusal
    /// distinct from a target read/identity error, preserving any earlier stop.
    pub(crate) fn note_io_refusal(&mut self) {
        self.pass.note_io_refusal()
    }

    pub(crate) fn record_io(&mut self, bytes: usize) {
        self.pass.record_io(bytes)
    }

    /// Window-only I/O debit for file-content reads: the demand-paged
    /// table walk and the bounded ELF snapshot reader. The bytes charge
    /// the window (and the capture total) without the 1 unit per 32
    /// bytes collection-work conversion. Parsed entries are charged
    /// separately through `spend`, so converting the bytes too would
    /// debit one pandoc-sized walk (55 MB = 1.7M units) against the
    /// 1 MiB cgroup collection allowance and stop the whole pass. Still
    /// polls the collection stop (0 units) so an operator stop or
    /// deadline reaches the read without charging it.
    pub(crate) fn record_window_io(&mut self, bytes: usize) {
        self.pass.record_window_io(bytes)
    }

    pub fn charge(&mut self, units: u64) -> bool {
        self.pass.charge(units)
    }

    pub fn set_deadline(&mut self, deadline_ns: Option<u64>) {
        self.pass.set_deadline(deadline_ns)
    }

    #[cfg(test)]
    #[cfg(test)]
    pub(crate) fn deadline_for_test(&self) -> Option<u64> {
        self.pass.deadline_for_test()
    }

    /// The existing deadline, without renewing a window or hiding the
    /// absence of one. Callers retain the normal stop/clock checks.
    pub(crate) fn effective_deadline_ns(&self) -> Option<u64> {
        self.pass.effective_deadline_ns()
    }

    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        self.pass.check_deadline(now)
    }

    pub(crate) fn check_deadline_now(&mut self) -> Option<&'static str> {
        self.pass.check_deadline_now()
    }

    fn has_deadline(&self) -> bool {
        self.pass.has_deadline()
    }

    /// The capture's stop, sticky reason first and otherwise one clock poll:
    /// the single question every live admission asks before doing more work.
    pub(crate) fn stopped_now(&mut self) -> Option<&'static str> {
        self.pass.stopped_now()
    }

    /// One charged step of live map work, refused under the budget's own stop
    /// reason so a caller publishes what actually stopped it.
    pub(crate) fn spend(&mut self, units: u64) -> Result<(), &'static str> {
        self.pass.spend(units)
    }

    pub(crate) fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        self.pass.take_scan_stop_reason()
    }

    fn scan_stopped(&self) -> bool {
        self.pass.scan_stopped()
    }

    /// Window-only allowance for identity hashing: a partial digest is
    /// never trusted, so the per-object leg must not refuse a large
    /// provider the window still admits. A spent window still stops the
    /// pass with the I/O ceiling, like `allowed_io`.
    pub(crate) fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        self.pass.allowed_capture_io(wanted)
    }

    /// The capture's stop, without polling the clock: the pure read behind
    /// per-scan completeness snapshots. A set stop means the scan ran (or
    /// ended) bounded — whether this scan or an earlier one set it.
    pub(crate) fn stopped_reason(&self) -> Option<&'static str> {
        self.pass.stopped_reason()
    }

    /// Sticky cardinality refusals, for per-scan completeness snapshots.
    /// (Owner-approved 2026-09-27: the F-14 version-refusal leg is retired
    /// with the skip — future minors walk as known prefixes now.)
    pub(crate) fn refusal_counts(&self) -> (u64, u64) {
        (self.table_refusals, self.interface_refusals)
    }

    /// Record one kernel-thread verified absence (empty maps with
    /// PF_KTHREAD on the pinned generation). The pass summary discloses
    /// the count; saturates instead of wrapping.
    pub(crate) fn note_kernel_thread_absence(&mut self) {
        self.kernel_thread_absences = self.kernel_thread_absences.saturating_add(1);
    }

    /// Processes this pass examined and classified as kernel threads
    /// with no user memory (0 when none ran).
    pub(crate) fn kernel_thread_absences(&self) -> u64 {
        self.kernel_thread_absences
    }

    pub(crate) fn admit_table(&mut self, entries: usize) -> bool {
        if self.scan_stopped() {
            return false;
        }
        if matches!(self.pass.policy(), DiscoveryPolicy::Inventory(_)) {
            return true;
        }
        let Some(decoded) = self.decoded_table_entries.checked_add(entries) else {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        };
        if self.table_candidates == MAX_TABLE_CANDIDATES || decoded > MAX_DECODED_TABLE_ENTRIES {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.table_candidates += 1;
        self.decoded_table_entries = decoded;
        true
    }

    pub(crate) fn admit_decoded_table(&mut self, entries: usize) -> bool {
        let DiscoveryPolicy::Inventory(_) = self.pass.policy() else {
            return true;
        };
        match self.pass.admit_table_decode(entries) {
            super::scan_pass::DecodeVerdict::Admitted => {
                self.table_candidates = self.table_candidates.saturating_add(1);
                self.decoded_table_entries = self.decoded_table_entries.saturating_add(entries);
                true
            }
            super::scan_pass::DecodeVerdict::Refused => {
                self.table_refusals = self.table_refusals.saturating_add(1);
                false
            }
            super::scan_pass::DecodeVerdict::Skipped => false,
        }
    }

    pub(crate) fn table_already_admitted(&self, id: &TableIdentity) -> bool {
        self.admitted_tables.contains(id) || self.resumed_tables.contains(id)
    }

    pub(crate) fn note_table_admitted(&mut self, id: TableIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_tables.contains(&id) {
            return true;
        }
        if self
            .pass
            .inventory_limits()
            .is_some_and(|limits| self.admitted_tables.len() >= limits.retained.table_keys)
        {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.admitted_tables.insert(id)
    }

    /// Recognize one earlier pass's cached table as already admitted:
    /// the resumed sweep re-examines the read overlap, and a cached row
    /// re-decoded there is a repeat, not a new record. Records into the
    /// side set the repeat check consults, never into the
    /// capacity-counted admitted set: cached rows must neither consume
    /// retained admission nor be refused by it (either way would starve
    /// genuinely new rows behind them). The re-decode work itself still
    /// charges the window through the normal admit path, so a window
    /// smaller than the overlap's re-decodes plus one new decode stalls
    /// (the same stall floor as an undersized pass allowance).
    pub(crate) fn note_resumed_table_admitted(&mut self, id: TableIdentity) {
        if !self.may_mutate_retained_state() {
            return;
        }
        self.resumed_tables.insert(id);
    }

    /// Recognize one earlier pass's cached interface as already
    /// admitted, like [`Self::note_resumed_table_admitted`].
    pub(crate) fn note_resumed_interface_admitted(&mut self, id: InterfaceIdentity) {
        if !self.may_mutate_retained_state() {
            return;
        }
        self.resumed_interfaces.insert(id);
    }

    pub(crate) fn runtime_table_already_admitted(&self, id: &RuntimeTableIdentity) -> bool {
        self.admitted_runtime_tables.contains(id)
    }

    pub(crate) fn note_runtime_table_admitted(&mut self, id: RuntimeTableIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_runtime_tables.contains(&id) {
            return true;
        }
        if self.pass.inventory_limits().is_some_and(|limits| {
            self.admitted_runtime_tables.len() >= limits.retained.runtime_keys
        }) {
            self.table_refusals = self.table_refusals.saturating_add(1);
            return false;
        }
        self.admitted_runtime_tables.insert(id)
    }

    pub(crate) fn inspected_file(&mut self, key: &InspectedFileKey) -> Option<InspectedFile> {
        let value = self.inspected_files.get(key).cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    pub(crate) fn note_inspected_file(
        &mut self,
        key: InspectedFileKey,
        value: InspectedFile,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = inspected_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.inspection_cache_entries)
            .or(Some(CAPTURE_INSPECTION_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.inspected_files,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            value,
            bytes,
            inspected_cache_bytes,
        )
    }

    pub(crate) fn loader_elf_facts_for(&mut self, key: &LoaderFactsKey) -> Option<LoaderElfFacts> {
        let value = self.loader_elf_facts.get(key).cloned();
        if value.is_some() {
            self.touched_loader_elf_facts.insert(*key);
        }
        value
    }

    /// Retains one loader's facts under its own entry allowance: the loader
    /// map is bounded by the export entry limit value, but counted
    /// separately from the export facts map, so export-map fullness can
    /// never refuse loader retention (a refused loader re-reads its file
    /// bytes on every arm, which is what exhausted the capture I/O budget
    /// before this cache existed). Bytes share the one retained
    /// cache-bytes ceiling with every other retained map.
    pub(crate) fn note_loader_elf_facts(
        &mut self,
        key: LoaderFactsKey,
        value: LoaderElfFacts,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = loader_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.loader_elf_facts,
            TouchedKeys {
                current: &mut self.touched_loader_elf_facts,
                previous: &self.previous_touched_loader_elf_facts,
            },
            key,
            value,
            bytes,
            loader_cache_bytes,
        )
    }

    pub(crate) fn elf_export_facts_for(
        &mut self,
        key: &InspectedFileKey,
    ) -> Option<ElfExportFacts> {
        let value = self.elf_export_facts.get(key).cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    pub(crate) fn table_cap_refusal_for(&mut self, key: &InspectedFileKey) -> Option<String> {
        let value = self.table_cap_refusals.get(key).cloned();
        if value.is_some() {
            self.touched_inspected_files.insert(*key);
        }
        value
    }

    /// Retains one gate refusal (table-cap or pre-parse format)
    /// under its file identity. Bounded like the export facts (the
    /// same entry-limit value, counted separately so facts-map
    /// fullness can never refuse refusal retention); bytes share the
    /// one retained cache-bytes ceiling with every other retained map.
    pub(crate) fn note_table_cap_refusal(&mut self, key: InspectedFileKey, reason: String) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = table_refusal_cache_bytes(&key, &reason);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.table_cap_refusals,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            reason,
            bytes,
            |key, value: &String| table_refusal_cache_bytes(key, value),
        )
    }

    pub(crate) fn note_elf_export_facts(
        &mut self,
        key: InspectedFileKey,
        value: ElfExportFacts,
    ) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = export_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.elf_export_facts,
            TouchedKeys {
                current: &mut self.touched_inspected_files,
                previous: &self.previous_touched_inspected_files,
            },
            key,
            value,
            bytes,
            export_cache_bytes,
        )
    }

    /// Test-only pre-open hit count, for twins that assert reuse.
    #[cfg(test)]
    pub(crate) fn preopen_hits_for_test(&self) -> u64 {
        self.preopen_hits
    }

    /// Look up pre-open facts by a key built before any open. Only a
    /// TTL-fresh entry hits; a stale one misses (the LRU reclaims it).
    /// A hit marks the key touched like the post-open lookup.
    pub(crate) fn preopen_facts_for(
        &mut self,
        key: &PreopenFileKey,
        now_ns: u64,
    ) -> Option<ElfExportFacts> {
        let entry = self.preopen_file_facts.get(key)?;
        if !preopen_entry_fresh(entry.stored_ns, now_ns) {
            return None;
        }
        self.touched_preopen_files.insert(*key);
        Some(entry.facts.clone())
    }

    /// Retain pre-open facts under their pre-open key. Same entry limit
    /// value as the export facts (separate count, like the refusal map)
    /// and the same shared byte ceiling.
    pub(crate) fn note_preopen_facts(&mut self, key: PreopenFileKey, value: PreopenEntry) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        let bytes = preopen_cache_bytes(&key, &value);
        let entry_limit = self
            .pass
            .inventory_limits()
            .map(|limits| limits.retained.export_cache_entries)
            .or(Some(CAPTURE_EXPORT_CACHE_ENTRIES));
        let byte_limit = self.retained_byte_limit();
        FileFactRetention {
            retained_cache_bytes: &mut self.retained_cache_bytes,
            #[cfg(test)]
            eviction_scans: &mut self.eviction_scans,
            byte_limit,
            entry_limit,
            carries_file_facts: self.carries_file_facts,
        }
        .retain(
            &mut self.preopen_file_facts,
            TouchedKeys {
                current: &mut self.touched_preopen_files,
                previous: &self.previous_touched_preopen_files,
            },
            key,
            value,
            bytes,
            preopen_cache_bytes,
        )
    }

    /// Take every retained file-derived cache, leaving this budget with
    /// none and its byte counter zeroed. The cgroup collector carries
    /// the bundle into the next pass's fresh budget: each entry keeps its
    /// file identity and pin, so unchanged files are reused with no
    /// reads and changed files miss and are read again. This pass's
    /// touched keys travel with the entries.
    pub(crate) fn take_retained_file_facts(&mut self) -> RetainedFileFacts {
        self.previous_touched_inspected_files.clear();
        self.previous_touched_loader_elf_facts.clear();
        self.previous_touched_preopen_files.clear();
        RetainedFileFacts {
            inspected_files: std::mem::take(&mut self.inspected_files),
            elf_export_facts: std::mem::take(&mut self.elf_export_facts),
            table_cap_refusals: std::mem::take(&mut self.table_cap_refusals),
            loader_elf_facts: std::mem::take(&mut self.loader_elf_facts),
            preopen_file_facts: std::mem::take(&mut self.preopen_file_facts),
            decode_cursors: self.pass.take_decode_cursors(),
            retained_cache_bytes: std::mem::replace(&mut self.retained_cache_bytes, 0),
            touched_inspected_files: std::mem::take(&mut self.touched_inspected_files),
            touched_loader_elf_facts: std::mem::take(&mut self.touched_loader_elf_facts),
            touched_preopen_files: std::mem::take(&mut self.touched_preopen_files),
        }
    }

    /// Install file facts carried from an earlier pass, before this
    /// budget begins its window and scan. The destination must be a fresh
    /// budget, and every installed count and byte total must already fit
    /// its ceilings: reclamation assumes the carried maps were built
    /// under the same limits. A later changed pin simply misses.
    pub(crate) fn with_retained_file_facts(mut self, facts: RetainedFileFacts) -> Self {
        debug_assert!(
            self.inspected_files.is_empty()
                && self.elf_export_facts.is_empty()
                && self.table_cap_refusals.is_empty()
                && self.loader_elf_facts.is_empty()
                && self.preopen_file_facts.is_empty()
                && self.retained_cache_bytes == 0
                && self.previous_touched_inspected_files.is_empty()
                && self.previous_touched_loader_elf_facts.is_empty()
                && self.previous_touched_preopen_files.is_empty()
                && !self.carries_file_facts,
            "retained file facts install into a fresh budget"
        );
        if let Some(limits) = self.pass.inventory_limits() {
            debug_assert!(
                facts.inspected_files.len() <= limits.retained.inspection_cache_entries,
                "carried inspection entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.elf_export_facts.len() <= limits.retained.export_cache_entries,
                "carried export entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.table_cap_refusals.len() <= limits.retained.export_cache_entries,
                "carried refusals exceed the destination ceiling"
            );
            debug_assert!(
                facts.loader_elf_facts.len() <= limits.retained.export_cache_entries,
                "carried loader entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.preopen_file_facts.len() <= limits.retained.export_cache_entries,
                "carried pre-open entries exceed the destination ceiling"
            );
            debug_assert!(
                facts.retained_cache_bytes <= limits.retained.cache_bytes,
                "carried bytes exceed the destination ceiling"
            );
        }
        debug_assert!(
            facts.decode_cursors.len() <= super::scan_pass::MAX_DECODE_CURSORS,
            "carried decode cursors exceed the shared cursor cap"
        );
        debug_assert_eq!(
            facts.retained_cache_bytes,
            file_fact_bytes(
                &facts.inspected_files,
                &facts.elf_export_facts,
                &facts.table_cap_refusals,
                &facts.loader_elf_facts,
                &facts.preopen_file_facts,
            )
            .saturating_add(decode_cursor_bytes_total(&facts.decode_cursors)),
            "the carried byte counter matches its entries"
        );
        self.touched_inspected_files.clear();
        self.touched_loader_elf_facts.clear();
        self.touched_preopen_files.clear();
        self.carries_file_facts = !(facts.inspected_files.is_empty()
            && facts.elf_export_facts.is_empty()
            && facts.table_cap_refusals.is_empty()
            && facts.loader_elf_facts.is_empty()
            && facts.preopen_file_facts.is_empty());
        self.previous_touched_inspected_files = facts.touched_inspected_files;
        self.previous_touched_loader_elf_facts = facts.touched_loader_elf_facts;
        self.previous_touched_preopen_files = facts.touched_preopen_files;
        self.inspected_files = facts.inspected_files;
        self.elf_export_facts = facts.elf_export_facts;
        self.table_cap_refusals = facts.table_cap_refusals;
        self.loader_elf_facts = facts.loader_elf_facts;
        self.preopen_file_facts = facts.preopen_file_facts;
        self.retained_cache_bytes = facts.retained_cache_bytes;
        // Installing arms resume even for an empty bundle: the collector
        // that installs is a multi-pass inventory pass, so progress it
        // makes this pass must carry a cursor for the next one.
        // Single-shot captures and engine native scans never install and
        // keep their exact stop wording.
        self.pass.install_decode_cursors(facts.decode_cursors);
        self
    }

    /// Look up this object's installed decode cursor (see
    /// [`super::scan_pass::ScanPassOwner::decode_cursor`]).
    pub(crate) fn decode_cursor(&self, key: &DecodeCursorKey) -> Option<&DecodeCursor> {
        self.pass.decode_cursor(key)
    }

    /// Test-only: process-liveness probes performed for decode-cursor
    /// reclamation on this budget's owner.
    #[cfg(test)]
    pub(crate) fn decode_liveness_probes(&self) -> u64 {
        self.pass.decode_liveness_probes()
    }

    /// Record (or advance) one object's decode cursor through the pass
    /// owner, joining the budget's shared retained-byte accounting (see
    /// [`super::scan_pass::ScanPassOwner::record_decode_cursor`]).
    /// Returns whether stored.
    /// Admit one resume-side syscall (see
    /// [`super::scan_pass::ScanPassOwner::admit_resume_syscall`]).
    pub(crate) fn admit_resume_syscall(&mut self) -> bool {
        self.pass.admit_resume_syscall()
    }

    pub(crate) fn record_decode_cursor(
        &mut self,
        key: DecodeCursorKey,
        cursor: DecodeCursor,
    ) -> bool {
        let limit = self.retained_byte_limit();
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.record_decode_cursor(key, cursor, retained, limit)
    }

    /// `(done, total, tables)` for one view's cursors (see
    /// [`super::scan_pass::ScanPassOwner::view_scan_progress`]).
    pub(crate) fn view_scan_progress(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(usize, usize, usize)> {
        self.pass.view_scan_progress(pid, start_time)
    }

    /// The view's named in-progress gap, if it holds unfinished cursors
    /// (see [`super::scan_pass::ScanPassOwner::view_in_progress_gap`]).
    pub(crate) fn view_in_progress_gap(
        &self,
        pid: u32,
        start_time: Option<u64>,
    ) -> Option<(String, String)> {
        self.pass.view_in_progress_gap(pid, start_time)
    }

    /// Order one view's object groups oldest-unfinished-first (see
    /// [`super::scan_pass::ScanPassOwner::order_groups_for_resume`]).
    pub(crate) fn order_groups_for_resume<'a>(
        &self,
        pid: u32,
        start_time: Option<u64>,
        groups: BTreeMap<ObjectKey, Vec<&'a MapEntry>>,
    ) -> Vec<(ObjectKey, Vec<&'a MapEntry>)> {
        self.pass.order_groups_for_resume(pid, start_time, groups)
    }

    /// Order one pass's member pids oldest-unfinished-first (see
    /// [`super::scan_pass::ScanPassOwner::order_pids_for_resume`]).
    pub(crate) fn order_pids_for_resume(&self, pids: &mut Vec<u32>) {
        self.pass.order_pids_for_resume(pids)
    }

    /// Reserve capped selection slots for the oldest unfinished members
    /// (see [`super::scan_pass::ScanPassOwner::reserve_unfinished_selection`]).
    pub(crate) fn reserve_unfinished_selection(
        &self,
        selected: &mut Vec<u32>,
        eligible: &BTreeSet<u32>,
        cap: usize,
    ) {
        self.pass
            .reserve_unfinished_selection(selected, eligible, cap)
    }

    /// Whether this pass records decode cursors (see
    /// [`super::scan_pass::ScanPassOwner::resume_armed`]).
    pub(crate) fn resume_armed(&self) -> bool {
        self.pass.resume_armed()
    }

    /// Next decode-cursor sequence number (see
    /// [`super::scan_pass::ScanPassOwner::decode_cursors_seq_next`]).
    pub(crate) fn decode_cursors_seq_next(&self) -> u64 {
        self.pass.decode_cursors_seq_next()
    }

    /// Drop every cursor for `pid` through the pass owner, joining the
    /// budget's shared retained-byte accounting (see
    /// [`super::scan_pass::ScanPassOwner::drop_decode_cursors_for_pid`]).
    pub(crate) fn drop_decode_cursors_for_pid(&mut self, pid: u32) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_decode_cursors_for_pid(pid, retained)
    }

    /// Drop `pid`'s superseded cursors (see
    /// [`super::scan_pass::ScanPassOwner::drop_superseded_decode_cursors`]).
    pub(crate) fn drop_superseded_decode_cursors(&mut self, pid: u32, start_time: u64) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_superseded_decode_cursors(pid, start_time, retained)
    }

    /// Drop `pid`'s unmapped cursors (see
    /// [`super::scan_pass::ScanPassOwner::drop_unmapped_decode_cursors`]).
    pub(crate) fn drop_unmapped_decode_cursors(
        &mut self,
        pid: u32,
        start_time: u64,
        mapped: &BTreeSet<(Device, u64)>,
    ) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_unmapped_decode_cursors(pid, start_time, mapped, retained)
    }

    /// Drop `pid`'s stale object cursors (see
    /// [`super::scan_pass::ScanPassOwner::drop_stale_decode_cursors`]).
    pub(crate) fn drop_stale_decode_cursors(&mut self, pid: u32, device: Device, inode: u64) {
        let pass = &mut self.pass;
        let retained = &mut self.retained_cache_bytes;
        pass.drop_stale_decode_cursors(pid, device, inode, retained)
    }

    /// Arm the next table-sweep call to resume (see
    /// [`super::scan_pass::ScanPassOwner::set_table_resume`]).
    pub(crate) fn set_table_resume(
        &mut self,
        start_word: u64,
        anchors: Option<BTreeMap<u64, Vec<usize>>>,
    ) {
        self.pass.set_table_resume(start_word, anchors)
    }

    /// Take the armed table resume (see
    /// [`super::scan_pass::ScanPassOwner::take_table_resume`]).
    pub(crate) fn take_table_resume(&mut self) -> (u64, Option<BTreeMap<u64, Vec<usize>>>) {
        self.pass.take_table_resume()
    }

    /// Report words swept by the table call now returning (see
    /// [`super::scan_pass::ScanPassOwner::note_table_swept`]).
    pub(crate) fn note_table_swept(&mut self, words: u64, completed: bool) {
        self.pass.note_table_swept(words, completed)
    }

    /// Words the last table-sweep call swept plus whether it finished
    /// (see [`super::scan_pass::ScanPassOwner::take_table_swept`]).
    pub(crate) fn take_table_swept(&mut self) -> (u64, bool) {
        self.pass.take_table_swept()
    }

    /// Publish the anchor map the table prologue just computed (see
    /// [`super::scan_pass::ScanPassOwner::note_table_anchors`]).
    pub(crate) fn note_table_anchors(&mut self, anchors: BTreeMap<u64, Vec<usize>>) {
        self.pass.note_table_anchors(anchors)
    }

    /// Take the last table prologue's anchor map, if it ran (see
    /// [`super::scan_pass::ScanPassOwner::take_table_anchors_out`]).
    pub(crate) fn take_table_anchors_out(&mut self) -> Option<BTreeMap<u64, Vec<usize>>> {
        self.pass.take_table_anchors_out()
    }

    /// Arm the next interface-sweep call to resume (see
    /// [`super::scan_pass::ScanPassOwner::set_iface_resume`]).
    pub(crate) fn set_iface_resume(&mut self, start_word: u64) {
        self.pass.set_iface_resume(start_word)
    }

    /// Take the armed interface resume (see
    /// [`super::scan_pass::ScanPassOwner::take_iface_resume`]).
    pub(crate) fn take_iface_resume(&mut self) -> u64 {
        self.pass.take_iface_resume()
    }

    /// Report words swept by the interface call now returning (see
    /// [`super::scan_pass::ScanPassOwner::note_iface_swept`]).
    pub(crate) fn note_iface_swept(&mut self, words: u64, completed: bool) {
        self.pass.note_iface_swept(words, completed)
    }

    /// Words the last interface-sweep call swept plus whether it
    /// finished (see [`super::scan_pass::ScanPassOwner::take_iface_swept`]).
    pub(crate) fn take_iface_swept(&mut self) -> (u64, bool) {
        self.pass.take_iface_swept()
    }

    /// Note one examined-while-unknown interface-triple address (see
    /// [`super::scan_pass::ScanPassOwner::note_unlinked_triple`]).
    pub(crate) fn note_unlinked_triple(&mut self, address: u64, target_mapped: bool) {
        self.pass.note_unlinked_triple(address, target_mapped)
    }

    /// Drain this object's recorded unlinked triples (see
    /// [`super::scan_pass::ScanPassOwner::take_unlinked_triples`]).
    pub(crate) fn take_unlinked_triples(&mut self) -> Vec<u64> {
        self.pass.take_unlinked_triples()
    }

    #[cfg(test)]
    pub(crate) fn table_candidates_count(&self) -> usize {
        self.table_candidates
    }

    #[cfg(test)]
    pub(crate) fn decoded_table_entries_count(&self) -> usize {
        self.decoded_table_entries
    }

    #[cfg(test)]
    pub(crate) fn interface_records_count(&self) -> usize {
        self.interface_records
    }

    #[cfg(test)]
    pub(crate) fn work_units_count(&self) -> u64 {
        self.pass.work_units()
    }

    /// Snapshot the consumed allowance (see [`BudgetConsumption`]).
    pub(crate) fn consumption_snapshot(&self) -> BudgetConsumption {
        self.pass.consumption_snapshot()
    }

    #[cfg(test)]
    pub(crate) fn retained_counts(&self) -> BudgetRetainedCounts {
        BudgetRetainedCounts {
            tables: self.admitted_tables.len(),
            runtime_tables: self.admitted_runtime_tables.len(),
            interfaces: self.admitted_interfaces.len(),
            inspected: self.inspected_files.len(),
            exports: self.elf_export_facts.len(),
            bytes: self.retained_cache_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) fn loader_cache_len(&self) -> usize {
        self.loader_elf_facts.len()
    }

    #[cfg(test)]
    pub(crate) fn preopen_cache_len(&self) -> usize {
        self.preopen_file_facts.len()
    }

    /// The byte counter recomputed from the retained entries themselves,
    /// for tests that pin the eviction accounting.
    #[cfg(test)]
    pub(crate) fn retained_file_bytes_recount(&self) -> u64 {
        file_fact_bytes(
            &self.inspected_files,
            &self.elf_export_facts,
            &self.table_cap_refusals,
            &self.loader_elf_facts,
            &self.preopen_file_facts,
        )
    }

    /// Test-only: how many insertion refusals ran the untouched-entry
    /// eviction scan.
    #[cfg(test)]
    pub(crate) fn eviction_scans_count(&self) -> u64 {
        self.eviction_scans
    }

    fn table_exhaustion_reason(&mut self) -> Option<String> {
        if std::mem::replace(&mut self.table_exhaustion_reported, true) {
            None
        } else if let Some(limits) = self.pass.inventory_limits() {
            Some(format!(
                "capture retained table-key budget reached ({} file keys, {} runtime keys); remaining table data was not retained",
                limits.retained.table_keys, limits.retained.runtime_keys
            ))
        } else {
            Some(format!(
                "capture table decode ceiling reached ({MAX_TABLE_CANDIDATES} candidates, \
                 {MAX_DECODED_TABLE_ENTRIES} entries); remaining table data was not decoded"
            ))
        }
    }

    pub(crate) fn admit_interface(&mut self) -> bool {
        if self.scan_stopped() {
            return false;
        }
        if matches!(self.pass.policy(), DiscoveryPolicy::Inventory(_)) {
            return true;
        }
        if self.interface_records == MAX_INTERFACE_RECORDS {
            self.interface_refusals = self.interface_refusals.saturating_add(1);
            return false;
        }
        self.interface_records += 1;
        true
    }

    pub(crate) fn admit_decoded_interface(&mut self) -> bool {
        let DiscoveryPolicy::Inventory(_) = self.pass.policy() else {
            return true;
        };
        match self.pass.admit_interface_decode() {
            super::scan_pass::DecodeVerdict::Admitted => {
                self.interface_records = self.interface_records.saturating_add(1);
                true
            }
            super::scan_pass::DecodeVerdict::Refused => {
                self.interface_refusals = self.interface_refusals.saturating_add(1);
                false
            }
            super::scan_pass::DecodeVerdict::Skipped => false,
        }
    }

    pub(crate) fn interface_already_admitted(&self, id: &InterfaceIdentity) -> bool {
        self.admitted_interfaces.contains(id) || self.resumed_interfaces.contains(id)
    }

    pub(crate) fn note_interface_admitted(&mut self, id: InterfaceIdentity) -> bool {
        if !self.may_mutate_retained_state() {
            return false;
        }
        if self.admitted_interfaces.contains(&id) {
            return true;
        }
        if self
            .pass
            .inventory_limits()
            .is_some_and(|limits| self.admitted_interfaces.len() >= limits.retained.interface_keys)
        {
            self.interface_refusals = self.interface_refusals.saturating_add(1);
            return false;
        }
        self.admitted_interfaces.insert(id)
    }

    fn interface_exhaustion_reason(&mut self) -> Option<String> {
        if std::mem::replace(&mut self.interface_exhaustion_reported, true) {
            None
        } else if let Some(limits) = self.pass.inventory_limits() {
            Some(format!(
                "capture retained interface-key budget reached ({} keys); remaining interface data was not retained",
                limits.retained.interface_keys
            ))
        } else {
            Some(format!(
                "capture interface decode ceiling reached ({MAX_INTERFACE_RECORDS} records); \
                 remaining interface data was not decoded"
            ))
        }
    }
}

impl Default for CaptureWorkBudget {
    fn default() -> Self {
        Self::new(ScanLimits::default())
    }
}

pub struct ScanRequest<'a> {
    pub pid: u32,
    /// `--module` hints; empty means "every object exporting a registry symbol".
    pub hints: &'a [PathBuf],
    pub hooks: &'a HookRegistry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedEntry {
    pub name: &'static str,
    pub object: ObjectKey,
    pub object_path: String,
    pub file_offset: u64,
}

#[derive(Debug, Clone)]
pub struct ScannedTable {
    pub version: (u8, u8),
    /// "full" or "known_prefix" — the `WalkOutcome` label the manifest uses.
    pub walk: &'static str,
    pub entries: Vec<ScannedEntry>,
    /// Published names whose slot held a NULL pointer — evidence, not entries.
    pub null_entries: Vec<&'static str>,
    /// Entries this scan decoded but reconciliation could not bind to a comparable
    /// pinned object. Kept here so they stay counted
    /// as *seen* and are reported as skipped, exactly like the NULL ones: a
    /// record the scan read and could not use is evidence, not silence.
    pub unpinned: Vec<Skipped>,
    /// Address of the version word in the target, for interface cross-reference.
    pub address: u64,
    /// Exact object-relative location of that version word. Runtime addresses
    /// are generation-local and never identify a table across remaps.
    pub file_offset: Option<u64>,
    /// True only when a live provider export returned this table: the address
    /// came from an observed `C_GetFunctionList`, `C_GetInterfaceList` or
    /// `C_GetInterface` return,
    /// not from heuristic memory decode. Recorded at lowering time, when the
    /// process generation brackets the address — never reconstructed later
    /// from a retained address, which would be generation-local garbage.
    pub live_return: bool,
    /// True once a manifest structurally agreed with this table: a fallback
    /// proof verified version, name claims, and exact targets, so the table
    /// inherits the manifest's name authority. Derived per rebuild by the
    /// engine, which re-binds every fallback proof from current inputs —
    /// never decoded, never retained across input changes (a retired module
    /// takes its marks with it).
    pub manifest_supported: bool,
    /// True when the 3.x extension is structurally impossible: the full
    /// declared extent was readable, the 68-slot legacy prefix validated,
    /// and the first structural failure — unmapped, file-backed
    /// non-executable, or anonymous non-executable memory — falls in
    /// `68..92`, refuting the 92-wide and 104-wide layouts. Executable
    /// anonymous memory and executable unusable-path mappings never set
    /// it. Set only by `decode_candidate`; truncation,
    /// `decode_observed_words`, and anchor recovery never set it. A
    /// same-address re-decode unions it like the other monotonic
    /// observation flags — a later full-extent decode that refutes
    /// nothing cannot clear an earlier proof until a complete rescan
    /// replaces the module — but a remap onto a new address takes the
    /// fresh decode's verdict: the union never carries proof the fresh
    /// decode lacks (see `merge_scanned_module`). Ignored by `PartialEq`.
    pub extension_impossible: bool,
}

impl PartialEq for ScannedTable {
    fn eq(&self, other: &Self) -> bool {
        // Publication evidence is monotonic observation, not identity: a
        // heuristic instance and a live-returned instance of one table are
        // the same table, and `merge_scanned_module` unions their flags.
        // Comparing flags here would duplicate one table into rival
        // admissions whenever two sources decoded it.
        self.version == other.version
            && self.walk == other.walk
            && self.entries == other.entries
            && self.null_entries == other.null_entries
            && self.unpinned == other.unpinned
            && self.address == other.address
            && self.file_offset == other.file_offset
    }
}

impl Eq for ScannedTable {}

impl ScannedTable {
    /// Slots this table decoded: entries plus NULL holes plus records
    /// reconciliation moved aside. Stable across reconciliation, which
    /// moves entries to `unpinned` without changing the sum — so every
    /// consumer sizes this table by this count, never by re-reading the
    /// declared version's layout.
    pub(crate) fn decoded_slot_count(&self) -> usize {
        self.entries.len() + self.null_entries.len() + self.unpinned.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedInterface {
    pub index: usize,
    /// "exact_standard" | "other" | "null" | "unreadable". "unreadable" covers all
    /// ways a name does not become text: the read failed, no NUL appeared before the
    /// mapping end or `INTERFACE_NAME_CAP`, or the pointer was outside this object's
    /// readable pages and was deliberately not dereferenced.
    pub name_class: &'static str,
    /// Kept for `inspect` and manifests only; never rendered in capture output.
    pub name_lossy: Option<String>,
    /// Exact bounded bytes used only for private cross-view alias identity.
    /// They are never rendered in capture output.
    pub name_private: Option<Vec<u8>>,
    pub flags: u64,
    /// Index into `ScannedModule::tables`. A triple is only accepted as an interface
    /// when its function-list pointer names a table this scan decoded, so this is
    /// `Some` today; the option keeps room for recording undecoded targets later.
    pub table: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub subject: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedModule {
    /// The kernel `vm_file` identity of the file this scan opened and read
    /// (`identity::self_mapped_identity`), when `map_files` was readable:
    /// the later pin must reopen exactly this file (a maps key alone is
    /// not one file on btrfs). `None` when unreadable or not scanned.
    pub mapped_identity: Option<crate::discovery::identity::FileIdentity>,
    /// Whether this scan proved the maps key is this file's identity
    /// ([`MappedFile::key_is_identity`]): any range rendered under `key`
    /// in any process is this file, so shape coverage may credit it.
    /// False for synthesized modules (heap-lowered records, loader
    /// prearm, projections, manifests) and whenever the proof was
    /// unavailable.
    pub key_is_identity: bool,
    /// Capture-local owner of every table and target contribution in this module.
    pub view: ProcessViewId,
    pub mount_namespace: MountNamespaceId,
    pub key: ObjectKey,
    /// Scan evidence (F7b): this object's candidate group covers a
    /// shared executable file offset from two mappings at different
    /// addresses — a second load of the same file in this process
    /// (notably a `dlmopen` private-namespace double-load). Set by
    /// [`duplicate_exec_coverage`] at scan time; modules synthesized
    /// without group evidence (heap-lowered records, loader prearm,
    /// single-mapping projections) carry `false`.
    pub double_loaded: bool,
    /// The operator-named `--module` input the narrowing attributed this
    /// opened file to (verbatim path string, or an inode alias confirmed
    /// against the opened files), evaluated at scan time while the file is
    /// open. `None` with no `--module` inputs, when the narrowing
    /// attributes the object to no hint, or for modules synthesized without
    /// scan evidence. The planner reads it for the operator-named closure
    /// exception only; it changes no scan filtering.
    pub module_hint: Option<PathBuf>,
    /// Scan evidence: how many same-file loads this object's candidate
    /// group covers, from [`duplicate_exec_load_count`] — 1 for a
    /// single load, 2+ for overlapping executable file-offset coverage
    /// at distinct addresses (notably `dlmopen` private-namespace
    /// loads). The loader-timing gate compares this count across
    /// scans: a third load keeps `double_loaded` true on both sides
    /// but moves the count, and that new instance's first calls went
    /// unobserved. Modules synthesized without group evidence
    /// (heap-lowered records, loader prearm, single-mapping
    /// projections) carry 1. Merges keep the maximum — a partial pass
    /// that sees fewer loads is not fresh evidence of fewer loads —
    /// and only a complete-scan replacement lowers it.
    pub same_file_loads: u32,
    /// Scan evidence: the kernel witness proved this module's trigger
    /// range is the pre-copy-up lower file at this index of the
    /// mount-table candidate list (not the opened upper file). The pin
    /// recomputes the same list and reopens this index, and the
    /// proof-time `mapped_identity` binds it to the proof. `None` for
    /// every other module. The candidate path itself is never stored.
    pub pre_copy_up: Option<u32>,
    pub path: String,
    /// Scan evidence: this module's tables scan ran to completion in a real
    /// process scan with no truncating skip (`scan_skip_truncates`), I/O
    /// ceiling, budget/table-cap stop, short read or refusal on this module.
    /// The sole-complete-table grant requires it: "exactly one table" is only
    /// proven when the scan that found one finished. Default `false` for every
    /// synthesized module (heap-lowered records, loader prearm, projections,
    /// manifests); merges AND it and clear it when the union grows.
    pub tables_scan_finished: bool,
    /// Scan evidence: the pre-withhold decode stop verdict (`!decode_finished`
    /// at the scan site) — the scan hit I/O exhaustion, a stop, a short
    /// read or a refusal on this module. Unlike [`Self::tables_scan_finished`],
    /// an unproven (held, re-prove-debt) decode leaves this clear: the
    /// table-gap backstop requires it clear, so a stopped or refused module
    /// keeps its stop row only, while an unproven-but-unstopped module
    /// is still owed the backstop row. Default `false` for every
    /// synthesized module (no stop verdict); merges OR it — a stop on
    /// either side withholds — and the copy and the metadata
    /// restoration carry it, so no synthesized or metadata shell can
    /// clear a retained verdict or invent one.
    pub tables_decode_stopped: bool,
    /// Scan evidence: a table decode was attempted for this module at
    /// the scan site, whether or not it finished or found tables.
    /// `false` for modules synthesized without a decode attempt
    /// (mapping projections, loader prearm, kernel-record lowerings,
    /// manifests): the table-gap backstop owes them no row, since a
    /// gap for a module that was never decoded is a wrong result.
    /// Merges OR it — an attempt on either side counts.
    pub table_decode_attempted: bool,
    /// ABI used by the userspace memory decoder. Present only when this module
    /// came from `scan_process_view`; mapping and kernel-record projections do
    /// not manufacture this provenance.
    #[doc(hidden)]
    pub decoder_abi: Option<ElfAbi>,
    pub exports: Vec<String>,
    pub tables: Vec<ScannedTable>,
    pub interfaces: Vec<ScannedInterface>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    Scanned {
        modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
        scan_ms: u64,
    },
    /// `/proc/<pid>/mem` was not accessible (spec §4.1 step 3, §4.9) — never fatal.
    /// Objects are still identified from `maps` + `.dynsym`, so `inspect` can answer
    /// "which providers does this process map" without any ptrace access; their
    /// `tables` are empty because tables live only in memory.
    Unavailable {
        reason: &'static str,
        modules: Vec<ScannedModule>,
        skipped: Vec<Skipped>,
    },
}

impl ScanOutcome {
    /// Presentation requires the scanner's complete initial/final mapping
    /// bracket. This grants no absence, provider or call-attribution authority.
    /// Memory-unavailable and successfully empty scans can complete that bracket.
    pub(crate) fn mapping_scan_completed(&self) -> bool {
        let skipped = match self {
            Self::Scanned { skipped, .. } | Self::Unavailable { skipped, .. } => skipped,
        };
        !skipped.iter().any(|skip| {
            [
                INITIAL_MAPS_UNAVAILABLE_REASON,
                FINAL_MAPS_UNAVAILABLE_REASON,
                SCAN_GENERATION_CHANGED_REASON,
            ]
            .iter()
            .any(|reason| skip.reason.starts_with(reason))
        })
    }

    pub fn modules(&self) -> &[ScannedModule] {
        match self {
            Self::Scanned { modules, .. } | Self::Unavailable { modules, .. } => modules,
        }
    }

    pub fn skipped(&self) -> &[Skipped] {
        match self {
            Self::Scanned { skipped, .. } | Self::Unavailable { skipped, .. } => skipped,
        }
    }

    /// `Some(reason)` when the table scan could not run.
    pub fn unavailable_reason(&self) -> Option<&'static str> {
        match self {
            Self::Scanned { .. } => None,
            Self::Unavailable { reason, .. } => Some(reason),
        }
    }
}

/// Every name in the pinned 104-field PKCS#11 function catalog, in ordinal
/// order: the `.dynsym` names export linkage reads. Every walkable layout
/// (2.x = 68, 3.0/3.1 = 92, 3.2 = 104) is a prefix of this catalog, so a
/// decoded entry's name is already its version-specific standard name.
pub(crate) fn standard_function_names() -> Vec<&'static str> {
    (0..).map_while(function_name).collect()
}

/// The catalog ordinal of a standard function name, `None` for anything
/// else (vendor labels, `unknown`).
pub(crate) fn standard_ordinal(name: &str) -> Option<u16> {
    (0..)
        .map_while(|ordinal| function_name(ordinal).map(|known| (ordinal, known)))
        .find(|(_, known)| *known == name)
        .and_then(|(ordinal, _)| u16::try_from(ordinal).ok())
}

/// The export-linkage witness for one module's tables: the module object's
/// own `.dynsym` definitions of standard names, `(name, file offset)`.
/// Definitions only — `is_definition` excludes `STT_GNU_IFUNC`, whose value
/// is a resolver, not the function — so an IFUNC name is simply absent
/// from `symbols` (but still sets `getter_present`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ObjectExports<'a> {
    /// The object whose `.dynsym` was read. Only an entry that lands in this
    /// same object can agree — except a verified interposed getter
    /// forward (see [`export_agreement`]), which the linker resolved by
    /// name; a forwarded entry is never compared against a dependency's
    /// symbols it was not read from. The forward exception is checked
    /// before scoring: bind refuses a forward the target object does not
    /// define at the forwarded offset, so this witness never scores an
    /// unverified forward.
    pub(crate) object: ObjectKey,
    pub(crate) symbols: &'a [(String, u64)],
    /// A 3.x interface getter name appears among the object's dynamic
    /// symbols in any symbol type, including non-definitions absent from
    /// `symbols`. Refuses the legacy-prefix proof.
    pub(crate) getter_present: bool,
    /// Sticky: the exports walk skipped a symbol, so `symbols` may be
    /// incomplete. Refuses the legacy-prefix proof.
    pub(crate) witness_fault: bool,
}

impl<'a> ObjectExports<'a> {
    /// No witness: every table scores exactly as before export linkage.
    #[cfg(test)]
    pub(crate) const NONE: ObjectExports<'static> = ObjectExports {
        object: ObjectKey {
            device: Device { major: 0, minor: 0 },
            inode: 0,
        },
        symbols: &[],
        getter_present: false,
        witness_fault: false,
    };

    /// Every definition of `name`, in dynsym order (a versioned name may
    /// have several).
    fn offsets_of<'b>(&'b self, name: &'b str) -> impl Iterator<Item = u64> + 'b {
        self.symbols
            .iter()
            .filter(move |(symbol, _)| symbol == name)
            .map(|(_, offset)| *offset)
    }

    /// Standard names defined at `offset` in this object, other than `name`.
    pub(crate) fn aliases_at(&self, name: &str, offset: u64) -> Vec<&'a str> {
        let symbols: &'a [(String, u64)] = self.symbols;
        symbols
            .iter()
            .filter(|(symbol, at)| *at == offset && symbol != name)
            .map(|(symbol, _)| symbol.as_str())
            .collect()
    }
}

/// How one table's ordinals line up with its object's exports. An ordinal
/// whose standard name has no definition (stripped, IFUNC, or a NULL
/// entry) is neutral: it neither corroborates nor contradicts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ExportAgreement {
    /// Ordinals whose target is exactly every definition of their name, in
    /// the exporting object — plus a verified interposed getter forward
    /// (see [`export_agreement`]).
    pub(crate) agreeing: usize,
    /// Ordinals whose name is defined somewhere other than their target —
    /// including a target in another object, except a verified
    /// interposed getter forward in an otherwise agreeing table.
    pub(crate) disagreeing: usize,
}

impl ExportAgreement {
    /// At least one exported standard name agrees and none disagrees.
    /// Name authorization additionally requires an exact witness for every
    /// retained target; a failed name claim never discards valid targets.
    pub(crate) fn corroborates(self) -> bool {
        self.agreeing > 0 && self.disagreeing == 0
    }
}

/// Compares each retained entry against the module's own export witness.
/// A cross-object getter forward is not a contradiction: the typed
/// getters legitimately interpose in multi-provider processes (every
/// provider exports `C_GetFunctionList`, and 3.x providers export the
/// interface getters, so the first one loaded wins the relocation by
/// name — seen live under p11-kit-proxy). When at least one other entry
/// agrees in-object — proving the layout is a real function list — the
/// forwarded getter keeps its ABI-definitional name. A lone forward, or
/// any other forwarded name, still contradicts: only the getters
/// interpose by construction. The arm trusts reconciled input: both bind
/// paths refuse a forwarded getter the pinned target's own `.dynsym`
/// does not define at the forwarded offset (see
/// `forwarded_bootstrap_verified`), so a forward reaching this score was
/// resolved by name. A wrong-offset, stale, or hostile forward never
/// agrees — it arrives as an unpinned contradiction. Amendment 22:45
/// 2026-11-11: generalized past the `C_GetFunctionList` bootstrap to the
/// two 3.x interface getters, coordinated with the standard-layout core
/// exemption, which admits only forwards verified at bind time.
pub(crate) fn export_agreement(
    table: &ScannedTable,
    exports: &ObjectExports<'_>,
) -> ExportAgreement {
    let layout_proven = table.entries.iter().any(|entry| {
        let mut offsets = exports.offsets_of(entry.name).peekable();
        if offsets.peek().is_none() {
            return false;
        }
        entry.object == exports.object && offsets.all(|offset| offset == entry.file_offset)
    });
    let mut agreement = ExportAgreement::default();
    for entry in &table.entries {
        let mut offsets = exports.offsets_of(entry.name).peekable();
        if offsets.peek().is_none() {
            continue;
        }
        let same_target =
            entry.object == exports.object && offsets.all(|offset| offset == entry.file_offset);
        let interposed_getter =
            forwardable_getter(entry.name) && entry.object != exports.object && layout_proven;
        if same_target || interposed_getter {
            agreement.agreeing += 1;
        } else {
            agreement.disagreeing += 1;
        }
    }
    // Reconciliation moves an entry it could not pin (its target lies in an
    // object it could not open) to `unpinned` under the same ordinal label.
    // Its target is not this object's export, so an exported name there is a
    // contradiction. NULL entries stay neutral: they point at nothing.
    agreement.disagreeing += table
        .unpinned
        .iter()
        .filter(|skip| exports.offsets_of(&skip.subject).next().is_some())
        .count();
    agreement
}

/// Whether a 3.x-labelled 68-slot prefix is the module's complete reachable
/// surface, proven without calling the provider: the scan showed the full
/// declared extent readable with the first structural failure in `68..92`
/// (`extension_impossible`, refuting 92/104-wide), the module exports
/// neither 3.x interface getter in any symbol type (no conforming route
/// to a 3.x table), and every retained entry agrees with its export.
/// `exports` is the module object's completely read `.dynsym` witness (a
/// failed read never yields a `ReconciledModule`), so absence there is
/// proven absence — unless the walk skipped a symbol (`witness_fault`) or
/// saw a getter it could not list as a definition (`getter_present`).
/// Truncation, a getter export, a disagreeing entry, an unpinned record,
/// a missing file owner, a getter in any symbol type, or a faulted walk
/// all stay unproven. Callers publish through [`published_walk`], which
/// adds the linked-table gate.
fn proven_complete_legacy_prefix(table: &ScannedTable, exports: &ObjectExports<'_>) -> bool {
    if !table.extension_impossible {
        return false;
    }
    if table.version.0 != 3 || table.walk != "known_prefix" {
        return false;
    }
    if table.decoded_slot_count() != LEGACY_PREFIX_SLOTS || !table.unpinned.is_empty() {
        return false;
    }
    if table.file_offset.is_none() {
        return false;
    }
    if exports.getter_present || exports.witness_fault {
        return false;
    }
    if exports.offsets_of("C_GetInterface").next().is_some()
        || exports.offsets_of("C_GetInterfaceList").next().is_some()
    {
        return false;
    }
    let agreement = export_agreement(table, exports);
    agreement.corroborates() && agreement.agreeing == table.entries.len()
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

/// Publication evidence for one candidate table, strongest first: a table
/// named by an interface triple outranks a live-return address match, which
/// outranks a manifest offset match, which outranks agreement with the
/// object's own `.dynsym` exports, which outranks bare size/version
/// plausibility. Field order is the priority — the derived `Ord` sorts the
/// strongest score last, so admission ordering reverses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TableEvidenceScore {
    pub(crate) linked: bool,
    pub(crate) live_return: bool,
    pub(crate) manifest: bool,
    /// Every retained target agrees with the object's own exported standard
    /// name. Names only: scan targets stay count-only whatever their linkage.
    pub(crate) exports: bool,
    pub(crate) full_walk: bool,
}

/// Pure evidence score for the candidate at `index`: standard interface
/// linkage (via `ScannedInterface.table`, only for the `"exact_standard"`
/// name class — U-15) first, then live-return identity, then manifest
/// offset, then export agreement, then walk plausibility. No I/O — every
/// input is already-decoded scan data or caller-held evidence.
pub(crate) fn table_evidence_score(
    index: usize,
    tables: &[ScannedTable],
    interfaces: &[ScannedInterface],
    live_return_addresses: &[u64],
    manifest_offsets: &[u64],
    exports: &ObjectExports<'_>,
) -> TableEvidenceScore {
    let table = &tables[index];
    let opaque_only = table_has_only_opaque_interfaces(index, interfaces);
    let agreement = export_agreement(table, exports);
    TableEvidenceScore {
        // Only the standard `"PKCS 11"` interface implies the standard
        // function-list layout: a vendor ("other"), "null" or "unreadable"
        // interface's table may have a vendor or unknown layout, so its
        // presence must not authorize this candidate's ordinal slots as
        // standard PKCS#11 names (U-15). Such a table can still be
        // authorized by live-return or manifest evidence below.
        linked: interfaces.iter().any(|interface| {
            interface.table == Some(index) && interface.name_class == "exact_standard"
        }),
        // An opaque interface return proves an observation, not the standard
        // layout. Typed legacy and exact-standard returns keep their proof.
        live_return: !opaque_only
            && (table.live_return || live_return_addresses.contains(&table.address)),
        // Either a bound fallback proof recorded manifest agreement, or a
        // caller-held manifest table offset matches this table instance.
        manifest: table.manifest_supported
            || table
                .file_offset
                .is_some_and(|offset| manifest_offsets.contains(&offset)),
        // Corroboration concerns the positions actually observed. A label
        // suggesting an unavailable extension cannot erase their evidence.
        exports: table.file_offset.is_some()
            && agreement.corroborates()
            && agreement.agreeing == table.entries.len(),
        full_walk: table.walk == "full",
    }
}

/// Opaque associations cannot supply the standard ordinal layout. A matching
/// typed return retains its stronger proof with opaque metadata unlinked.
pub(crate) fn table_has_only_opaque_interfaces(
    index: usize,
    interfaces: &[ScannedInterface],
) -> bool {
    interfaces
        .iter()
        .any(|interface| interface.table == Some(index))
        && !interfaces.iter().any(|interface| {
            interface.table == Some(index) && interface.name_class == "exact_standard"
        })
}

/// Whether a score authorizes presenting the table's ordinal names as PKCS#11
/// names: some publication evidence (linkage, live return, manifest, export
/// agreement) said this table is the provider's — bare size/version
/// plausibility never does. Observation admission also accepts an actual
/// opaque publication without promoting its API names.
pub(crate) fn table_name_authorized(score: &TableEvidenceScore) -> bool {
    score.linked || score.live_return || score.manifest || score.exports
}

/// A real publication can authorize observing targets without proving their
/// API names. Raw opaque triples alone carry no live-return publication fact.
pub(crate) fn table_observation_authorized(
    table: &ScannedTable,
    score: &TableEvidenceScore,
) -> bool {
    table.live_return || table_name_authorized(score)
}

/// Linkage kind for evidence: the strongest publication evidence behind the
/// score, or `"heuristic"` when the table is bare decode with no linkage.
/// Priority mirrors `TableEvidenceScore` field order.
pub(crate) fn table_linkage(score: &TableEvidenceScore) -> &'static str {
    if score.linked {
        "interface"
    } else if score.live_return {
        "live_return"
    } else if score.manifest {
        "manifest"
    } else if score.exports {
        "exports"
    } else {
        "heuristic"
    }
}

/// Indices of `tables` strongest-evidence first. Stable: equal evidence keeps
/// discovery order, so scoring never reorders what it cannot distinguish.
pub(crate) fn order_tables_by_evidence(
    tables: &[ScannedTable],
    interfaces: &[ScannedInterface],
    live_return_addresses: &[u64],
    manifest_offsets: &[u64],
    exports: &ObjectExports<'_>,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..tables.len()).collect();
    order.sort_by_cached_key(|&index| {
        std::cmp::Reverse(table_evidence_score(
            index,
            tables,
            interfaces,
            live_return_addresses,
            manifest_offsets,
            exports,
        ))
    });
    order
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
fn span_bytes(layout: LinuxLayout, spans: &[TableSpan]) -> Option<usize> {
    table_bytes(layout, spans.iter().map(|span| span.fields().len()).sum()).ok()
}

/// The outcome of re-reading one cached table's extent for a replay.
enum ReplayRead {
    /// The whole declared extent, read from current memory.
    Bytes(Vec<u8>),
    /// The cached row names no layout: it can never re-prove.
    Divergent,
    /// A failed read, or a short one that stops before the table's
    /// complete legacy prefix: no complete span was checked.
    Unavailable,
    /// The pass stop or the charge refused the read: nothing was read.
    Refused,
}

/// Re-read one cached table's full declared extent from current
/// memory: one metered positioned read, admitted by a stop poll and one
/// charged unit. A 3.x table whose declared extension is unmapped (a
/// short read that still covers the complete 68-slot legacy prefix)
/// yields that prefix alone when the cached row is itself no wider than
/// the prefix: the re-decode re-proves the prefix with no extension
/// claim. A wider cached row, a full row or a tail refutation needs the
/// declared extent; without it the read is unavailable and the cursor
/// waits with its rows unchanged.
fn reread_table_extent(
    layout: LinuxLayout,
    table: &ScannedTable,
    mem: &impl ScanMemory,
    budget: &mut CaptureWorkBudget,
) -> ReplayRead {
    let version_word = u64::from(table.version.0) | (u64::from(table.version.1) << 8);
    let Some((_, spans, _)) = spans_for(version_word) else {
        return ReplayRead::Divergent;
    };
    let Some(len) = span_bytes(layout, spans) else {
        return ReplayRead::Divergent;
    };
    let mut extent = vec![0u8; len];
    let read = match mem.replay_read_at(&mut extent, table.address, &mut || {
        budget.stopped_now().is_none() && budget.spend(1).is_ok()
    }) {
        None => return ReplayRead::Refused,
        Some(Ok(read)) => read.min(len),
        Some(Err(_)) => return ReplayRead::Unavailable,
    };
    // Every byte the kernel returned is charged once, before the extent
    // is classified.
    budget.record_io(read);
    let kept = if read == len {
        len
    } else {
        match exact_legacy_prefix_bytes(&extent[..read], layout) {
            // Only a cached row no wider than the legacy prefix can be
            // re-proved from it: an unread tail proves nothing about a
            // wider cached row's tail entries, so that row waits.
            Some(prefix) if prefix <= read && table.decoded_slot_count() <= LEGACY_PREFIX_SLOTS => {
                prefix
            }
            _ => return ReplayRead::Unavailable,
        }
    };
    extent.truncate(kept);
    ReplayRead::Bytes(extent)
}

/// Re-decode one re-read table extent under the sweep's rules: the
/// fresh row the replay comparisons confirm against the cached row.
fn decode_reread_table_extent(
    layout: LinuxLayout,
    address: u64,
    extent: &[u8],
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> Result<Option<ScannedTable>, ()> {
    decode_candidate(
        layout,
        extent,
        0,
        address,
        maps,
        budget,
        DecodeContext {
            runtime_view: None,
            strict_tail: true,
        },
    )
    .map(|decoded| decoded.map(|(fresh, _)| fresh))
}

/// The row one cached table carries after re-proof against a fresh
/// re-decode, or `None` when the row must rescan. A stale refutation
/// proof — a cached proof the fresh decode no longer reproduces —
/// never publishes: same-entries rows carry with the proof cleared,
/// while a stale proof beside changed entries rescans to the fresh
/// truth (a one-time step-up, never an oscillation). Every other
/// shape carries cached exactly on equality or genuine prefix
/// extension (matching what the sweep re-decodes, so resume stays
/// coherent); a divergent or shorter fresh row (a same-path exec, a
/// writable-byte mutation, an anchor-recovered row the direct decoder
/// rejects) rescans.
fn carried_replay_row(cached: &ScannedTable, fresh: &ScannedTable) -> Option<ScannedTable> {
    if cached.extension_impossible && !fresh.extension_impossible {
        if fresh == cached {
            let mut carried = cached.clone();
            carried.extension_impossible = false;
            return Some(carried);
        } else {
            return None;
        }
    }
    if fresh == cached || table_prefix_compatible(cached, fresh) {
        return Some(cached.clone());
    }
    None
}

/// Re-prove one cached table against a re-read extent: re-decode under
/// the sweep's rules and confirm against the cached row (see
/// [`carried_replay_row`]). `None` on any short decode, refusal, stop
/// or divergence fails the replay into a fresh rescan.
fn reprove_cached_table(
    layout: LinuxLayout,
    table: &ScannedTable,
    extent: &[u8],
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> ReplayProof {
    match decode_reread_table_extent(layout, table.address, extent, maps, budget) {
        Err(()) => ReplayProof::Refused,
        Ok(fresh) => fresh
            .and_then(|fresh| carried_replay_row(table, &fresh))
            .map_or(ReplayProof::Divergent, ReplayProof::Carried),
    }
}

/// The outcome of re-proving one re-read table against its cached row.
enum ReplayProof {
    /// The row to carry.
    Carried(ScannedTable),
    /// The fresh decode differs: the row must rescan.
    Divergent,
    /// An admission (a stop, the work charge, a retained table key)
    /// refused the re-decode: nothing was compared.
    Refused,
}

#[cfg(test)]
impl ReplayProof {
    fn carried(self) -> Option<ScannedTable> {
        match self {
            Self::Carried(table) => Some(table),
            Self::Divergent | Self::Refused => None,
        }
    }
}

/// Whether the cached row is a strict `known_prefix` of the fresh
/// decode: same version, address and file offset, and every cached
/// entry, null hole and unpinned record re-decoded identically at
/// the head of the fresh row. Publication flags stay ignored like
/// in `PartialEq` (monotonic observation, not identity).
fn table_prefix_compatible(cached: &ScannedTable, fresh: &ScannedTable) -> bool {
    cached.walk == "known_prefix"
        && cached.version == fresh.version
        && cached.address == fresh.address
        && cached.file_offset == fresh.file_offset
        && fresh.entries.starts_with(&cached.entries)
        && fresh.null_entries.starts_with(&cached.null_entries)
        && fresh.unpinned.starts_with(&cached.unpinned)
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

/// Returns every non-NULL function pointer in one complete table snapshot.
/// Addresses are capture-local and are used only to close the maps-A/maps-B
/// stability bracket; callers must not persist them as identity.
/// Test-only: production sizes reads by the decoded slot count
/// (`exact_table_addresses_n`).
#[cfg(test)]
pub(crate) fn exact_table_addresses(snapshot: &[u8], layout: LinuxLayout) -> Option<Vec<u64>> {
    let word = read_word_le(snapshot, layout, 0).ok()?;
    let (_, spans, _) = spans_for(word)?;
    exact_table_addresses_n(
        snapshot,
        layout,
        spans.iter().map(|span| span.fields().len()).sum(),
    )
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
fn mislabelled_tail_ordinal(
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
struct DecodeContext {
    /// Scopes the cardinality identity for tables without a stable file
    /// owner (heap/anonymous exact reads): `None` keeps the memory
    /// sweep's file-identity-only charging bit for bit.
    runtime_view: Option<ProcessViewId>,
    /// Applies the sweep's mislabelled-tail bar (at least two validated
    /// prefix entries); exact-address callers pass `false` for the
    /// provider-provenanced accept.
    strict_tail: bool,
}

fn decode_candidate(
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

/// Every 8-byte-aligned candidate in one snapshot, longest match kept on overlap.
/// The second return carries the one bounded exhaustion reason, if decoding stopped.
#[cfg(test)]
fn detect_tables(
    snapshot: &[u8],
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> (Vec<ScannedTable>, Vec<String>) {
    detect_tables_for_layout(LinuxLayout::Lp64, snapshot, base_address, maps, budget)
}

#[cfg(test)]
fn detect_tables_for_layout(
    layout: LinuxLayout,
    snapshot: &[u8],
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> (Vec<ScannedTable>, Vec<String>) {
    detect_tables_with_clock(
        layout,
        snapshot,
        base_address,
        maps,
        budget,
        None,
        &[],
        crate::attach::monotonic_ns,
    )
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
fn anchor_kept_dominates(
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

/// Reconcile split-pass table decodes exactly like one roomy pass's
/// overlap elimination: exact duplicates collapse to their first
/// occurrence; validated shapes outrank export-anchored recovery;
/// within one evidence class the longest nonoverlapping match wins;
/// same-start pairs coexist (an anchored extension retains additional
/// targets alongside the stronger prefix proof). Returns the kept
/// tables in address order plus, per input position, the kept index
/// or `None` when dropped, so interfaces re-link onto the final list.
fn reconcile_resumed_tables(
    cached: Vec<ScannedTable>,
    new: Vec<ScannedTable>,
    layout: LinuxLayout,
) -> (Vec<ScannedTable>, Vec<Option<usize>>) {
    let width = layout.word_bytes();
    let extent = |table: &ScannedTable| {
        table_bytes(layout, table.decoded_slot_count()).unwrap_or(
            table
                .decoded_slot_count()
                .saturating_add(1)
                .saturating_mul(width),
        )
    };
    let total = cached.len().saturating_add(new.len());
    let mut unique: Vec<(usize, ScannedTable)> = Vec::new();
    for (position, table) in cached.into_iter().chain(new).enumerate() {
        if !unique.iter().any(|(_, kept)| kept == &table) {
            unique.push((position, table));
        }
    }
    // Roomy order: validated desc, length desc, address asc (input
    // position breaks the rest deterministically).
    unique.sort_by(|a, b| {
        let rank = |table: &ScannedTable| (table.walk != "known_prefix", extent(table));
        rank(&b.1)
            .cmp(&rank(&a.1))
            .then(a.1.address.cmp(&b.1.address))
            .then(a.0.cmp(&b.0))
    });
    let mut kept: Vec<(usize, usize, ScannedTable)> = Vec::new();
    for (position, table) in unique {
        let len = extent(&table);
        let overlaps = kept.iter().any(|(_, kept_len, kept)| {
            table.address != kept.address
                && table.address < kept.address.saturating_add(*kept_len as u64)
                && kept.address < table.address.saturating_add(len as u64)
        });
        if !overlaps {
            kept.push((position, len, table));
        }
    }
    kept.sort_by_key(|(_, _, table)| table.address);
    let mut index_map: Vec<Option<usize>> = vec![None; total];
    let mut tables = Vec::with_capacity(kept.len());
    for (kept_index, (position, _, table)) in kept.into_iter().enumerate() {
        index_map[position] = Some(kept_index);
        tables.push(table);
    }
    (tables, index_map)
}

/// Merge split-pass table decodes and re-link interfaces onto the
/// reconciled list: a dropped table's interfaces keep their triple
/// evidence with no table link.
fn merge_resumed_module_tables(
    cached_tables: Vec<ScannedTable>,
    new_tables: Vec<ScannedTable>,
    interfaces: &mut [ScannedInterface],
    layout: LinuxLayout,
) -> Vec<ScannedTable> {
    let (tables, index_map) = reconcile_resumed_tables(cached_tables, new_tables, layout);
    for interface in interfaces.iter_mut() {
        interface.table = interface
            .table
            .and_then(|index| index_map.get(index).copied().flatten());
    }
    tables
}

#[allow(clippy::too_many_arguments)]
fn detect_tables_with_clock<F: FnMut() -> Option<u64>>(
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

/// `CK_INTERFACE` triples in one snapshot that name a table this scan decoded.
/// The triple's own address is not recorded, so no `base_address` is needed here.
#[cfg(test)]
fn scan_interfaces(
    snapshot: &[u8],
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> (Vec<ScannedInterface>, Vec<String>) {
    scan_interfaces_for_layout(
        LinuxLayout::Lp64,
        snapshot,
        0,
        mem,
        tables,
        maps,
        key,
        budget,
        operation_bytes,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_interfaces_for_layout(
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
fn admit_interface_triple(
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

/// Link carried interface-triple hints against this pass's final
/// tables: each address is re-read from current memory (charged) and
/// admitted through the one shared rule, so links are proven from
/// current bytes, never replayed. Triples whose target is still
/// unknown, whose read fails transiently, or whose admission refuses
/// stay carried for a later pass; triples the fresh sweep already
/// decoded are skipped as repeats. Returns the still-unlinked
/// addresses plus whether name reads hit I/O exhaustion.
#[allow(clippy::too_many_arguments)]
fn link_carried_triples(
    layout: LinuxLayout,
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    interfaces: &mut Vec<ScannedInterface>,
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
    candidates: Vec<u64>,
    skipped: &mut Vec<Skipped>,
    module_path: &str,
) -> (Vec<u64>, bool) {
    if candidates.is_empty() {
        return (Vec::new(), false);
    }
    let width = layout.word_bytes();
    let interface = layout.interface();
    let by_address: HashMap<u64, usize> =
        tables
            .iter()
            .enumerate()
            .fold(HashMap::new(), |mut by_address, (index, table)| {
                by_address.entry(table.address).or_insert(index);
                by_address
            });
    let mut remaining = Vec::new();
    let mut rest = candidates.as_slice();
    let mut io_exhausted = false;
    while let Some((address, tail)) = rest.split_first() {
        let address = *address;
        rest = tail;
        if budget.stopped_now().is_some() {
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        if budget.spend(1).is_err() {
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        let mut raw = vec![0u8; width * 3];
        match mem.read_memory_at(&mut raw, address) {
            Ok(read) if read == raw.len() => {}
            _ => {
                // Unproven bytes are not a failed triple: retry next pass.
                remaining.push(address);
                continue;
            }
        }
        let word_at = |byte_offset: usize| read_word_le(&raw, layout, byte_offset).ok();
        let (Some(name_ptr), Some(table_ptr), Some(flags)) = (
            word_at(interface.name_offset),
            word_at(interface.function_list_offset),
            word_at(interface.flags_offset),
        ) else {
            remaining.push(address);
            continue;
        };
        let Some(table) = by_address.get(&table_ptr).copied() else {
            remaining.push(address);
            continue;
        };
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
        for reason in reasons {
            skipped.push(scan_skip(module_path, reason));
        }
        if triple_io {
            skipped.push(scan_skip(
                module_path,
                budget
                    .take_scan_stop_reason()
                    .unwrap_or(IO_CEILING_REASON)
                    .into(),
            ));
            io_exhausted = true;
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        match admitted {
            Some(row) if !interfaces.iter().any(|known| same_interface(known, &row)) => {
                interfaces.push(row);
            }
            Some(_) => {}
            None => {
                debug_assert!(triple_refused, "unadmitted triples always refuse");
                remaining.push(address);
            }
        }
    }
    (remaining, io_exhausted)
}

#[allow(clippy::too_many_arguments)]
fn scan_interfaces_with_clock<F: FnMut() -> Option<u64>>(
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
fn read_name(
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

/// Cause recorded when a mapping read returns zero bytes. Against a live
/// pin this is a short file-backed read; against a dead pin the snapshot
/// loop below renames it to [`ZERO_READ_EXIT_CAUSE`] — a zero-length read
/// from `/proc/<pid>/mem` proves the target's mm is gone (an unmapped VMA
/// in a live process fails with EIO instead).
const ZERO_READ_CAUSE: &str = "the read returned no bytes";
/// Exact cause for a zero-length mapping read against a dead pin: the
/// target exited mid-snapshot, so the mapping vanished with its process.
/// Keeps the `partial snapshot` prefix (and its byte counts) so the gap
/// still truncates the scan it came from.
const ZERO_READ_EXIT_CAUSE: &str = "the process exited during the snapshot";

/// True when `/proc/<pid>/maps` reads empty right now, or the pid is
/// gone: the TGID's mm reads gone. For a single-threaded target that means
/// the scanned generation exited or is past running user code — but only
/// for that task. A zombie-leader group with live members always shows
/// empty TGID maps while alive, and a leader running `exit_mm` empties
/// its TGID maps while members keep the mm, so an empty re-read alone
/// never proves a whole-group exit: callers must pair it with the
/// final-exit proof (see [`zero_read_names_exit`]). A reused pid reads
/// its new occupant's nonempty maps here. Any other read failure keeps
/// the established wording. Reads the live file directly, like
/// `still_the_same`: scripted maps would defeat the purpose — the
/// question is whether the mm is gone NOW.
fn target_maps_now_empty(pid: u32) -> bool {
    use std::io::Read as _;
    let mut maps = match std::fs::File::open(format!("/proc/{pid}/maps")) {
        Ok(maps) => maps,
        Err(error) => return error.kind() == std::io::ErrorKind::NotFound,
    };
    let mut first = [0u8; 1];
    matches!(maps.read(&mut first), Ok(0))
}

/// Whether a zero-length mapping read names the exit exactly, against
/// the live maps re-read and a fresh exit-proof budget. A proven exit
/// names without touching the maps at all.
fn zero_read_names_exit(view: &ProcessView) -> bool {
    zero_read_names_exit_with(
        view,
        || target_maps_now_empty(view.pid()),
        &mut LeaderExitReadBudget::for_final_exit_proof(),
    )
}

/// Test seam for [`zero_read_names_exit`]: the rename decision with the
/// maps re-read (lazy, so a proven exit never touches `/proc` maps)
/// and the exit-proof budget supplied by the caller. Production passes
/// the live re-read and a fresh proof budget.
///
/// Whether a zero-length mapping read names the exit exactly: the whole
/// group provably exited
/// ([`crate::process::whole_group_proven_exited`]), or a live re-read
/// shows the mm gone while the leader and every member are past user
/// mode. A transient stat failure or missing start time proves nothing
/// — a live, mapped process keeps the established wording. A
/// zombie-leader group with live members always shows empty TGID maps
/// while alive, and a leader running `exit_mm` empties its TGID maps
/// while members keep the mm, so an empty TGID re-read alone never
/// names the exit: a start-time fallback pin (no member authority), a
/// live member, and an exhausted proof budget all keep the read
/// wording. A pid reused by a live process is not an exit either. The
/// single-threaded exit window — mm released before the pin settles —
/// still names its exit through the final-exit proof.
fn zero_read_names_exit_with(
    view: &ProcessView,
    maps_now_empty: impl FnOnce() -> bool,
    work: &mut LeaderExitReadBudget,
) -> bool {
    if crate::process::whole_group_proven_exited(view) {
        return true;
    }
    // The second walk runs only for a zero-byte read against empty maps
    // with no proven exit yet — rare — and reuses the caller's budget so
    // an exhausted proof keeps the read wording.
    maps_now_empty() && view.final_exit_in_progress_within(work)
}

/// `entry.start..entry.end` from the target, in ≤1 MiB chunks. A partial read simply
/// advances and retries; only a failed or zero-length read ends the mapping, keeping
/// what was read so far. The second return says why it stopped short — everything past
/// that point went unscanned, and the caller must record that rather than imply it was
/// examined and found empty. Test-only: production always reads through
/// [`read_mapping_from`], even from offset zero.
#[cfg(test)]
fn read_mapping(
    mem: &impl ScanMemory,
    entry: &MapEntry,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> (Vec<u8>, Option<String>, bool) {
    read_mapping_from(mem, entry, 0, budget, operation_bytes)
}

/// `entry.start + start_offset..entry.end` from the target: a resumed
/// pass continues the mapping from its byte frontier instead of
/// re-acquiring bytes it already swept, so a mapping larger than one
/// pass's per-object leg still converges. Byte counts in the short
/// reason stay mapping-relative, so the gap names the whole unexamined
/// tail exactly like a from-zero read.
fn read_mapping_from(
    mem: &impl ScanMemory,
    entry: &MapEntry,
    start_offset: usize,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> (Vec<u8>, Option<String>, bool) {
    let Some(mapping_len) = entry.end.checked_sub(entry.start).map(|len| len as usize) else {
        return (Vec::new(), None, false);
    };
    let start_offset = start_offset.min(mapping_len);
    let len = mapping_len - start_offset;
    let mut bytes = Vec::with_capacity(len.min(READ_CHUNK));
    let mut done = 0usize;
    let mut short = None;
    let mut exhausted = false;
    while done < len {
        if budget.check_deadline_now().is_some() {
            short = budget.take_scan_stop_reason().map(str::to_owned);
            exhausted = true;
            break;
        }
        let requested = READ_CHUNK.min(len - done);
        let want = budget.allowed_io(*operation_bytes, requested);
        if want == 0 {
            short = Some(budget.io_shortfall_reason(*operation_bytes).to_string());
            exhausted = true;
            break;
        }
        let Some(at) = entry
            .start
            .checked_add(start_offset as u64)
            .and_then(|base| base.checked_add(done as u64))
        else {
            short = Some("address arithmetic overflowed".to_string());
            break;
        };
        bytes.resize(done + want, 0);
        match mem.read_memory_at(&mut bytes[done..], at) {
            Ok(0) => {
                bytes.truncate(done);
                // Addresses stay out of the reason: it is published in the capture
                // document, which does not carry a target's runtime layout. The
                // byte counts say exactly how much of the mapping went unexamined.
                short = Some(ZERO_READ_CAUSE.to_string());
                break;
            }
            Err(error) => {
                bytes.truncate(done);
                short = Some(format!("the read failed: {error}"));
                break;
            }
            Ok(read) => {
                bytes.truncate(done + read);
                // Window-only debit: snapshot bytes bound the per-pass I/O
                // window, never the progress budget. Charging re-reads as
                // collection work would let the redo exceed the allowance
                // and stall every pass before any decode; decode words
                // (charged through `spend`) are the progress the per-pass
                // work budget bounds. No-op for DetailedLegacy budgets
                // (no collection leg); the I/O and per-operation legs
                // above still fence every read.
                budget.record_window_io(read);
                *operation_bytes = (*operation_bytes).saturating_add(read as u64);
                done += read;
            }
        }
    }
    let short = short.map(|cause| {
        if exhausted {
            cause
        } else {
            format!(
                "partial snapshot of one data mapping: read {} of {mapping_len} bytes: {cause}",
                start_offset.saturating_add(done),
            )
        }
    });
    (bytes, short, exhausted)
}

/// One acquired data snapshot: the mapping bytes read this pass, the
/// address they were read from, whether the read stopped short of the
/// mapping end (a truncation the sweeps must not call finished), and
/// the mapping-relative byte offset the read started at (a resumed pass
/// continues from its byte frontier minus the candidate overlap instead
/// of re-acquiring swept bytes).
struct DataSnapshot {
    index: usize,
    base: u64,
    bytes: Vec<u8>,
    truncated: bool,
    read_start: usize,
}

/// Whether an unfinished snapshot defers the rest of the module to
/// the next pass: resumed passes break (the held frontier retries
/// with fresh budget and admission), while single-shot passes keep
/// the historical traversal and sweep on.
fn snapshot_defers_to_next_pass(finished: bool, budget: &CaptureWorkBudget) -> bool {
    !finished && budget.resume_armed()
}

/// File-backed mappings grouped by object, keeping groups that carry code.
pub(crate) fn candidate_groups(maps: &[MapEntry]) -> BTreeMap<ObjectKey, Vec<&MapEntry>> {
    let mut groups: BTreeMap<ObjectKey, Vec<&MapEntry>> = BTreeMap::new();
    for entry in maps.iter().filter(|entry| entry.inode != 0) {
        groups.entry(ObjectKey::of(entry)).or_default().push(entry);
    }
    groups.retain(|_, group| group.iter().any(|entry| entry.permissions[2] == b'x'));
    groups
}

/// A mapping that can carry a PKCS#11 provider: a mapped file whose path
/// names a shared object. Pure so phase-1 selection can group pids without
/// decoding anything. Note the deliberate gap against [`candidate_groups`]:
/// a data-only `.so` mapping is a shape member here but offers no group
/// there, so a scan of a data-only representative proves nothing — shape
/// coverage must withhold, never assume, such members.
pub(crate) fn is_provider_mapping(entry: &MapEntry) -> bool {
    entry.inode != 0
        && entry
            .raw_path
            .as_ref()
            .is_some_and(|path| path.windows(3).any(|window| window == b".so"))
}

/// Duplicate executable file-offset coverage within one candidate
/// group (F7b): two executable mappings covering a shared file
/// offset at different addresses. One loader load maps each segment
/// once, so a duplicate evidences a second load of the same file in
/// this process — notably a `dlmopen` private-namespace
/// double-load, whose objects own distinct PKCS#11 session
/// namespaces under one file identity. uprobes attach by (path,
/// file offset), so calls from the two instances are
/// unattributable; the registry fails such edges closed (unknown
/// semantics + a named gap) rather than joining them. Data-only
/// duplicates are not evidence (no call surface attaches there),
/// and neither are disjoint ranges; same-address pairs are the one
/// mapping, never a duplicate.
pub(crate) fn duplicate_exec_coverage(group: &[&MapEntry]) -> bool {
    duplicate_exec_load_count(group) >= 2
}

/// How many same-file loads `group` evidences: the maximum number of
/// executable mappings at distinct addresses covering one shared file
/// offset. One load maps each offset once; a `dlmopen`
/// private-namespace second load maps the same executable file range
/// at a second address, a third load at a third address, and so on.
/// Data-only duplicates are not evidence (no call surface attaches
/// there), disjoint ranges never share an offset, and same-address
/// pairs are the one mapping, never a duplicate. At least 1: a module
/// row evidences one load.
pub(crate) fn duplicate_exec_load_count(group: &[&MapEntry]) -> u32 {
    let exec: Vec<&&MapEntry> = group
        .iter()
        .filter(|entry| entry.permissions[2] == b'x')
        .collect();
    let mut loads = 1u32;
    for probe in &exec {
        let mut addresses: Vec<u64> = Vec::new();
        for other in &exec {
            let other_len = other.end.saturating_sub(other.start);
            let other_end = other.file_offset.saturating_add(other_len);
            if other.file_offset <= probe.file_offset
                && probe.file_offset < other_end
                && !addresses.contains(&other.start)
            {
                addresses.push(other.start);
            }
        }
        loads = loads.max(addresses.len() as u32);
    }
    loads
}

/// One foreign-root open failure held for its own per-object gap record.
struct ForeignOpenFailure {
    subject: String,
    reason: String,
    root: String,
}

/// Per-object gaps for foreign-root open failures: JSON and `-v`
/// keep every object (the fold belongs to concise rendering only, grouped
/// per distinct reason there). Only a retained-root open failure gains the
/// target-root suffix that names the foreign root; any other refusal keeps
/// its exact wording and its own record.
fn foreign_root_skips(failures: Vec<ForeignOpenFailure>) -> Vec<Skipped> {
    failures
        .into_iter()
        .map(|failure| {
            // The suffix rule lives on the error type, shared with the
            // pin path; the errno plays no part in the wording.
            let reason = MappedOpenError {
                reason: failure.reason,
                foreign_target_root: Some(failure.root),
                errno: None,
            }
            .gap_reason();
            Skipped {
                subject: failure.subject,
                reason,
            }
        })
        .collect()
}

/// One mapped object the scan opened: the file, plus whether the
/// mount-table guard below has nothing left to prove. Only the
/// `map_files` route can exempt, and only once its like-for-like proof
/// passed while the target mount table reads kernel-empty (a sandboxed
/// target whose dangling root breaks table rendering, so resolution is
/// impossible rather than failed): the VMA proof already bound this fd
/// to the mapping, and `mapped_file_guard` plus the maps bracket still
/// run. Every root open carries `false`.
struct OpenedMappedObject {
    file: File,
    guard_exempt: bool,
}

/// Whether a target-root open failure retries through the VMA's own
/// `map_files` link: an unreachable root (`ESRCH` under a live
/// generation pin — a sandboxed process jailed in a dead helper's
/// `/proc/<pid>/fdinfo`, not an exit), or a file the retained root
/// cannot see (`ENOENT` under a foreign root — a chrooted daemon whose
/// foreign mount namespace correctly refuses the host fallback, not an
/// exit either). `ENOENT` under the observer's own root is a genuinely
/// missing file and never retries. In a same-namespace chroot the host
/// fallback runs first; when it fails the target errno is preserved, so
/// `map_files` attempts second and the gap stacks both annotations.
fn map_files_fallback_triggered(failure: &MappedOpenError) -> bool {
    failure.errno == Some(libc::ESRCH)
        || (failure.errno == Some(libc::ENOENT) && failure.foreign_target_root.is_some())
}

/// How the `map_files` open-and-prove core failed, before the caller
/// maps it to its own gap vocabulary: an attempt that never produced
/// a provable file (the open, the metadata, or either identity
/// unreadable) keeps the caller's own failure record, while a served
/// file refused on its own evidence (non-regular, over the shared
/// size cap, or a proven stranger) refuses with its own reason. The
/// `Unproven` detail is the `(map_files fallback: …)` text.
enum MapFilesRefusal {
    Unproven(String),
    Refused(String),
}

/// Open the group's first VMA range through
/// `/proc/<pid>/map_files/<start>-<end>` and prove the served fd
/// like-for-like (its self-mapped `vm_file` against the range's
/// `map_files` stat — kernel identities on both sides, never `fstat`
/// vs maps). Shared by the unreachable-root fallback below and the
/// replaced-file join in the scan loop, so both prove the same way.
#[allow(clippy::too_many_arguments)]
fn map_files_open_proven(
    io: &mut impl ScanIo,
    view: &ProcessView,
    key: ObjectKey,
    group: &[&MapEntry],
    budget: &mut CaptureWorkBudget,
    mounts: &mut crate::process::MountTableCache,
) -> Result<OpenedMappedObject, MapFilesRefusal> {
    let Some(first) = group.first() else {
        return Err(MapFilesRefusal::Unproven(
            "the group has no VMA range to open".into(),
        ));
    };
    let (start, end) = (first.start, first.end);
    let file = match io.open_map_files(view, start, end, budget) {
        Ok(file) => file,
        Err(error) => {
            return Err(MapFilesRefusal::Unproven(error.to_string()));
        }
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            return Err(MapFilesRefusal::Unproven(error.to_string()));
        }
    };
    if !metadata.is_file() {
        return Err(MapFilesRefusal::Refused(format!(
            "map_files range {start:x}-{end:x} is not a regular file; refused"
        )));
    }
    // v0.8.0: the served file joins at any size, like a root-opened
    // one; downstream reads stream or map under time/progress budgets.
    // The like-for-like proof, read fresh on both sides: the served
    // fd's self-mapped `vm_file` against this range's `map_files`
    // stat. Only a proven same file joins; anything else keeps a
    // named gap, never an examination.
    let held = budget
        .retained_mapped_identity(&file)
        .or_else(|| io.held_identity(&file))
        .map(|held| held.identity);
    let ranged = io.range_identity(view, start, end, budget);
    match (held, ranged) {
        (Some(held), Ok(Ok(ranged))) if held == ranged => {
            // The mount-table guard below resolves through the target's
            // mount table; a sandboxed target's table reads kernel-empty
            // (its dangling root breaks path rendering), so resolution
            // is impossible rather than failed. Exempt only then: the
            // proof above already bound this fd to the VMA. An unreadable
            // table, or a table that reads anything at all, keeps the
            // guard — a failed resolution there still refuses.
            let mountinfo_empty = io.target_mountinfo_is_empty(view, mounts, budget);
            if mountinfo_empty {
                // The exemption skips the mount-table guard — the only
                // fd-key-vs-maps-key check — so bind the proven file to
                // the maps key here instead: re-stat the served fd and
                // compare what the kernel renders for it against the maps
                // key (never raw fstat vs maps: a btrfs subvolume file
                // stats its anonymous device while maps renders the
                // filesystem device). A VMA that raced between the maps
                // read and the proof — the proof bound the current file
                // while the record keeps the stale key — refuses by name
                // instead of examining under the wrong key.
                let fd_key = match io.restated_fd_key(&file) {
                    Ok(fd_key) => fd_key,
                    Err(error) => {
                        return Err(MapFilesRefusal::Unproven(format!(
                            "the proven file could not be re-stated for the maps-key check: {error}"
                        )));
                    }
                };
                if let Err(reason) = check_unresolved_key(&file, fd_key, key, budget) {
                    return Err(MapFilesRefusal::Refused(reason));
                }
            }
            Ok(OpenedMappedObject {
                file,
                guard_exempt: mountinfo_empty,
            })
        }
        (Some(held), Ok(Ok(ranged))) => Err(MapFilesRefusal::Refused(format!(
            "map_files range {start:x}-{end:x} is another file (st_dev {} st_ino {}) than the \
             opened VMA file (st_dev {} st_ino {}): maps key {}:{} inode {} was refused \
             without a proven file",
            ranged.dev,
            ranged.ino,
            held.dev,
            held.ino,
            key.device.major,
            key.device.minor,
            key.inode
        ))),
        (None, _) => Err(MapFilesRefusal::Unproven(
            "the opened file has no readable vm_file identity".into(),
        )),
        (Some(_), Err(reason)) => Err(MapFilesRefusal::Unproven(format!(
            "VMA identity unreadable: {reason}"
        ))),
        (Some(_), Ok(Err(error))) => Err(MapFilesRefusal::Unproven(format!(
            "VMA identity unreadable: {error}"
        ))),
    }
}

/// Open a mapped object whose target-root open failed only because the
/// root cannot serve it (see [`map_files_fallback_triggered`]): read
/// the VMA's own file through `/proc/<pid>/map_files/<start>-<end>`
/// instead, and prove it like-for-like (the served fd's self-mapped
/// `vm_file` against the range's `map_files` stat — kernel identities on
/// both sides, never `fstat` vs maps). The served file then runs the
/// ordinary opened-file and `mapped_file_guard` checks, so a same-key
/// different file still refuses — except the mount-table guard, which is
/// exempted only once the proof passed under a kernel-empty mount table.
///
/// Only a triggered failure retries, and only once. Every fallback
/// outcome is recorded: a served file joins the ordinary scan body,
/// while a failed or unproven attempt keeps the original failure
/// counted and named, with the attempt beside it in the established
/// `(host-root fallback: …)` style. Only a proven different file
/// refuses with its own reason.
#[allow(clippy::too_many_arguments)]
fn open_object_with_map_files_fallback(
    io: &mut impl ScanIo,
    view: &ProcessView,
    failure: MappedOpenError,
    key: ObjectKey,
    group: &[&MapEntry],
    budget: &mut CaptureWorkBudget,
    mounts: &mut crate::process::MountTableCache,
) -> Result<OpenedMappedObject, MappedOpenError> {
    if !map_files_fallback_triggered(&failure) {
        return Err(failure);
    }
    if group.is_empty() {
        return Err(failure);
    }
    match map_files_open_proven(io, view, key, group, budget, mounts) {
        Ok(opened) => Ok(opened),
        Err(MapFilesRefusal::Unproven(detail)) => Err(MappedOpenError {
            reason: format!("{} (map_files fallback: {detail})", failure.reason),
            foreign_target_root: failure.foreign_target_root,
            errno: failure.errno,
        }),
        Err(MapFilesRefusal::Refused(reason)) => Err(MappedOpenError {
            reason,
            foreign_target_root: None,
            errno: None,
        }),
    }
}

/// `(inode, size)` for a `--module` hint, read through the *observer's* filesystem view.
/// `None` whenever the hint names a path that does not exist here — which is the normal
/// case for a containerized target, whose module lives only under `/proc/<pid>/root`.
fn hint_identity(hint: &Path) -> Option<(u64, u64)> {
    let metadata = open_object(hint).ok()?.metadata().ok()?;
    Some((metadata.ino(), metadata.len()))
}

/// How a `--module` hint matched a mapped object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HintMatch {
    /// The target's rendered pathname equals the hint verbatim.
    Path,
    /// The hint's own inode number equals the mapped object's.
    Inode,
}

/// Physical identity read from an already-open object. Unlike the device rendered in
/// `/proc/<pid>/maps`, two `st_dev` values read by this observer are comparable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OpenedHintIdentity {
    device: u64,
    inode: u64,
    size: u64,
}

fn opened_hint_identity(file: &File) -> Result<OpenedHintIdentity, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat opened module object: {error}"))?;
    Ok(OpenedHintIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        size: metadata.len(),
    })
}

fn opened_hint_identity_gate(
    hint: OpenedHintIdentity,
    actual: OpenedHintIdentity,
) -> Result<(), String> {
    if (hint.device, hint.inode) == (actual.device, actual.inode) {
        return Ok(());
    }
    Err(format!(
        "opened --module hint physical identity device {} inode {} ({} bytes) does not \
         match opened target device {} inode {} ({} bytes); refusing an inode alias \
         that may name another filesystem",
        hint.device, hint.inode, hint.size, actual.device, actual.inode, actual.size,
    ))
}

/// Whether a hint match may be attributed to the object that was just opened.
///
/// Exact path equality is evaluated in the target's view and remains sufficient even
/// when the observer cannot open that path. An inode-only candidate is weaker: reopen
/// the observer hint while the target descriptor is retained, then compare the two
/// observer `fstat` identities. Only one extra descriptor is live at a time, regardless
/// of the number of hints.
fn hint_gate(kind: HintMatch, hint: &Path, actual: &File) -> Result<(), String> {
    if kind == HintMatch::Path {
        return Ok(());
    }
    let hint_file = open_object(hint).map_err(|error| {
        format!(
            "cannot open --module hint {} to corroborate an inode alias: {error}",
            hint.display()
        )
    })?;
    opened_hint_identity_gate(
        opened_hint_identity(&hint_file)?,
        opened_hint_identity(actual)?,
    )
}

/// The first `--module` hint the narrowing attributes this opened object
/// to: the first matched hint its alias gate accepts, in hint order. The
/// planner reads it as the operator-named signal, so naming follows the
/// narrowing exactly — a verbatim path match names without consulting
/// observer identity (the container case), an inode match only once the
/// opened files confirm the alias, and a bare name never (it never narrows
/// in). The second element carries the last gate refusal seen, as the
/// narrowing reported it.
fn first_attributable_hint(
    matched: &[(usize, HintMatch)],
    hints: &[PathBuf],
    actual: &File,
) -> (Option<PathBuf>, Option<String>) {
    let mut named = None;
    let mut refusal = None;
    for (index, kind) in matched {
        match hint_gate(*kind, &hints[*index], actual) {
            Ok(()) => {
                named = Some(hints[*index].clone());
                break;
            }
            Err(reason) => {
                refusal = Some(reason);
            }
        }
    }
    (named, refusal)
}

/// `--exclude-module` path inputs resolved to file identity: the operator
/// input plus the device and inode it resolved to.
pub(crate) type ExcludePaths = Vec<(PathBuf, u64, u64)>;
/// `--exclude-module` bare-name inputs: the operator input plus its match
/// bytes (basename or ELF soname).
pub(crate) type ExcludeNames = Vec<(PathBuf, Vec<u8>)>;

/// Which `--exclude-module` input matches this opened mapped file, if any.
/// Exact-file paths match by fstat identity (both sides opened files, never
/// maps vs fstat, so a different file at the same path in another mount
/// namespace is NOT excluded); bare names match by basename or ELF soname
/// read from this handle. Returns the matching input for the report.
pub(crate) fn exclude_match(
    path: &str,
    file: &File,
    exclude_paths: &ExcludePaths,
    exclude_names: &ExcludeNames,
) -> Option<PathBuf> {
    if let Ok(metadata) = file.metadata() {
        let identity = (metadata.dev(), metadata.ino());
        if let Some((input, _, _)) = exclude_paths
            .iter()
            .find(|(_, dev, ino)| (*dev, *ino) == identity)
        {
            return Some(input.clone());
        }
    }
    if exclude_names.is_empty() {
        return None;
    }
    if let Some(base) = Path::new(path).file_name()
        && let Some((input, _)) = exclude_names
            .iter()
            .find(|(_, name)| *name == base.as_bytes())
    {
        return Some(input.clone());
    }
    // Soname from the pinned handle only (allowlist-v3 Row B pattern: exact
    // equality against pinned-file metadata, discarded after classification,
    // never published).
    let mut charge = 0u64;
    if let Ok(parsed) = read_elf_needed(file, &mut charge, 0)
        && let Some(soname) = parsed.soname
        && let Some((input, _)) = exclude_names.iter().find(|(_, name)| *name == soname)
    {
        return Some(input.clone());
    }
    None
}

/// PA-5 I3: which `--exclude-module` input conflicts with this startup
/// `--prearm-module` or manifest-attested path, if any. Opens the file and
/// reuses [`exclude_match`] (identity, resolved basename, soname), so a
/// pre-armed provider matching an exclusion is refused at startup (exit 2),
/// never silently coexisting with it. Unopenable paths yield no conflict
/// here; discovery reports them precisely.
pub(crate) fn startup_exclude_conflict(
    include: &std::path::Path,
    excludes: &[PathBuf],
) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    if excludes.is_empty() {
        return None;
    }
    let file = std::fs::File::open(include).ok()?;
    let exclude_paths: ExcludePaths = excludes
        .iter()
        .filter(|e| e.as_os_str().as_bytes().contains(&b'/'))
        .filter_map(|e| {
            std::fs::metadata(e)
                .ok()
                .map(|m| (e.clone(), m.dev(), m.ino()))
        })
        .collect();
    let exclude_names: ExcludeNames = excludes
        .iter()
        .filter(|e| !e.as_os_str().as_bytes().contains(&b'/'))
        .map(|e| (e.clone(), e.as_os_str().as_bytes().to_vec()))
        .collect();
    // Resolved basename: follow symlinks so a prearm via `p11-kit-proxy.so`
    // (a symlink to `libp11-kit.so.0.4.8`) matches by its real name or soname.
    let resolved = std::fs::canonicalize(include).unwrap_or_else(|_| include.to_path_buf());
    let path_str = resolved.to_str()?;
    exclude_match(path_str, &file, &exclude_paths, &exclude_names)
}

/// Why `/proc/<pid>/mem` could not be opened, and whether that is a published
/// discovery loss. `ESRCH` is proof the process ended — the ordinary end of a
/// process, dropped silently like a pid that exited before discovery (the
/// exit ledger counts the generation), and nothing a capture that keeps
/// running can still read. It would otherwise publish one undeduplicable
/// record per finished subprocess, the pid in both the subject and the message,
/// on every `--cgroup` capture of a workload that forks per unit of work. Every
/// refusal — ptrace, Yama, anything unreadable — is a real loss and stays loud.
fn opened_file_identity_guard(
    view: &ProcessView,
    file: &File,
    expected: ObjectKey,
    mounts: &mut crate::process::MountTableCache,
    budget: &mut CaptureWorkBudget,
) -> Result<(), String> {
    match crate::discovery::identity::retained_object_key_cached(view, file, mounts, budget) {
        Ok(actual) => check_opened_key(file, actual, expected, budget),
        // Mount resolution is impossible, not failed: an observer-opened
        // `map_files` join under a foreign, root-filtered mount table (a
        // chrooted daemon) names a mount neither table lists. The
        // like-for-like proof already bound this fd to the VMA; compare
        // what the kernel renders for this exact fd against the maps key
        // instead — a stranger still refuses. (Target-root opens always
        // resolve above; only a join reaches this arm.)
        Err(error) if p11scope_manifest::identity::is_missing_mount_id_error(&error) => {
            let metadata = file.metadata().map_err(|error| error.to_string())?;
            let fd_key = ObjectKey {
                device: Device {
                    major: u64::from(libc::major(metadata.dev())),
                    minor: u64::from(libc::minor(metadata.dev())),
                },
                inode: metadata.ino(),
            };
            check_unresolved_key(file, fd_key, expected, budget)
        }
        Err(error) => Err(error),
    }
}

/// The shared accept/refuse comparison for one opened fd against its maps
/// key: equal keys accept; a split identity accepts only when the kernel
/// renders this exact fd at the maps key.
fn check_opened_key(
    file: &File,
    actual: ObjectKey,
    expected: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Result<(), String> {
    // On pre-6.8 kernels an overlayfs fd and its mappings legitimately carry
    // different keys (overlay vs backing device); the self-mapping probe
    // asks the kernel how it renders this exact fd before refusing.
    if crate::discovery::identity::opened_file_matches_maps(
        file,
        actual,
        expected,
        budget,
        &crate::discovery::identity::KernelSelfMappingProbe,
    ) {
        return Ok(());
    }
    Err(opened_key_mismatch(actual, expected))
}

/// The resolution-impossible comparison: the fd's own key against the
/// maps key, with the kernel's rendering deciding splits on any
/// filesystem (see `unresolved_fd_matches_maps`). Same refusal wording
/// as [`check_opened_key`].
fn check_unresolved_key(
    file: &File,
    actual: ObjectKey,
    expected: ObjectKey,
    budget: &mut CaptureWorkBudget,
) -> Result<(), String> {
    if crate::discovery::identity::unresolved_fd_matches_maps(file, actual, expected, budget) {
        return Ok(());
    }
    Err(opened_key_mismatch(actual, expected))
}

fn opened_key_mismatch(actual: ObjectKey, expected: ObjectKey) -> String {
    format!(
        "opened object identity {}:{} inode {} does not match mapped object {}:{} inode {}",
        actual.device.major,
        actual.device.minor,
        actual.inode,
        expected.device.major,
        expected.device.minor,
        expected.inode
    )
}

/// What one range's `map_files` identity proves against the held
/// file: the per-range verdict shared by the scan-side
/// [`mapped_file_guard`] and the pin-side `map_files` fallback, so the
/// two can never diverge again on witness, stranger or
/// best-effort-skip handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RangeProofVerdict {
    /// The range is the held file and needs no witness.
    Proven,
    /// An equal caller range that still needs the original-file
    /// witness before it may join.
    NeedsWitness,
    /// The range is proven another file.
    Stranger(FileIdentity),
    /// The range identity was unreadable (or the capability lacking):
    /// best effort keeps the path open and key match as the proof.
    Skipped,
}

/// One range's verdict against the held file: equality proves, a
/// proven different file is a stranger, and an unreadable range — or
/// a refused capability, named once before the proof falls back to
/// mountinfo — skips best-effort. An equal caller range on overlayfs
/// (or an unproven filesystem) still needs the original-file witness,
/// since equality alone cannot tell a stale lower mapping from the
/// fresh upper file.
pub(crate) fn range_proof_verdict(
    held: &MappedFile,
    entry: &MapEntry,
    mapped: &std::io::Result<FileIdentity>,
) -> RangeProofVerdict {
    match mapped {
        Ok(identity) if *identity == held.identity => {
            if is_caller_range(entry) && original_file_witness_required(held, identity) {
                RangeProofVerdict::NeedsWitness
            } else {
                RangeProofVerdict::Proven
            }
        }
        Ok(identity) => RangeProofVerdict::Stranger(*identity),
        Err(error) if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => {
            crate::caps::note_lacking(&crate::caps::MAP_FILES_BITS);
            RangeProofVerdict::Skipped
        }
        Err(_) => RangeProofVerdict::Skipped,
    }
}

/// Physical proof that the opened path is the mapped file. A maps key is
/// not one file — on btrfs every subvolume renders the filesystem-wide
/// device while inode numbers repeat across subvolumes — so
/// `opened_file_identity_guard` cannot tell the opened path from another
/// file with the same key. When `map_files` can be followed (`CAP_SYS_ADMIN`
/// or `CAP_CHECKPOINT_RESTORE`), every mapped range's `vm_file` must equal
/// the opened fd's own self-mapped `vm_file` — like for like, never
/// `fstat` (see `identity::FileIdentity`: pre-6.8 overlayfs maps the
/// backing file). Best effort by design: without the privilege, or for a
/// range unmapped since, the path open and key match stay the proof,
/// exactly as before; only a proven different file refuses.
///
/// A caller range the equality cannot prove — held file on overlayfs (or
/// an unproven filesystem) at the same key, where a copy-up keeps the
/// stale lower mapping at the fresh upper `(dev, ino)` — marks the join
/// unproven instead of spending the witness here: the query runs once
/// per file at the provider branch (`witness_join`), over the group's
/// first witness-requiring range, and only for files that prove to be
/// providers. Anything but a same-file verdict then refuses with the
/// `original_file_unproven` gap, never a join.
pub(crate) fn mapped_file_guard(
    io: &mut impl ScanIo,
    view: &ProcessView,
    held: Option<MappedFile>,
    key: ObjectKey,
    group: &[&MapEntry],
    budget: &mut CaptureWorkBudget,
) -> Result<GuardOutcome, String> {
    let Some(held) = held else {
        return Ok(GuardOutcome::Proven);
    };
    let expected = held.identity;
    let mut unproven: Option<(u64, u64)> = None;
    // One batched read for the group: production holds a single
    // filesystem proof across it instead of re-proving the view
    // (namespace stat + exit poll, twice) around every range — on a
    // busy host that per-range proof, not the range stat itself,
    // dominates deep-scan time. The verdicts below are unchanged.
    let ranges: Vec<(u64, u64)> = group.iter().map(|entry| (entry.start, entry.end)).collect();
    let identities = io.range_identities(view, &ranges, budget)?;
    // A short batch refuses the group: joining fewer ranges than
    // the group holds would skip proof, and every implementation
    // returns one verdict per range.
    if identities.len() != ranges.len() {
        return Err(format!(
            "range identity batch returned {} verdicts for {} ranges",
            identities.len(),
            ranges.len()
        ));
    }
    for (entry, mapped) in group.iter().zip(identities) {
        match range_proof_verdict(&held, entry, &mapped) {
            RangeProofVerdict::Proven | RangeProofVerdict::Skipped => {}
            RangeProofVerdict::NeedsWitness => {
                if unproven.is_none() {
                    unproven = Some((entry.start, entry.end));
                }
            }
            RangeProofVerdict::Stranger(identity) => {
                return Err(format!(
                    "mapped range {:x}-{:x} is another file (st_dev {} st_ino {}) than the opened \
                     object (st_dev {} st_ino {}): maps key {}:{} inode {} names more than one file",
                    entry.start,
                    entry.end,
                    identity.dev,
                    identity.ino,
                    expected.dev,
                    expected.ino,
                    key.device.major,
                    key.device.minor,
                    key.inode
                ));
            }
        }
    }
    Ok(match unproven {
        Some(range) => GuardOutcome::UnprovenOverlay { range },
        None => GuardOutcome::Proven,
    })
}

/// What `mapped_file_guard` established for one candidate file: either
/// the legacy equality proved the join, or an overlay (or unproven
/// filesystem) caller range matched by `(dev, ino)` and still needs the
/// kernel witness before a provider row may join it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardOutcome {
    Proven,
    UnprovenOverlay { range: (u64, u64) },
}

/// One mountinfo escape group decoded, shared by the overlay layer
/// readers: spaces, tabs, newlines and backslashes in mountpoints and
/// layer paths.
fn unescape_mountinfo_field(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Covering overlay row for `merged`: the longest mountpoint prefix
/// among overlay rows, with its superblock options and the path's
/// remainder. Selected without a layer filter, so the upper and lower
/// readers always resolve the same row: a nested lower-only mount
/// inside an overlay with an upperdir answers no upper (its own row
/// names none), never the outer row's. `None` when no overlay row
/// covers the path or the remainder escapes (fail closed). A row
/// without the wanted layer yields no candidate in that reader.
fn overlay_row_for(mountinfo: &str, merged: &std::path::Path) -> Option<(String, String)> {
    let merged_str = merged.to_string_lossy();
    let mut best: Option<(usize, String, String)> = None;
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_fields: Vec<&str> = pre.split_whitespace().collect();
        let post_fields: Vec<&str> = post.split_whitespace().collect();
        let (Some(mountpoint), Some(fstype)) = (pre_fields.get(4), post_fields.first()) else {
            continue;
        };
        if *fstype != "overlay" {
            continue;
        }
        let mountpoint = unescape_mountinfo_field(mountpoint);
        let rest = match merged_str.strip_prefix(mountpoint.as_str()) {
            Some(rest) => rest,
            None => continue,
        };
        let rel = if rest.is_empty() {
            ""
        } else if let Some(rel) = rest.strip_prefix('/') {
            rel
        } else if mountpoint.ends_with('/') {
            // The root mount consumed the only separator: the rest is
            // already relative. Every other mountpoint ends mid-path
            // here, so only the root falls through.
            rest
        } else {
            continue;
        };
        if std::path::Path::new(rel)
            .components()
            .any(|component| component == std::path::Component::ParentDir)
        {
            continue;
        }
        let super_opts = post_fields.get(2).unwrap_or(&"");
        let len = mountpoint.len();
        // An over-mount at the same mountpoint appears later in
        // mountinfo and is the visible one, so equal lengths resolve to
        // the later row.
        if best
            .as_ref()
            .is_some_and(|(best_len, _, _)| *best_len > len)
        {
            continue;
        }
        best = Some((len, (*super_opts).to_string(), rel.to_string()));
    }
    best.map(|(_, opts, rel)| (opts, rel))
}

/// Lower-layer candidates for a merged path, read back from a mount
/// table: the overlay mount with the longest mountpoint prefix of the
/// path contributes its `lowerdir` stack in order, each joined with the
/// path's remainder. fsconfig rows (`lowerdir+=` per layer) contribute
/// in entry order; a row naming any `datadir` layer refuses outright,
/// as does a `lowerdir` stack with an empty element between non-empty
/// ones (the legacy data-only separator).
/// Empty when no overlay row covers the path, the row names no
/// lowerdir, or the remainder escapes (fail closed): the caller keeps
/// the named gap. Mountinfo escapes are decoded on both sides; the
/// stack splits on `:` exactly like the kernel mount parser.
///
/// The scan and the pin both compute this list — the scan to prove one
/// candidate, the pin to reopen the proven index — so both must feed it
/// the same normalized merged path and the target's mount table. A
/// non-UTF-8 table or path yields no candidates: the gap, never a join.
pub(crate) fn lower_candidates_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Vec<std::path::PathBuf> {
    lower_rooted_candidates_from_mountinfo(mountinfo, merged)
        .into_iter()
        .map(|(_, candidate)| candidate)
        .collect()
}

/// Each lower-layer candidate paired with its layer directory: the
/// same list [`lower_candidates_from_mountinfo`] returns, with the
/// root each entry was joined under. Callers that treat an entry's
/// absence as "no entry" must first require the root to stat as a
/// directory — an unstatable layer proves no absence.
pub(crate) fn lower_rooted_candidates_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
    let Some((super_opts, rel)) = overlay_row_for(mountinfo, merged) else {
        return Vec::new();
    };
    let Some(lowers) = overlay_lowerdirs(&super_opts) else {
        return Vec::new();
    };
    if lowers.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for lower in lowers {
        let root = std::path::PathBuf::from(&lower);
        let candidate = root.join(&rel);
        if !out
            .iter()
            .any(|(_, known): &(std::path::PathBuf, std::path::PathBuf)| *known == candidate)
        {
            out.push((root, candidate));
        }
    }
    out
}

/// The `upperdir` of an overlay row's super options, unescaped. `None`
/// when the row names none.
fn overlay_upperdir(super_opts: &str) -> Option<String> {
    super_opts
        .split(',')
        .find_map(|opt| opt.strip_prefix("upperdir="))
        .filter(|dir| !dir.is_empty())
        .map(unescape_mountinfo_field)
}

/// The ordered `lowerdir` stack of an overlay row's super options,
/// unescaped. `None` refuses the row outright: a `datadir` layer or
/// the legacy data-only `::` separator names a layer this reader
/// cannot resolve, so the stack would be incomplete.
fn overlay_lowerdirs(super_opts: &str) -> Option<Vec<String>> {
    let mut lowers = Vec::new();
    for opt in super_opts.split(',') {
        // A data-only lower layer this reader cannot resolve: the stack
        // would be incomplete, so the row refuses outright.
        if opt.starts_with("datadir") {
            return None;
        }
        if let Some(stack) = opt.strip_prefix("lowerdir=") {
            let layers: Vec<&str> = stack.split(':').collect();
            // The legacy data-only separator (`lowerdir=/a::/b`): the
            // kernel prints the user's colon string verbatim, and an
            // empty element between non-empty ones names a layer this
            // reader cannot resolve — the row refuses like `datadir`.
            let data_only_gap = layers.iter().enumerate().any(|(at, layer)| {
                layer.is_empty()
                    && layers[..at].iter().any(|peer| !peer.is_empty())
                    && layers[at + 1..].iter().any(|peer| !peer.is_empty())
            });
            if data_only_gap {
                return None;
            }
            lowers.extend(
                layers
                    .iter()
                    .filter(|layer| !layer.is_empty())
                    .map(|layer| unescape_mountinfo_field(layer)),
            );
        } else if let Some(dir) = opt.strip_prefix("lowerdir+=") {
            // fsconfig mounts print one lowerdir+= per layer, in kernel
            // order: each entry is one layer, never a colon stack.
            if !dir.is_empty() {
                lowers.push(unescape_mountinfo_field(dir));
            }
        }
    }
    Some(lowers)
}

/// Upper-layer candidate for a merged path, read back from a mount
/// table: the overlay mount with the longest mountpoint prefix of the
/// path contributes its `upperdir` joined with the path's remainder.
/// `None` when no overlay row covers the path, the row names no
/// upperdir, or the remainder escapes (fail closed). Shares the row
/// scan with [`lower_candidates_from_mountinfo`], so the same caller
/// rules apply: the same normalized merged path and mount table on
/// both sides of a comparison. Test-only: production reads through
/// [`upper_rooted_candidate_from_mountinfo`], and this wrapper's
/// suite pins the shared parse.
#[cfg(test)]
pub(crate) fn upper_candidate_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Option<std::path::PathBuf> {
    upper_rooted_candidate_from_mountinfo(mountinfo, merged).map(|(_, candidate)| candidate)
}

/// The upper-layer candidate paired with its layer directory: the
/// same path [`upper_candidate_from_mountinfo`] returns, with the
/// root it was joined under (see
/// [`lower_rooted_candidates_from_mountinfo`] for why the root
/// matters).
pub(crate) fn upper_rooted_candidate_from_mountinfo(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    let (super_opts, rel) = overlay_row_for(mountinfo, merged)?;
    let upper = overlay_upperdir(&super_opts)?;
    let root = std::path::PathBuf::from(&upper);
    let candidate = root.join(&rel);
    Some((root, candidate))
}

/// Prove one witness-requiring provider file with the original-file
/// witness: `None` joins, `Some` refuses with the gap reason. Runs once
/// per file at the provider branch; every range of the group shares the
/// file, so the one verdict over the first witness-requiring range
/// covers all of them. A group whose ranges straddle a copy-up (one
/// process mapping the provider both before and after) joins its stale
/// ranges with the fresh ones on a same-file verdict; per-range proving
/// would exhaust the per-scan budget on honest multi-range joins, so
/// the mixed-mapping corner stays disclosed, not proved (see the
/// overlay copy-up section in `docs/known-limitations.md`). An
/// unavailable verdict with a diagnosis refuses with the canonical
/// prefix plus the plain-words stage; without one the reason stays the
/// exact canonical string.
/// The K1 twins' harness entry: one held query plus its refusal.
/// Production joins through `witness_join_with_copyup` (which adds the
/// copy-up fallback); the twins pin the witness-level rule underneath.
#[cfg(test)]
pub(crate) fn witness_join(
    io: &mut impl ScanIo,
    view: &ProcessView,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    range: (u64, u64),
    budget: &mut CaptureWorkBudget,
) -> Option<String> {
    witness_refusal(&io.prove_original_file_diagnosed(view, file, held, key, range, budget))
}

/// What the provider-branch join proved: the group joins the held
/// (current) file, or a witness-proven pre-copy-up lower file.
#[derive(Debug)]
pub(crate) enum CopyUpJoin {
    Held,
    LowerProven(LowerProof),
}

/// A lower file the kernel witness proved for the trigger range: the
/// proven open file, its proof-time held identity (the pin's
/// scanned check must still match it), and its index in the
/// mount-table candidate list (the pin recomputes the same list and
/// reopens this index). The candidate path itself stays transient:
/// nothing persists it.
#[derive(Debug)]
pub(crate) struct LowerProof {
    pub file: File,
    pub mapped: MappedFile,
    pub candidate: u32,
}

/// The gap reason for a witness outcome, or `None` for a join. An
/// unavailable verdict with a diagnosis refuses with the canonical
/// prefix plus the plain-words stage; without one the reason stays the
/// exact canonical string.
fn witness_refusal(outcome: &WitnessOutcome) -> Option<String> {
    let canonical = outcome.verdict.gap_reason()?;
    match (&outcome.verdict, outcome.diagnosis) {
        (WitnessVerdict::Failed(WitnessFailure::Unavailable), Some(diagnosis)) => {
            Some(diagnosis.enriched_reason())
        }
        _ => Some(canonical.to_string()),
    }
}

/// One lower candidate the copy-up fallback refused: the finite
/// refusal stage. Stages, never paths or indexes: candidate paths
/// stay transient (design section 3e) and no candidate index reaches
/// output (allowlist-v3 lower row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LowerSkip {
    stage: LowerSkipStage,
}

/// Why one lower candidate did not prove: the finite vocabulary behind
/// the refusal notes. Notes name no pids, paths, indexes, addresses
/// or run detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LowerSkipStage {
    /// The candidate could not be opened in the observer namespace.
    OpenFailed,
    /// The opened candidate had no readable held identity.
    HeldIdentityUnreadable,
    /// The witness proved the trigger range is another file.
    OtherFile,
    /// The candidate query could not run, with its diagnosis, if any.
    Unavailable(Option<WitnessDiagnosis>),
    /// The candidate could not be installed as the witness anchor.
    AnchorBindingFailed,
    /// The witness budget spent on this candidate: the search stops.
    BudgetExhausted,
    /// The candidate index does not fit the proof's u32 carrier.
    IndexOverflow,
}

impl LowerSkipStage {
    /// The plain-words note for the terminal gap reason.
    fn note(self) -> String {
        match self {
            LowerSkipStage::OpenFailed => "could not be opened".to_string(),
            LowerSkipStage::HeldIdentityUnreadable => "held identity unreadable".to_string(),
            LowerSkipStage::OtherFile => "the kernel witness proved another file".to_string(),
            LowerSkipStage::Unavailable(None) => "kernel witness unavailable".to_string(),
            LowerSkipStage::Unavailable(Some(diagnosis)) => {
                format!("kernel witness unavailable: {}", diagnosis.note())
            }
            LowerSkipStage::AnchorBindingFailed => "witness anchor binding failed".to_string(),
            LowerSkipStage::BudgetExhausted => "witness query budget exhausted".to_string(),
            LowerSkipStage::IndexOverflow => "candidate index unrepresentable".to_string(),
        }
    }
}

/// Prove the trigger range against the mount-table lower candidates in
/// kernel stack order: the first same-file verdict wins and stops the
/// search — the proof, not the path, selects the file — with every
/// refusal collected alongside. A spent witness budget stops the
/// search. `None` keeps today's gap, naming the refused count and
/// the finite stages. A mount-table read failure is an error with its
/// exact text, never "no candidates".
fn prove_lower_candidates(
    io: &mut impl ScanIo,
    view: &ProcessView,
    key: ObjectKey,
    range: (u64, u64),
    merged: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<(Option<LowerProof>, Vec<LowerSkip>), String> {
    let mut skips = Vec::new();
    let candidates = io.lower_candidates(view, merged, budget)?;
    for (index, candidate) in candidates.into_iter().enumerate() {
        let Ok(candidate_index) = u32::try_from(index) else {
            skips.push(LowerSkip {
                stage: LowerSkipStage::IndexOverflow,
            });
            continue;
        };
        let Ok(file) = io.open_lower_candidate(view, &candidate, budget) else {
            skips.push(LowerSkip {
                stage: LowerSkipStage::OpenFailed,
            });
            continue;
        };
        let Some(mapped) = io.held_identity(&file) else {
            skips.push(LowerSkip {
                stage: LowerSkipStage::HeldIdentityUnreadable,
            });
            continue;
        };
        let outcome = io.prove_original_file_diagnosed(view, &file, &mapped, key, range, budget);
        match outcome.verdict {
            WitnessVerdict::SameFile => {
                return Ok((
                    Some(LowerProof {
                        file,
                        mapped,
                        candidate: candidate_index,
                    }),
                    skips,
                ));
            }
            WitnessVerdict::Failed(WitnessFailure::BudgetExhausted) => {
                skips.push(LowerSkip {
                    stage: LowerSkipStage::BudgetExhausted,
                });
                return Ok((None, skips));
            }
            WitnessVerdict::OtherFile => skips.push(LowerSkip {
                stage: LowerSkipStage::OtherFile,
            }),
            WitnessVerdict::Failed(WitnessFailure::Unavailable) => skips.push(LowerSkip {
                stage: LowerSkipStage::Unavailable(outcome.diagnosis),
            }),
            WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed) => skips.push(LowerSkip {
                stage: LowerSkipStage::AnchorBindingFailed,
            }),
        }
    }
    Ok((None, skips))
}

/// The terminal gap reason for a fallback search that proved no lower
/// file: the held query's reason plus the refused count and the finite
/// stage words. No skips (no candidates) keeps the held reason
/// byte-identical; otherwise the stages are named in order, the first
/// eight in full and any rest counted — never by candidate index or
/// path. The held prefix is untouched, so family matchers keep working.
fn with_lower_skips(held: &str, skips: &[LowerSkip]) -> String {
    const LISTED: usize = 8;
    if skips.is_empty() {
        return held.to_string();
    }
    let mut parts: Vec<String> = skips
        .iter()
        .take(LISTED)
        .map(|skip| skip.stage.note())
        .collect();
    if skips.len() > LISTED {
        parts.push(format!("and {} more", skips.len() - LISTED));
    }
    format!(
        "{}; lower candidates refused: {} ({})",
        held,
        skips.len(),
        parts.join("; ")
    )
}

/// Prove one witness-requiring provider file, falling back to the
/// pre-copy-up lower file on an other-file verdict: `Ok` joins (held
/// or proven lower), `Err` refuses with the gap reason. The fallback
/// spends from the same per-scan witness budget as the held query; a
/// held verdict other than other-file refuses without a fallback. No
/// proven lower keeps the held query's reason and appends the refused
/// count with the finite stages (no candidates keeps it byte-identical).
#[allow(clippy::too_many_arguments)] // The join's inputs are already separate bindings at both call sites.
pub(crate) fn witness_join_with_copyup(
    io: &mut impl ScanIo,
    view: &ProcessView,
    file: &File,
    held: &MappedFile,
    key: ObjectKey,
    range: (u64, u64),
    merged: &Path,
    budget: &mut CaptureWorkBudget,
) -> Result<CopyUpJoin, String> {
    let outcome = io.prove_original_file_diagnosed(view, file, held, key, range, budget);
    if outcome.verdict == WitnessVerdict::SameFile {
        return Ok(CopyUpJoin::Held);
    }
    if outcome.verdict == WitnessVerdict::OtherFile {
        let (proof, skips) = prove_lower_candidates(io, view, key, range, merged, budget)?;
        if let Some(proof) = proof {
            return Ok(CopyUpJoin::LowerProven(proof));
        }
        let held = witness_refusal(&outcome).expect("a non-join verdict refuses");
        return Err(with_lower_skips(&held, &skips));
    }
    Err(witness_refusal(&outcome).expect("a non-join verdict refuses"))
}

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
fn cursor_file_key_for(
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
    let stat =
        crate::process::metered_io::fstat(std::os::fd::AsRawFd::as_raw_fd(file), &mut || {
            budget.admit_resume_syscall()
        })?
        .ok()?;
    Some(InspectedFileKey::of_stat(&stat, key.device, key.inode))
}

/// Units one closing generation probe can need: on the fallback pin the
/// `/proc/<pid>/stat` open, its close, a record read and the end-of-file
/// read, then a pid probe after a failed read (a pidfd poll needs one).
const CLOSING_GENERATION_UNITS: u64 = 5;

/// The closing bracket's generation check, bought before the scan's own
/// work: [`CLOSING_GENERATION_UNITS`] admitted units reserved when the
/// view's scan starts, spent by at most one metered probe whose verdict
/// the keep, staging and retirement decisions of a failed bracket share
/// (a stopped pass admits nothing new, yet staging a starved bracket
/// needs the live pin). A probe that runs out of reserved units, fails
/// or proves nothing is [`GenerationProof::Unknown`]: it neither keeps,
/// stages nor retires, so the carried cursor stays as it was.
struct ClosingGeneration {
    units: u64,
    verdict: Option<GenerationProof>,
}

impl ClosingGeneration {
    /// Reserve the probe's units; `None` when the pass refuses them (the
    /// view then stops before acquiring its memory).
    fn reserve(budget: &mut CaptureWorkBudget) -> Option<Self> {
        for _ in 0..CLOSING_GENERATION_UNITS {
            if !budget.admit_resume_syscall() {
                return None;
            }
        }
        Some(Self {
            units: CLOSING_GENERATION_UNITS,
            verdict: None,
        })
    }

    fn verdict(
        &mut self,
        probe: impl FnOnce(&mut dyn FnMut() -> bool) -> Option<GenerationProof>,
    ) -> GenerationProof {
        if let Some(verdict) = self.verdict {
            return verdict;
        }
        let units = &mut self.units;
        let verdict = probe(&mut || {
            if *units == 0 {
                return false;
            }
            *units -= 1;
            true
        })
        .unwrap_or(GenerationProof::Unknown);
        self.verdict = Some(verdict);
        verdict
    }
}

/// The view's executable image for a resumable cursor key, read inside
/// a generation bracket of metered calls: a generation probe, one
/// bounded `/proc/<pid>/exe` readlink, and a second probe, each issuing
/// only admitted native calls. Only a bracket whose probes both prove
/// the original process current and whose link reads whole yields a
/// key, `Some(Some(image))`. `None` gives the object no cursor key this
/// pass, so its carried cursor is neither used nor retired: a refused
/// admission, a probe that proved a change or proved nothing, or a
/// failed (`ENOENT` included) or possibly truncated link.
fn resume_view_exec(
    budget: &mut CaptureWorkBudget,
    mut generation: impl FnMut(&mut dyn FnMut() -> bool) -> Option<GenerationProof>,
    read: impl FnOnce(&mut dyn FnMut() -> bool) -> Option<LinkRead>,
) -> Option<Option<Vec<u8>>> {
    let mut admit = || budget.admit_resume_syscall();
    if generation(&mut admit)? != GenerationProof::Current {
        return None;
    }
    let image = match read(&mut admit)? {
        LinkRead::Target(image) => Some(image),
        LinkRead::Unknown => return None,
    };
    if generation(&mut admit)? != GenerationProof::Current {
        return None;
    }
    Some(image)
}

/// Whether two decoded interfaces are the same triple, ignoring the
/// per-pass row index (the shared re-index loop assigns final indices
/// after cached and new interfaces merge): a resumed frontier word is
/// re-examined, so resume dedup keeps each interface once.
fn same_interface(a: &ScannedInterface, b: &ScannedInterface) -> bool {
    a.name_class == b.name_class
        && a.name_lossy == b.name_lossy
        && a.name_private == b.name_private
        && a.flags == b.flags
        && a.table == b.table
}

/// One module's decode-cursor write waiting on the bracket: the scan
/// stages its frontier, rows and completeness here and records them
/// only after the mapping and generation validation accepts the
/// module, so a rejected decode never rides the bundle into the next
/// pass (its frontier is not a resume point for unvalidated bytes).
struct PendingCursor {
    key: Option<DecodeCursorKey>,
    module_key: ObjectKey,
    fingerprint: Vec<MappingFingerprintEntry>,
    tables: SweepFrontier,
    ifaces: SweepFrontier,
    tables_reprove_below: Option<SweepFrontier>,
    anchors: Option<BTreeMap<u64, Vec<usize>>>,
    decoded_tables: Vec<ScannedTable>,
    decoded_ifaces: Vec<ScannedInterface>,
    targets: Vec<MapEntry>,
    swept_tables: u64,
    swept_ifaces: u64,
    data_len: usize,
    complete: bool,
    /// Unlinked triple addresses still awaiting their table: carried
    /// hints the link step could not resolve this pass.
    unlinked: Vec<u64>,
}

/// Whether every mapping the cached decode depended on still
/// resolves to the identical mapping: dependency ranges revalidate on
/// use (the same whole-entry equality the bracket applies), so a
/// table whose external target moved never replays past the move.
fn cursor_targets_match(targets: &[MapEntry], maps: &MapIndex<'_>) -> bool {
    targets.iter().all(|target| {
        maps.containing(target.start)
            .is_some_and(|current| current == target)
    })
}

/// Record the staged cursor for one bracket-accepted module, if the
/// module staged one (modules that never swept stage nothing).
fn record_pending_cursor(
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
fn record_pending_cursor_uncompleted(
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
fn record_module_cursor(
    budget: &mut CaptureWorkBudget,
    cursor_key: Option<DecodeCursorKey>,
    fingerprint: &[MappingFingerprintEntry],
    frontier_tables: SweepFrontier,
    frontier_ifaces: SweepFrontier,
    tables_reprove_below: Option<SweepFrontier>,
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

// Test-only: force the pre-open facts consult on. Production gates it
// on overlayfs / 9p mounts (whose files lib tests never see); tests run
// on tmpfs and drive the consult with real target identity instead.
#[cfg(test)]
thread_local! {
    pub(crate) static FORCE_PREOPEN_FACTS_CONSULT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}
// (device, inode) of the file the last `lower_proven_key` call was
// asked to bind (test seam).
#[cfg(test)]
thread_local! {
    static LOWER_PROVEN_RESOLVED: std::cell::Cell<Option<(u64, u64)>> =
        const { std::cell::Cell::new(None) };
}

/// The file the last `lower_proven_key` call received (test seam).
#[cfg(test)]
pub(crate) fn lower_proven_resolved_for_test() -> Option<(u64, u64)> {
    LOWER_PROVEN_RESOLVED.with(std::cell::Cell::get)
}

/// Reset the lower-resolve seam (test seam).
#[cfg(test)]
pub(crate) fn reset_lower_proven_resolved_for_test() {
    LOWER_PROVEN_RESOLVED.with(|seam| seam.set(None));
}

/// The examined-mode lower-file mapping key: the observer-side key for
/// the proven lower fd, re-derived through the shared metered resolve
/// on the caller's budget — never a fresh allowance, never the
/// unmetered primitive. The lower fd opens in the observer namespace,
/// hence the observer-side key; the lower file's facts cache under
/// this key since the cache pin carries no device. Failure keeps the
/// named gap, so the file stays learnable through ordinary scans.
pub(crate) fn lower_proven_key(
    file: &File,
    budget: &mut CaptureWorkBudget,
) -> Result<ObjectKey, String> {
    #[cfg(test)]
    if let Ok(metadata) = file.metadata() {
        use std::os::unix::fs::MetadataExt as _;
        LOWER_PROVEN_RESOLVED.with(|seam| seam.set(Some((metadata.dev(), metadata.ino()))));
    }
    match identity_of(file, budget) {
        Ok(lower_mapping) => Ok(ObjectKey {
            device: Device {
                major: lower_mapping.device_major,
                minor: lower_mapping.device_minor,
            },
            inode: lower_mapping.inode,
        }),
        Err(reason) => Err(format!("lower mapping identity unavailable: {reason}")),
    }
}

/// Read (or reuse the cached) ELF export facts for one opened file
/// under its pin bracket. `key` is the group's maps identity. A repeat
/// scan of the unchanged file reuses the cached facts — or the cached
/// gate refusal (table-cap or pre-parse format) — with zero reads. On
/// filesystems without unique inode numbers the key cannot name one
/// file, so neither is ever cached there: always read, never store.
fn provider_facts_for(
    file: &File,
    key: ObjectKey,
    wanted: &[&str],
    budget: &mut CaptureWorkBudget,
) -> Result<ElfExportFacts, String> {
    let before = pin_of(file)?;
    // Neither policy gates this demand-paged export check on whole size;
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
                    // Cache the gate refusal (table-cap or pre-parse
                    // format) under the stable pin bracket, like the
                    // facts below; every other refusal (ceilings,
                    // deadlines, corrupt bytes) re-reads.
                    if cacheable
                        && p11scope_manifest::elf::is_gate_refusal_reason(&reason)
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

/// Attribute `--module` hints to one opened file: the first matched
/// hint the alias gate accepts, whether any attributed, and the
/// carried refusal. Corroborates an inode-only match before attributing
/// the object to the hint; each accepted inode candidate confirms its
/// hint (path gates are free, so only inode candidates repeat their
/// hint open — the helper above stops at the first acceptance).
fn attribute_module_hint(
    matched: &[(usize, HintMatch)],
    hints: &[PathBuf],
    file: &File,
    hint_matched: &mut [bool],
) -> (Option<PathBuf>, bool, Option<String>) {
    let (named_hint, refusal) = first_attributable_hint(matched, hints, file);
    let attributable = named_hint.is_some();
    if attributable {
        for (index, kind) in matched {
            if *kind == HintMatch::Inode && hint_gate(*kind, &hints[*index], file).is_ok() {
                hint_matched[*index] = true;
            }
        }
    }
    (named_hint, attributable, refusal)
}

/// What `--exclude-module` decided for one opened file.
enum ExcludeDecision {
    Keep,
    Excluded,
    Contradiction(String),
}

/// Evaluate `--exclude-module` for one opened file: excluded files get
/// no probes and use no slots; they are recorded, never silent. A file
/// both hinted (`--module`) and excluded is an operator contradiction,
/// refused here with a named error before any attach.
#[allow(clippy::too_many_arguments)] // One call per effective file; the group-loop state has no narrower bundle.
fn evaluate_excludes(
    path: &str,
    file: &File,
    hinted: bool,
    subject: &str,
    pid: u32,
    exclude_paths: &ExcludePaths,
    exclude_names: &ExcludeNames,
    budget: &mut CaptureWorkBudget,
) -> ExcludeDecision {
    if exclude_paths.is_empty() && exclude_names.is_empty() {
        return ExcludeDecision::Keep;
    }
    let Some(matched) = exclude_match(path, file, exclude_paths, exclude_names) else {
        return ExcludeDecision::Keep;
    };
    if hinted {
        return ExcludeDecision::Contradiction(format!(
            "{subject} is both named by --module and matched by --exclude-module {}; refusing a module that is both included and excluded",
            matched.display()
        ));
    }
    if let Ok(metadata) = file.metadata() {
        budget.push_excluded(ExcludedRecord {
            pid,
            path: path.to_string(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            via: matched,
        });
    }
    ExcludeDecision::Excluded
}

/// Record one opened, identified, and read file as examined (not a
/// provider) and offer it to the anchor census. Shared by the opened
/// file and the proven lower file after a copy-up join.
fn offer_examined_file(
    examined: &mut Vec<ExaminedObject>,
    custody: &mut Option<(&mut crate::discovery::kernel_identity::ExaminedCustody, u64)>,
    key: ObjectKey,
    mapped: MappedFile,
    file: File,
    budget: &mut CaptureWorkBudget,
) {
    examined.push(ExaminedObject {
        key,
        identity: mapped.identity,
        key_is_identity: mapped.key_is_identity(key),
    });
    if let Some((custody, scan)) = custody {
        // The census includes this actual File and all current
        // scan/admitted FDs. Enclosing stop/deadline checks refuse
        // a count that completes after the collection has stopped.
        if budget.check_deadline_now().is_none() && budget.poll_collection(1) {
            custody.offer(*scan, *examined.last().expect("just examined"), file);
            if budget.check_deadline_now().is_some() || !budget.poll_collection(0) {
                custody.close();
            }
        } else {
            custody.close();
            custody.offer(*scan, *examined.last().expect("just examined"), file);
        }
    }
}

/// Classifier for a mem failure the scan keeps loud. The scan path
/// diverts proven-exit opens (see `mem_open_exited_for_view`) before
/// reaching this, so the `ESRCH` arm below is the loud `gone` outcome
/// for an unproven group: no published skip (see
/// `only_a_refusal_to_read_target_memory_is_a_published_loss`), but the
/// reason still latches `scan_unavailable`.
///
/// A wrapped failure that names an exit in progress
/// ([`wrapped_mem_failure_names_exit`]) whose leader did not yet read
/// dead at the open takes the same `gone` class, still published with
/// its own reason: the engine holds the process in its exit-rescan
/// ledger (`crate::discovery::exit_rescan`) instead of latching, decides
/// it by the whole-group exit proof (at the scan or at the view's
/// retirement), and names it with its captured call count unless it is
/// a proven, call-free, fully attached exit. As `unreadable`
/// it skipped both, so a group that finished exiting a moment after
/// the open latched a capture-wide memory loss (Firefox and Chromium
/// helper teardown at the end of a run).
fn mem_unavailable(error: &std::io::Error) -> (&'static str, bool) {
    match error.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => ("ptrace", true),
        Some(libc::ESRCH) => ("gone", false),
        None if wrapped_mem_failure_names_exit(&error.to_string()) => ("gone", true),
        _ => ("unreadable", true),
    }
}

/// The subject of the record a failed `/proc/<pid>/mem` open files.
pub(crate) fn mem_open_subject(pid: u32) -> String {
    format!("/proc/{pid}/mem")
}

/// Whether a wrapped (no-errno) mem-open failure is an exit finding.
/// Only the target's own `/proc` custody wraps into the mem open
/// (`ProcessView::with_filesystem`: the warm or cold filesystem, its
/// task census, members, stat, namespaces and roots), so a wrapped
/// `ENOENT` or `ESRCH` there means a task or its `/proc` entry went
/// away under the scan — the same evidence a bare `ENOENT`/`ESRCH` mem
/// open gives — as does known cold exit churn. Neither proves the whole
/// group ended; the engine's whole-group proof decides. Every other
/// wrapped failure — capture budget or deadline stops, other I/O
/// errors, an access-denied read, ambiguity — is not an exit finding
/// and stays `unreadable`.
fn wrapped_mem_failure_names_exit(text: &str) -> bool {
    if names_capture_budget_stop(text) {
        return false;
    }
    cold_exit_churn_message(text)
        || [libc::ENOENT, libc::ESRCH]
            .into_iter()
            .any(|errno| text.ends_with(&format!(": {}", std::io::Error::from_raw_os_error(errno))))
}

/// The fallback exit primitive behind `mem_open_exited_for_view`.
/// `ESRCH` proves the open named no live user task (no mm: a zombie
/// leader or a kernel thread); `ENOENT` is taken as gone here and
/// re-proven hidepid-safe by the caller; anything else (a wrapped
/// validation failure, which carries no errno) is re-proven fresh
/// from the pid via `generation_dead`. Reuse-safe: a live pid — the
/// original generation or a reused one — keeps its loud refusal.
/// Reaching this site proves `/proc` access worked moments ago (maps
/// were just read, or cold was just proven), so a fresh `NotFound`
/// is a genuine exit rather than a `hidepid` artifact.
fn mem_open_exited(pid: u32, error: &std::io::Error) -> bool {
    if matches!(error.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) {
        return true;
    }
    crate::process::generation_dead(pid)
}

/// Cold-proof failures that name transitional exit churn: the census
/// or its validation observed the group mid-exit. Only these may
/// take the silent exited path at the mem-open site (with a fresh
/// leader-dead read); every other wrapped failure — budget,
/// deadline, metadata I/O, namespace, ambiguity — stays loud and
/// counted with its own reason.
const COLD_EXIT_CHURN_MESSAGES: [&str; 10] = [
    "cold process filesystem requires the original leader at Z",
    "cold process task census contains an unproven or exiting member",
    "cold process leader generation or Z boundary changed",
    "cold process task census changed; filesystem remains unproven",
    "cold process member generation or liveness changed",
    "cold process member changed while its filesystem was checked",
    "cold process member changed during directory acquisition",
    "cold process filesystem has no proven live nonleader",
    "original process exited while its filesystem was identified",
    "original process exited during filesystem access",
];

/// Whether a wrapped mem-open failure names known exit churn.
fn cold_exit_churn_message(text: &str) -> bool {
    COLD_EXIT_CHURN_MESSAGES.contains(&text)
}

/// Whether a failed `/proc/<pid>/mem` open proves the whole original
/// process exited, so the scan takes the exited error path instead of
/// latching a global `scan_unavailable`.
///
/// * `ESRCH` proves the open named no live user task with an mm (a
///   zombie leader or a kernel thread), never a reused live process —
///   but a leader that completed `exit_mm` answers `ESRCH` while
///   members still hold the mm and run user code, so it silences only
///   on the shared whole-group proof
///   ([`crate::process::whole_group_proven_exited`]).
/// * `ENOENT` proves nothing by itself: a live target whose `/proc`
///   visibility changes between the maps read and the mem open (a
///   committed setuid under hidepid) surfaces the same errno as a
///   reaped child. It silences only on the shared whole-group proof
///   ([`crate::process::whole_group_proven_exited`]).
/// * Any other errno'd refusal (`EACCES`, `EPERM`, `EIO`, ...) proves
///   the task existed at open time, so it silences only on that same
///   shared proof: a dead leader with live members reads unproven,
///   keeping the live group's refusal loud, as does a reused pid.
/// * A wrapped failure with no errno (a cold-proof error) silences
///   only when it names known exit churn (see
///   `COLD_EXIT_CHURN_MESSAGES`) and the leader freshly reads dead;
///   budget, deadline, metadata I/O, namespace and ambiguity
///   refusals stay loud and counted with their own reason. This arm
///   keeps its own zombie-aware leader read (`mem_open_exited`):
///   known churn with a dead leader is the ordinary end of a dying
///   child, not a whole-group proof.
///
/// Fail-closed: any unproven shape keeps its loud refusal. Callers
/// run inside `run_while_same`, so a generation change across the
/// open takes the generation-change refusal before this check.
fn mem_open_exited_for_view(view: &ProcessView, pid: u32, error: &std::io::Error) -> bool {
    if error.raw_os_error() == Some(libc::ESRCH) {
        return crate::process::whole_group_proven_exited(view);
    }
    if error.raw_os_error() == Some(libc::ENOENT) {
        return crate::process::whole_group_proven_exited(view);
    }
    if error.raw_os_error().is_none() {
        return cold_exit_churn_message(&error.to_string()) && mem_open_exited(pid, error);
    }
    crate::process::whole_group_proven_exited(view)
}

fn capture_scan_reason(reason: &str) -> bool {
    matches!(
        reason,
        WORK_CEILING_REASON | SCAN_DEADLINE_REASON | SCAN_CLOCK_REASON
    )
}

/// Budget-exhaustion reasons: the capture's own limits (owner
/// data-always rule 2026-11-09, controller R1). The failed-bracket keep
/// uses the work-excluded subset below; the full set stays for
/// [`names_capture_budget_stop`]. Maps byte/entry ceilings are truncated
/// snapshots, not an exhausted allowance, so they stay out of this set.
fn bracket_budget_exhaustion(reason: &str) -> bool {
    BUDGET_EXHAUSTION_REASONS.contains(&reason)
}

/// Budget-exhaustion reasons that keep decoded modules past a failed
/// bracket: every [`bracket_budget_exhaustion`] reason EXCEPT the work
/// ceiling. A work-starved bracket clears (fail-closed, the v0.7.0
/// contract): the work budget is gone, so its modules' pins cannot
/// succeed, and publishing one named skip per unprovable module would
/// be noise next to the bracket row — so the bracket clears, stages
/// its resume cursor, and the next pass re-decodes with a renewed
/// allowance (deferred, not lost). Keeps for other starvations are
/// unchanged. The data-always scoping of this clear still needs an
/// explicit owner ruling on record (see the round report).
fn bracket_keep_exhaustion(reason: &str) -> bool {
    bracket_budget_exhaustion(reason) && reason != WORK_CEILING_REASON
}

const BUDGET_EXHAUSTION_REASONS: [&str; 7] = [
    WORK_CEILING_REASON,
    SCAN_DEADLINE_REASON,
    SCAN_CLOCK_REASON,
    IO_CEILING_REASON,
    TABLE_WINDOW_CEILING_REASON,
    INTERFACE_WINDOW_CEILING_REASON,
    COLLECTION_STOP_REASON,
];

/// Whether a skip reason names a capture-wide budget stop, alone or as
/// the detail of a refusal: such a stop is the capture's own limit, never
/// a process ending, so the ending-at-scan-start excuse keeps it.
pub(crate) fn names_capture_budget_stop(reason: &str) -> bool {
    BUDGET_EXHAUSTION_REASONS
        .iter()
        .any(|budget| reason.contains(budget))
}

/// Whether a latched stop reason is a capture-wide budget stop: the exact
/// [`BUDGET_EXHAUSTION_REASONS`] membership behind the per-member
/// scheduling signal. Unlike [`names_capture_budget_stop`] (rendered-text
/// vocabulary for gap reporting) this matches the typed latch, so a
/// pathname containing diagnostic vocabulary can never classify as a
/// budget stop.
pub(crate) fn is_capture_budget_stop_reason(reason: &'static str) -> bool {
    BUDGET_EXHAUSTION_REASONS.contains(&reason)
}

/// The pass budget's consumed allowance at one instant: work units plus
/// attempted I/O bytes. The collector snapshots this when the deep-scan
/// loop starts and compares it at each member's entry: equality means
/// the turn began with the pass's standard allowance (no member work
/// preceded it), so a stop the turn then trips while doing the member's
/// own work is evidence of the member's own exhaustion rather than an
/// inherited shortage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BudgetConsumption {
    pub(crate) work_units: u64,
    pub(crate) attempted_io_bytes: u64,
}

fn scan_skip(subject: &str, reason: String) -> Skipped {
    Skipped {
        subject: if capture_scan_reason(&reason) {
            "capture discovery".into()
        } else {
            subject.into()
        },
        reason,
    }
}

/// Whether a scan skip marks its scan bounded/incomplete at the
/// scan-to-live-candidate boundary. Only verified absence is benign: a fully
/// examined module with no table, a hint verified absent from the maps, and
/// groups unpinnable by construction (unpinnable objects can never be
/// attached modules, so their non-observation carries no absence signal
/// either way). Every ceiling, stop, refusal and partial read truncates,
/// and unknown future reasons fail closed — an unrecognized omission
/// retains coverage rather than retiring it.
///
/// The unusable-path reasons are `p11scope_manifest::maps` vocabulary (see
/// `mapped_path`); a test below pins them so a drift fails loudly instead
/// of silently stalling retirement. `deleted mapping` is deliberately
/// absent: a deleted mapping may still carry executable code, so it
/// truncates (fail closed) like any other unproven omission.
pub(crate) fn scan_skip_truncates(reason: &str) -> bool {
    !(reason.contains(NO_TABLE_FOUND_MARKER)
        || reason == HINT_NOT_MAPPED_REASON
        || reason == NO_ABSOLUTE_PATHNAME_REASON
        || reason == "ambiguous \\012 pathname"
        || reason == "non-UTF-8 pathname")
}

/// A visited module left with no decoded table because a table-decode
/// admission refused it: table refusals grew while it was scanned and
/// no table survived. Partially decoded modules do not count — their
/// decoded tables publish, and the ceiling gap covers the shortfall.
fn module_refused_undecoded(
    module: &ScannedModule,
    refusals_before: (u64, u64),
    refusals_after: (u64, u64),
) -> bool {
    module.tables.is_empty() && refusals_after.0 > refusals_before.0
}

/// The ceiling that refused table decodes: the discovery-window
/// allowance under the Inventory policy, else the exhausted retained
/// budget (file keys, runtime keys, or both — a runtime-keys refusal
/// is never named a table-key refusal), else the capture-wide
/// candidate ceiling. Shared by the counted remainder gap and the
/// per-file rows so the two name one cause.
fn undecoded_cause(budget: &CaptureWorkBudget) -> &'static str {
    if matches!(budget.stopped_reason(), Some(TABLE_WINDOW_CEILING_REASON)) {
        "discovery window table decode allowance reached"
    } else if let Some(limits) = budget.pass_owner_ref().inventory_limits() {
        let files_saturated = budget.admitted_tables.len() >= limits.retained.table_keys;
        let runtime_saturated =
            budget.admitted_runtime_tables.len() >= limits.retained.runtime_keys;
        match (files_saturated, runtime_saturated) {
            (false, true) => "retained runtime-key budget reached",
            (true, true) => "retained table and runtime-key budgets reached",
            _ => "retained table-key budget reached",
        }
    } else {
        "table decode ceiling reached"
    }
}

/// Subject of the counted undecoded gap: the decode stage that refused
/// the files — deliberately not `capture discovery`, which the empty-plan
/// classifier reads as "discovery stopped early" even when the bracket
/// passed and nothing stopped. The classifier skips this subject: each
/// counted file already carries its own per-file ceiling row.
pub(crate) const UNDECODED_GAP_SUBJECT: &str = "table decode";

/// The counted remainder gap for provider files a table-decode ceiling
/// left with no decoded table.
fn undecoded_files_reason(count: usize, budget: &CaptureWorkBudget) -> String {
    let cause = undecoded_cause(budget);
    if count == 1 {
        format!("1 provider file was not decoded: {cause}")
    } else {
        format!("{count} provider files were not decoded: {cause}")
    }
}

/// Plain per-file row for a visited provider file a table-decode
/// ceiling left undecoded. No disappearance is claimed and no manifest
/// remedy is offered — a manifest cannot help a ceiling; the file was
/// simply not decoded, and the counted remainder gap carries the total.
/// Truncating: a refused file is bounded evidence, never verified
/// absence (the no-table marker stays out of this string).
fn undecoded_file_reason(budget: &CaptureWorkBudget) -> String {
    format!("provider file was not decoded: {}", undecoded_cause(budget))
}

/// Scratch space for one maps read, reused across a sweep so a pass does
/// not allocate (and zero) a 64 KiB chunk per pid. Holds no identity:
/// every read truncates the bytes before filling them, and only freshly
/// read chunk bytes are ever consumed, so a reused buffer reads exactly
/// what a fresh one would.
#[derive(Debug, Default)]
pub(crate) struct MapsReadBuffers {
    bytes: Vec<u8>,
    chunk: Vec<u8>,
}

impl MapsReadBuffers {
    /// The bytes [`read_maps_checked`] accepted last.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
pub(crate) mod maps_read_test {
    use std::cell::RefCell;

    type Observer = Box<dyn FnMut(usize)>;
    thread_local! {
        static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
    }

    struct Restore(Option<Observer>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVER.with(|observer| observer.replace(self.0.take()));
        }
    }

    pub(crate) fn observe<T>(observer: impl FnMut(usize) + 'static, run: impl FnOnce() -> T) -> T {
        let previous = OBSERVER.with(|current| current.replace(Some(Box::new(observer))));
        let _restore = Restore(previous);
        run()
    }

    pub(super) fn returned(bytes: usize) {
        OBSERVER.with(|observer| {
            if let Some(observer) = observer.borrow_mut().as_mut() {
                observer(bytes);
            }
        });
    }
}

fn read_maps_with_limits<R: Read, F: FnMut() -> Option<u64>>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    max_bytes: u64,
    max_entries: usize,
    chunk_size: usize,
    now: F,
) -> std::io::Result<(Vec<u8>, Vec<&'static str>)> {
    let mut bufs = MapsReadBuffers::default();
    let reasons = read_maps_bytes_with_buffers(
        reader,
        budget,
        max_bytes,
        max_entries,
        chunk_size,
        now,
        &mut bufs,
    )?;
    Ok((std::mem::take(&mut bufs.bytes), reasons))
}

fn read_maps_bytes_with_buffers<R: Read, F: FnMut() -> Option<u64>, B: MapsReadBudget + ?Sized>(
    mut reader: R,
    budget: &mut B,
    max_bytes: u64,
    max_entries: usize,
    chunk_size: usize,
    mut now: F,
    bufs: &mut MapsReadBuffers,
) -> std::io::Result<Vec<&'static str>> {
    let chunk_size = chunk_size.max(1);
    let bytes = &mut bufs.bytes;
    // Truncate before filling: without this a reused buffer leaks the
    // previous pid's snapshot into this read.
    bytes.clear();
    let chunk = &mut bufs.chunk;
    if chunk.len() < chunk_size {
        chunk.resize(chunk_size, 0);
    }
    let mut newline_count = 0usize;
    let mut byte_ceiling = false;
    let mut entry_ceiling = false;
    let mut io_ceiling = false;
    let mut deadline_stop = false;

    loop {
        if budget.has_deadline() && budget.check_deadline(now()).is_some() {
            deadline_stop = true;
            break;
        }
        let read_so_far = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let Some(left) = max_bytes.checked_sub(read_so_far) else {
            byte_ceiling = true;
            break;
        };
        let requested = left.saturating_add(1).min(chunk_size as u64);
        let requested = usize::try_from(requested).unwrap_or(chunk_size);
        let allowed = budget.allowed_capture_io(requested);
        if allowed == 0 {
            io_ceiling = true;
            break;
        }
        let read = reader.read(&mut chunk[..allowed])?;
        #[cfg(test)]
        maps_read_test::returned(read);
        if read == 0 {
            break;
        }
        budget.record_io(read);
        newline_count = newline_count
            .saturating_add(chunk[..read].iter().filter(|byte| **byte == b'\n').count());
        bytes.extend_from_slice(&chunk[..read]);
        byte_ceiling = u64::try_from(bytes.len()).is_ok_and(|len| len > max_bytes);
        entry_ceiling = newline_count > max_entries;
        if byte_ceiling || entry_ceiling {
            break;
        }
    }

    let mut reasons = Vec::new();
    let original_len = bytes.len();
    let mut end = original_len;
    if byte_ceiling {
        reasons.push(MAPS_CEILING_REASON);
        end = end.min(usize::try_from(max_bytes).unwrap_or(usize::MAX));
    }
    if entry_ceiling {
        reasons.push(MAPS_ENTRY_CEILING_REASON);
        end = end.min(if max_entries == 0 {
            0
        } else {
            bytes
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == b'\n')
                .nth(max_entries - 1)
                .map_or(0, |(index, _)| index + 1)
        });
    }
    if io_ceiling {
        reasons.push(IO_CEILING_REASON);
    }
    if deadline_stop && let Some(reason) = budget.take_scan_stop_reason() {
        reasons.push(reason);
    }
    if byte_ceiling || io_ceiling || deadline_stop {
        end = bytes[..end]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
    }
    bytes.truncate(end);
    Ok(reasons)
}

/// The live engine's `/proc/<pid>/maps` snapshot. The engine decides identity
/// and ownership from it, so unlike the scan path's trimmed-and-reported read
/// it is refused whole when the byte, entry, or total-I/O ceiling or the batch
/// deadline cuts it; an already-expired deadline refuses before a byte is read.
pub(crate) fn read_maps_or_refuse<R: Read, F: FnMut() -> Option<u64>>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    now: F,
) -> Result<Vec<MapEntry>, String> {
    let mut bufs = MapsReadBuffers::default();
    read_maps_or_refuse_with_buffers(reader, budget, now, &mut bufs)
}

/// [`read_maps_or_refuse`] reusing the caller's scratch space across a
/// sweep. Returns exactly what the fresh-buffer read would.
pub(crate) fn read_maps_or_refuse_with_buffers<R: Read, F: FnMut() -> Option<u64>>(
    reader: R,
    budget: &mut CaptureWorkBudget,
    now: F,
    bufs: &mut MapsReadBuffers,
) -> Result<Vec<MapEntry>, String> {
    read_maps_checked(reader, budget, MapsReadLimits::LIVE, now, bufs)?;
    parse_maps(&bufs.bytes)
}

/// The per-snapshot bounds of one live maps read. Production always uses
/// [`MapsReadLimits::LIVE`]; tests shrink them to reach the byte and entry
/// ceilings with small fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MapsReadLimits {
    pub(crate) max_bytes: u64,
    pub(crate) max_entries: usize,
    pub(crate) chunk: usize,
}

impl MapsReadLimits {
    pub(crate) const LIVE: Self = Self {
        max_bytes: MAX_MAPS_BYTES,
        max_entries: MAX_MAP_ENTRIES,
        chunk: 64 * 1024,
    };
}

/// [`read_maps_or_refuse_with_buffers`] without the parse: `Ok(())` leaves
/// the accepted snapshot's bytes in `bufs` (see [`MapsReadBuffers::bytes`]).
/// Every budget interaction of a live maps read happens here, against any
/// [`MapsReadBudget`]: the sharded sweep runs it once per pid against a
/// shard's shadow budget and replays it against the capture budget.
pub(crate) fn read_maps_checked<R: Read, F: FnMut() -> Option<u64>, B: MapsReadBudget + ?Sized>(
    reader: R,
    budget: &mut B,
    limits: MapsReadLimits,
    mut now: F,
    bufs: &mut MapsReadBuffers,
) -> Result<(), String> {
    // The reader reports a stopped batch's reason only once; the refusal must
    // not depend on that, so ask the budget directly before reading.
    if budget.has_deadline()
        && let Some(reason) = budget.check_deadline(now())
    {
        return Err(reason.into());
    }
    let reasons = read_maps_bytes_with_buffers(
        reader,
        budget,
        limits.max_bytes,
        limits.max_entries,
        limits.chunk,
        now,
        bufs,
    )
    .map_err(|error| error.to_string())?;
    if let Some(reason) = reasons.first() {
        return Err((*reason).into());
    }
    Ok(())
}

/// Every budget interaction a live maps read makes, and nothing else: the
/// deadline and sticky stop, the capture I/O allowance, and the once-only
/// stop report. [`CaptureWorkBudget`] is the real one; [`MapsShadowBudget`]
/// is a shard's private copy (C7 A4).
pub(crate) trait MapsReadBudget {
    fn has_deadline(&self) -> bool;
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str>;
    fn allowed_capture_io(&mut self, wanted: usize) -> usize;
    fn record_io(&mut self, bytes: usize);
    fn take_scan_stop_reason(&mut self) -> Option<&'static str>;
}

impl MapsReadBudget for CaptureWorkBudget {
    fn has_deadline(&self) -> bool {
        CaptureWorkBudget::has_deadline(self)
    }
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        CaptureWorkBudget::check_deadline(self, now)
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        CaptureWorkBudget::allowed_capture_io(self, wanted)
    }
    fn record_io(&mut self, bytes: usize) {
        CaptureWorkBudget::record_io(self, bytes);
    }
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        CaptureWorkBudget::take_scan_stop_reason(self)
    }
}

/// A shard's private stand-in for the capture budget during a sharded
/// maps sweep (C7 A4), taken from the capture budget before any shard
/// reads. It decides exactly as the capture budget would, except that its
/// I/O allowance is what the capture budget had left *at the start of the
/// sweep* minus this shard's own reads, never less than what the capture
/// budget will have left at the same pid when the reads are replayed in pid
/// order. So a shard reads at least every byte the serial sweep would, and
/// stops reading once even that upper bound is spent or the deadline or a
/// sticky stop says so. It never decides anything that is published: the
/// capture budget does, at replay.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MapsShadowBudget {
    pub(crate) inventory: bool,
    pub(crate) no_active_scan: bool,
    pub(crate) io_left: u64,
    pub(crate) deadline: Option<u64>,
    pub(crate) has_deadline: bool,
    pub(crate) stop: Option<&'static str>,
    pub(crate) stop_reported: bool,
}

impl CaptureWorkBudget {
    /// This budget's [`MapsShadowBudget`], as it stands now.
    pub(crate) fn maps_shadow(&self) -> MapsShadowBudget {
        self.pass.maps_shadow()
    }

    /// A shard's private copy of this budget (C7 A5): every allowance,
    /// charge, window, deadline and stop as they stand now, and none of the
    /// retained caches or cardinality state (a confirmation never touches
    /// them). It spends and reads exactly as this budget would from here,
    /// so a shard that runs against it never has less left than this
    /// budget will have at the same point of a pid-order replay. Nothing it
    /// decides is published: the replay against this budget decides.
    pub(crate) fn shard_shadow(&self) -> Self {
        Self {
            pass: self.pass.clone(),
            ..Self::new(self.limits())
        }
    }

    /// What this budget has spent and whether it is stopped: the state a
    /// confirmation's decisions depend on (C7 A5). The limits, deadline
    /// and policy are fixed during a confirmation stage.
    pub(crate) fn confirm_mark(&self) -> ConfirmMark {
        self.pass.confirm_mark()
    }

    /// The state a confirmation can change, for serial-vs-sharded equality.
    #[cfg(test)]
    #[cfg(test)]
    pub(crate) fn confirm_state_for_test(&self) -> (MapsSweepBudgetState, u64) {
        self.pass.confirm_state_for_test()
    }

    /// The state a maps sweep can change, for serial-vs-sharded equality.
    #[cfg(test)]
    #[cfg(test)]
    pub(crate) fn maps_sweep_state_for_test(&self) -> MapsSweepBudgetState {
        self.pass.maps_sweep_state_for_test()
    }
}

/// A [`CaptureWorkBudget::confirm_mark`]: spent I/O and work, the window's
/// spent I/O and work, and whether a sticky stop is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConfirmMark {
    pub(crate) io_bytes: u64,
    pub(crate) work_units: u64,
    pub(crate) window: Option<(u64, u64)>,
    pub(crate) stopped: bool,
}

impl ConfirmMark {
    /// Whether a run that started from `self` (a shard's copy of a budget)
    /// was at least as permissive as one starting from `real` (the budget
    /// it was copied from, later): the same limits with no more spent, and
    /// not stopped unless `real` is. Every ceiling then trips in `real` no
    /// later than in the copy, so a run against `real` with the same
    /// answers asks for a prefix of what the copy's run read.
    pub(crate) fn covers(&self, real: &ConfirmMark) -> bool {
        let window = match (self.window, real.window) {
            (None, None) => true,
            (Some((io, work)), Some((real_io, real_work))) => io <= real_io && work <= real_work,
            _ => false,
        };
        window
            && self.io_bytes <= real.io_bytes
            && self.work_units <= real.work_units
            && (!self.stopped || real.stopped)
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MapsSweepBudgetState {
    pub(crate) attempted_io_bytes: u64,
    pub(crate) stop: Option<&'static str>,
    pub(crate) stop_reported: bool,
    pub(crate) window: Option<(u64, Option<&'static str>)>,
    pub(crate) window_exhaustions: u64,
}

impl MapsReadBudget for MapsShadowBudget {
    fn has_deadline(&self) -> bool {
        self.has_deadline
    }
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        if let Some(reason) = self.stop {
            return Some(reason);
        }
        let deadline = self.deadline?;
        let reason = match now {
            Some(now) if now < deadline => return None,
            Some(_) => SCAN_DEADLINE_REASON,
            None => SCAN_CLOCK_REASON,
        };
        self.stop = Some(reason);
        Some(reason)
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        if self.no_active_scan {
            return 0;
        }
        let allowed = usize::try_from(self.io_left).map_or(wanted, |left| wanted.min(left));
        if allowed == 0 && wanted != 0 && self.inventory && self.stop.is_none() {
            self.stop = Some(IO_CEILING_REASON);
        }
        allowed
    }
    fn record_io(&mut self, bytes: usize) {
        self.io_left = self.io_left.saturating_sub(bytes as u64);
    }
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        let reason = self.stop?;
        if self.stop_reported {
            None
        } else {
            self.stop_reported = true;
            Some(reason)
        }
    }
}

/// One validated `MapIndex` per accepted snapshot. The order/overlap validation
/// is O(entries) and is charged once here, so every live consumer does charged
/// O(log n) lookups against this index instead of rebuilding — and revalidating —
/// one per lookup.
pub(crate) fn index_maps_or_refuse<'a>(
    maps: &'a [MapEntry],
    budget: &mut CaptureWorkBudget,
) -> Result<MapIndex<'a>, String> {
    budget.spend(maps.len() as u64).map_err(String::from)?;
    MapIndex::new(maps)
        .map_err(|_| "reversed or overlapping /proc/<pid>/maps intervals".to_string())
}

pub fn scan_pid(
    request: &ScanRequest<'_>,
    budget: &mut CaptureWorkBudget,
) -> Result<ScanOutcome, String> {
    let started = Instant::now();
    let view = match ProcessView::open_with_budget(ProcessViewId(0), request.pid, budget) {
        Ok(view) => view,
        Err(error) => {
            // Construction uses this scan's allowance too. Only the actual
            // budget stop state changes the public result scope; ordinary
            // identity/read failures remain errors. A deadline may have passed
            // inside the failed proof before its next budget clock poll.
            if let Some(reason) = budget
                .check_deadline_now()
                .or_else(|| budget.stopped_reason())
            {
                return Ok(scan_stopped_before_view(started, reason));
            }
            return Err(error);
        }
    };
    scan_process_view(request, &view, budget)
}

fn scan_stopped_before_view(started: Instant, reason: &'static str) -> ScanOutcome {
    ScanOutcome::Scanned {
        modules: Vec::new(),
        skipped: vec![
            scan_skip(
                "capture discovery",
                format!("{INITIAL_MAPS_UNAVAILABLE_REASON}: process view construction stopped"),
            ),
            scan_skip("capture discovery", reason.into()),
        ],
        scan_ms: started.elapsed().as_millis() as u64,
    }
}

// Scan I/O seam: production and mutation tests share the entire acquisition
// loop; the privileged overlay cells drive the production IO too.
pub(crate) trait ScanMemory {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize>;

    /// One admitted positioned read for a replay: `None` when `admit`
    /// refuses (nothing read), otherwise one attempt. Scripted memories
    /// read directly; the process memory file reads through the metered
    /// primitive.
    fn replay_read_at(
        &self,
        bytes: &mut [u8],
        offset: u64,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<std::io::Result<usize>> {
        admit().then(|| self.read_memory_at(bytes, offset))
    }
}

impl ScanMemory for File {
    fn read_memory_at(&self, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self, bytes, offset)
    }

    fn replay_read_at(
        &self,
        bytes: &mut [u8],
        offset: u64,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<std::io::Result<usize>> {
        crate::process::metered_io::pread_once(std::os::fd::AsFd::as_fd(self), bytes, offset, admit)
            .map(|read| read.map_err(|error| std::io::Error::other(error.to_string())))
    }
}

/// Whether a mount-table read result is kernel-empty: `Ok` with empty
/// text (a sandboxed target's dangling root breaks table rendering), as
/// opposed to an unreadable or nonempty table, which keeps the
/// mount-table guard. Pure over the read result — the [`ScanIo`]
/// default and the scripted live-probe arm both delegate here — so tests
/// drive every arm without a live empty-table target.
fn mountinfo_read_is_empty(read: &Result<((), &str), String>) -> bool {
    matches!(
        read,
        // Narrow by construction: only an Ok read with empty text exempts.
        Ok(((), text)) if text.is_empty()
    )
}

pub(crate) trait ScanIo {
    type Memory: ScanMemory;
    fn open_maps(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>>;
    fn open_mem(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Self::Memory>;
    /// Open an object as the *target* sees it (spec §4.5: needs only
    /// `PTRACE_MODE_READ`; `map_files` is never required, and a
    /// container's own file is never copied out). A chroot-like view
    /// (foreign root, shared mount namespace) additionally retries the
    /// observer root; the opened-file identity guard below still
    /// verifies the mapping like-for-like, so a same-path different
    /// file is refused. The default is the production open; scripted
    /// IOs override it to fail or serve fixture bytes.
    fn open_mapped_object(
        &mut self,
        view: &ProcessView,
        path: &str,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, MappedOpenError> {
        match view.with_filesystem(budget, |filesystem, _| {
            Ok(filesystem.open_mapped_object(Path::new(path)))
        }) {
            Ok(opened) => opened,
            Err(reason) => Err(MappedOpenError {
                reason,
                foreign_target_root: None,
                errno: None,
            }),
        }
    }
    /// Open the VMA `[start, end)` of `view` through its
    /// `/proc/<pid>/map_files` link: the kernel's own `vm_file` for
    /// that range. The open runs under the view's generation pin, so
    /// an exit (or pid reuse) fails instead of opening another
    /// process's file. The default opens the live link; scripted IOs
    /// override it to serve fixture files.
    fn open_map_files(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        match view.run_while_same(|| {
            std::fs::File::open(format!("/proc/{}/map_files/{start:x}-{end:x}", view.pid()))
        }) {
            Ok(opened) => opened,
            Err(reason) => Err(std::io::Error::other(reason)),
        }
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String>;
    fn maps_now(&self) -> Option<u64> {
        crate::attach::monotonic_ns()
    }
    /// Raw `/proc/<pid>/stat` text for empty-maps classification
    /// (kernel-thread detection). The caller reads it under the view's
    /// generation pin; the default reads the live proc file.
    fn stat_text(&mut self, view: &ProcessView) -> std::io::Result<String> {
        std::fs::read_to_string(format!("/proc/{}/stat", view.pid()))
    }
    /// Target of `/proc/<pid>/exe` for empty-maps classification
    /// (zombie/exiting detection: `NotFound` means the executable is gone).
    /// The caller reads it under the view's generation pin; the default
    /// reads the live proc link.
    fn exe_target(&mut self, view: &ProcessView) -> std::io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/{}/exe", view.pid()))
    }
    /// The executable image link for a resumable cursor key: one
    /// metered, bounded readlink of `/proc/<pid>/exe`.
    fn exe_link(
        &mut self,
        view: &ProcessView,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<LinkRead> {
        crate::process::metered_io::readlink_once(&format!("/proc/{}/exe", view.pid()), admit)
    }
    /// The opened object's own `vm_file`, when `map_files` is readable
    /// (`identity::self_mapped_file`).
    fn held_identity(&mut self, file: &File) -> Option<crate::discovery::identity::MappedFile> {
        crate::discovery::identity::self_mapped_file(file).ok()
    }
    /// A target range's `vm_file` identity, read while the generation holds.
    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        _budget: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        view.run_while_same(|| {
            crate::discovery::identity::map_files_identity(view.pid(), start, end)
        })
    }
    /// Every range's `vm_file` identity for one guard group, in input
    /// order. The default reads them one by one; the production IO
    /// overrides it to hold one filesystem proof across the group
    /// instead of re-proving the view around every range.
    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<crate::discovery::identity::FileIdentity>>, String> {
        ranges
            .iter()
            .map(|&(start, end)| self.range_identity(view, start, end, budget))
            .collect()
    }
    /// Whether the target's mount table reads kernel-empty: a read that
    /// succeeds with empty text (a sandboxed target's dangling root
    /// breaks table rendering), as opposed to an unreadable or nonempty
    /// table, which keeps the mount-table guard. The default runs the
    /// live probe; scripted IOs override it to script the exemption.
    fn target_mountinfo_is_empty(
        &mut self,
        view: &ProcessView,
        mounts: &mut crate::process::MountTableCache,
        budget: &mut CaptureWorkBudget,
    ) -> bool {
        mountinfo_read_is_empty(&view.open_then_cached_mountinfo(|_| Ok(()), mounts, budget))
    }
    /// The served file's own key, re-stated for the exempt-path
    /// maps-key check (the exemption skips the mount-table guard, so
    /// the proven file is bound to the maps key here instead — a fresh
    /// read, never a reused identity). The default stats the live fd;
    /// scripted IOs override it to script the racing-VMA shape.
    fn restated_fd_key(&mut self, file: &File) -> std::io::Result<ObjectKey> {
        file.metadata().map(|metadata| ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        })
    }
    /// Stash a cold-minted survivor for this scan: later `open_maps`
    /// and `range_identity` calls route to it. The default drops the
    /// stash (scripted IOs never serve survivor reads).
    fn note_cold_member(&mut self, _pid: u32, _member: RetainedGroupMember, _minter: Arc<PidPin>) {}
    /// The stashed cold survivor for `pid`, if this scan holds one.
    fn cold_member_for(&self, _pid: u32) -> Option<&RetainedGroupMember> {
        None
    }
    /// Whether this IO stashes a cold-minted survivor for later reads.
    /// Production `ProcScanIo` only; scripted IOs keep the default so
    /// a cold attempt never mints a real member for fixture bytes.
    fn accepts_cold_member(&self) -> bool {
        false
    }
    /// Prove the witness-requiring caller range `[start, end)` of the
    /// scanned process is the held file. The default has no backend and
    /// reports unavailable; the production IO spends the per-scan
    /// witness budget and runs the kernel witness.
    fn prove_original_file(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        let _ = (view, file, held, key, range, budget);
        WitnessVerdict::Failed(WitnessFailure::Unavailable)
    }
    /// The diagnosed prove step: the verdict plus the failure stage,
    /// if any. The default pairs this IO's verdict with no diagnosis
    /// (scripted IOs refuse with the canonical reason); the production
    /// IO spends the per-scan budget and runs the diagnosed witness.
    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        WitnessOutcome {
            verdict: self.prove_original_file(view, file, held, key, range, budget),
            diagnosis: None,
        }
    }
    /// Lower-layer candidates for a merged path, in kernel stack order,
    /// read back from the target's mount table. The default names none,
    /// so scripted scans keep the named gap; the production IO parses
    /// the target's table exactly like the pin site does. A mount-table
    /// read failure is an error with its exact text — never an empty
    /// list, so a budget stop cannot read as "no lower candidates".
    fn lower_candidates(
        &mut self,
        view: &ProcessView,
        merged: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        let _ = (view, merged, budget);
        Ok(Vec::new())
    }
    /// Open one lower candidate in the observer's mount namespace (the
    /// mounter's: a container cannot see its own lowerdirs). The default
    /// refuses, so scripted scans keep the named gap.
    fn open_lower_candidate(
        &mut self,
        view: &ProcessView,
        candidate: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        let _ = (view, budget);
        Err(format!(
            "cannot open lower candidate {}: unscripted scan IO",
            candidate.display()
        ))
    }
}

pub(crate) struct ProcScanIo {
    cold: Option<ProcColdMember>,
    witness_used: u32,
}

impl ProcScanIo {
    pub(crate) fn new() -> Self {
        Self {
            cold: None,
            witness_used: 0,
        }
    }

    /// A scan that already spent `used` witness queries (the privileged
    /// budget-exhaustion cell drives production with a spent budget).
    #[cfg(test)]
    pub(crate) fn with_witness_used(used: u32) -> Self {
        Self {
            cold: None,
            witness_used: used,
        }
    }

    /// Witness queries this scan spent (the privileged cells assert the
    /// production budget spend exactly).
    #[cfg(test)]
    pub(crate) fn witness_used(&self) -> u32 {
        self.witness_used
    }
}

/// One scan's cold survivor: the member plus the minter Arc that keeps
/// its borrow alive. Dropped with the scan; never shared across scans.
struct ProcColdMember {
    pid: u32,
    member: RetainedGroupMember,
    _minter: Arc<PidPin>,
}

impl ScanIo for ProcScanIo {
    type Memory = File;

    fn open_maps(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        // The survivor's maps for a cold scan, not the dead leader's
        // empty ones; live scans see the ordinary open unchanged.
        if let Some(member) = self.cold_member_for(view.pid()) {
            return Ok(Box::new(member.open_maps()?));
        }
        view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_maps()))
            .map_err(std::io::Error::other)
            .and_then(|file| file.map(|file| Box::new(file) as Box<dyn Read>))
    }

    fn open_mem(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_memory()))
            .map_err(std::io::Error::other)?
    }

    /// The closing generation proof. A warm view proves it through the
    /// metered primitives, one debit (a stop poll plus one charged work
    /// unit) per native call: its mount namespace, then its generation.
    /// A view whose leader exited (now, shown by a missing namespace
    /// link, or earlier) takes only the cold retained-member proof, so
    /// there is one closing path and it never falls back to the warm
    /// leader route.
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        let mut refusal = None;
        let mut admit = || {
            if let Some(reason) = budget.stopped_now() {
                refusal = Some(reason);
                return false;
            }
            match budget.spend(1) {
                Ok(()) => true,
                Err(reason) => {
                    refusal = Some(reason);
                    false
                }
            }
        };
        let cold = if view.cold_filesystem_observed() {
            view.cold_closing_proof(&mut admit)
        } else {
            match view.metered_closing_proof(&mut admit) {
                None => None,
                Some(ClosingProof::Current) => Some(Ok(())),
                Some(ClosingProof::ColdTransition) => view.cold_closing_proof(&mut admit),
                Some(ClosingProof::Failed(reason)) => Some(Err(reason)),
            }
        };
        cold.unwrap_or_else(|| Err(refusal.unwrap_or(WORK_CEILING_REASON).into()))
    }

    fn range_identity(
        &mut self,
        view: &ProcessView,
        start: u64,
        end: u64,
        budget: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<crate::discovery::identity::FileIdentity>, String> {
        // One range through the stashed survivor when this scan holds
        // it: sequential cold-scan proofs (zombie scans are rare). The
        // member re-proves birth and liveness itself, which subsumes
        // the pin check for a proved survivor.
        if let Some(member) = self.cold_member_for(view.pid()) {
            return Ok(member
                .stat_map_file(start, end)
                .map_err(std::io::Error::other));
        }
        view.with_filesystem(budget, |filesystem, budget| {
            Ok(filesystem
                .mapped_file_metadata(start, end, budget)
                .map(|metadata| {
                    use std::os::unix::fs::MetadataExt;
                    crate::discovery::identity::FileIdentity {
                        dev: metadata.dev(),
                        ino: metadata.ino(),
                    }
                }))
        })
    }

    fn range_identities(
        &mut self,
        view: &ProcessView,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<std::io::Result<crate::discovery::identity::FileIdentity>>, String> {
        // The cold survivor re-proves membership per range; zombie
        // scans are rare, so they keep the sequential reads.
        if self.cold_member_for(view.pid()).is_some() {
            return ranges
                .iter()
                .map(|&(start, end)| self.range_identity(view, start, end, budget))
                .collect();
        }
        // One filesystem proof brackets the whole group: `with_filesystem`
        // validates the pinned generation and mount namespace before
        // and after the batch, where the per-range path re-validated
        // around every range. The pidfd pin makes exit one-way, so a
        // mid-batch exit still fails the after-check; each range's
        // own stat and error are unchanged.
        view.with_filesystem(budget, |filesystem, budget| {
            Ok(ranges
                .iter()
                .map(|&(start, end)| {
                    filesystem
                        .mapped_file_metadata(start, end, budget)
                        .map(|metadata| {
                            use std::os::unix::fs::MetadataExt;
                            crate::discovery::identity::FileIdentity {
                                dev: metadata.dev(),
                                ino: metadata.ino(),
                            }
                        })
                })
                .collect())
        })
    }

    fn prove_original_file(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessVerdict {
        self.prove_original_file_diagnosed(view, file, held, key, range, budget)
            .verdict
    }

    fn prove_original_file_diagnosed(
        &mut self,
        view: &ProcessView,
        file: &File,
        held: &MappedFile,
        key: ObjectKey,
        range: (u64, u64),
        budget: &mut CaptureWorkBudget,
    ) -> WitnessOutcome {
        // Explicit userspace loads no BPF: the deep-scan witness stays
        // off with its named reason, spending neither budget nor query.
        if budget.explicit_userspace() {
            return WitnessOutcome {
                verdict: WitnessVerdict::Failed(WitnessFailure::Unavailable),
                diagnosis: Some(WitnessDiagnosis {
                    stage: WitnessStage::ExplicitUserspace,
                }),
            };
        }
        // The per-scan budget spends before the run: a failed attempt
        // still spends, and exhaustion refuses without running. The
        // deep scan keeps its single trigger range; only the sweep
        // passes every refused range of the key.
        if self.witness_used >= OVERLAY_WITNESS_QUERIES_PER_SCAN {
            return WitnessOutcome {
                verdict: WitnessVerdict::Failed(WitnessFailure::BudgetExhausted),
                diagnosis: None,
            };
        }
        self.witness_used += 1;
        prove_original_file_diagnosed(view.pid(), file, held, key, &[range], budget)
    }

    fn lower_candidates(
        &mut self,
        view: &ProcessView,
        merged: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<Vec<PathBuf>, String> {
        // The target's own table through the retained view (never the
        // observer's): the mountpoints match the merged path there. The
        // lowerdir paths the table names resolve in the mounter's
        // namespace instead (see `open_lower_candidate`). A read failure
        // propagates with its exact text (a budget stop keeps its stop
        // for the continuation filters); only a normalization failure
        // names nothing.
        let mut mounts = MountTableCache::default();
        let ((), text) = view.open_then_cached_mountinfo(|_| Ok(()), &mut mounts, budget)?;
        let Some(normalized) = merged
            .to_str()
            .and_then(crate::discovery::identity::normalize_target_path)
        else {
            return Ok(Vec::new());
        };
        Ok(lower_candidates_from_mountinfo(
            text,
            Path::new(&normalized),
        ))
    }

    fn open_lower_candidate(
        &mut self,
        view: &ProcessView,
        candidate: &Path,
        budget: &mut CaptureWorkBudget,
    ) -> Result<File, String> {
        // Lowerdir paths are recorded at mount time in the mounter's
        // namespace — the observer's for every container runtime, shared
        // for loop mounts — so they open here, never under the target's
        // root (a container cannot see its own lowerdirs).
        let _ = (view, budget);
        open_object(candidate)
    }

    fn note_cold_member(&mut self, pid: u32, member: RetainedGroupMember, minter: Arc<PidPin>) {
        self.cold = Some(ProcColdMember {
            pid,
            member,
            _minter: minter,
        });
    }

    fn cold_member_for(&self, pid: u32) -> Option<&RetainedGroupMember> {
        self.cold
            .as_ref()
            .filter(|cold| cold.pid == pid)
            .map(|cold| &cold.member)
    }

    fn accepts_cold_member(&self) -> bool {
        true
    }
}

pub(crate) const MAPPING_CHANGED_REASON: &str =
    "memory scan refused: mapping changed during acquisition";
/// A resumed object whose cached rows could not be re-read or
/// re-admitted on a running pass: its carried progress is kept.
const REPLAY_UNPROVEN_REASON: &str = "resume replay could not re-read or re-admit its cached rows; the carried progress is kept and the object rescans on a later pass";

const FINAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: final mapping validation unavailable";
const INITIAL_MAPS_UNAVAILABLE_REASON: &str =
    "memory scan refused: initial mapping validation unavailable";
const SCAN_GENERATION_CHANGED_REASON: &str =
    "memory scan refused: process generation changed during acquisition";

/// The budget stop a gap reason carries, by exact provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanStopKind {
    /// [`WORK_CEILING_REASON`]: the pass's work allowance tripped.
    WorkCeiling,
    /// [`SCAN_DEADLINE_REASON`]: the pass's deadline tripped.
    Deadline,
    /// [`IO_CEILING_REASON`]: the pass's attempted-I/O window tripped.
    IoCeiling,
    /// [`COLLECTION_STOP_REASON`]: the cgroup collection stopped or its
    /// shared allowance ran out.
    CollectionStop,
}

/// Producer-owned refusal prefixes that wrap a budget stop as
/// `{prefix}: {stop}`: initial/final mapping validation and generation
/// change during a scan.
const SCAN_STOP_REFUSAL_PREFIXES: [&str; 3] = [
    INITIAL_MAPS_UNAVAILABLE_REASON,
    FINAL_MAPS_UNAVAILABLE_REASON,
    SCAN_GENERATION_CHANGED_REASON,
];

/// The pin-time mount-table read failure for `pid`: the one producer of
/// this wording (`process::read_view_mountinfo`) and the classifier
/// below both use it, so a budget stop met while pinning keeps an exact,
/// pid-bound provenance.
pub(crate) fn mount_table_read_reason(pid: u32, detail: &str) -> String {
    format!("cannot read pid {pid}'s mount table: {detail}")
}

/// The pid and detail of a [`mount_table_read_reason`] row.
pub(crate) fn parse_mount_table_read_reason(reason: &str) -> Option<(u32, &str)> {
    let rest = reason.strip_prefix("cannot read pid ")?;
    let (pid, detail) = rest.split_once("'s mount table: ")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((pid.parse().ok()?, detail))
}

fn bare_scan_stop(detail: &str) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// A mount-table-wrapped stop detail (binding ruling 17:58): the work
/// and collection stops like the bare shape, plus the deadline and I/O
/// stops, which classify ONLY here. Bare or refusal-wrapped deadline
/// and I/O rows keep their long-standing treatment (never dropped by
/// the continuation filters); the mount-table wrapper names the exact
/// read that stopped, so its healable stops continue like work stops.
fn mount_table_wrapped_scan_stop(detail: &str) -> Option<ScanStopKind> {
    match detail {
        WORK_CEILING_REASON => Some(ScanStopKind::WorkCeiling),
        SCAN_DEADLINE_REASON => Some(ScanStopKind::Deadline),
        IO_CEILING_REASON => Some(ScanStopKind::IoCeiling),
        COLLECTION_STOP_REASON => Some(ScanStopKind::CollectionStop),
        _ => None,
    }
}

/// The single stop-provenance owner: which budget stop, if any, `reason`
/// carries. Matches the exact bare sentence, `{refusal prefix}: {stop}`
/// for a producer-owned scan refusal (work and collection stops only),
/// or the pin-time mount-table wrapper with the exact stop detail —
/// for `pid` only, when given (another process's wrapped stop is not
/// this member's stop). The wrapper additionally classifies deadline
/// and I/O stops; the bare and refusal shapes never do. Never a
/// substring match: producer advice embeds shell-quoted module
/// pathnames, and a path containing the sentence must not classify as a
/// budget stop. Every consumer (the scanner and member continuation
/// filters, the presentation fold) asks this one function.
pub(crate) fn scan_stop_kind(reason: &str, pid: Option<u32>) -> Option<ScanStopKind> {
    if let Some(kind) = bare_scan_stop(reason) {
        return Some(kind);
    }
    for prefix in SCAN_STOP_REFUSAL_PREFIXES {
        if let Some(detail) = reason
            .strip_prefix(prefix)
            .and_then(|tail| tail.strip_prefix(": "))
        {
            return bare_scan_stop(detail);
        }
    }
    let (owner, detail) = parse_mount_table_read_reason(reason)?;
    if pid.is_some_and(|pid| pid != owner) {
        return None;
    }
    mount_table_wrapped_scan_stop(detail)
}

/// Whether `reason` is a genuine scan work-ceiling stop under
/// [`scan_stop_kind`]'s provenance rule, from any process.
pub(crate) fn is_work_ceiling_stop(reason: &str) -> bool {
    scan_stop_kind(reason, None) == Some(ScanStopKind::WorkCeiling)
}

/// All provider mappings establish inventory authority. They also cover every
/// searched data snapshot (even empty ones), complete interface descriptors, and
/// same-object name reads, including their bounded read-ahead. Function targets
/// can belong to other objects and must be retained separately, from decoded bytes.
#[derive(Default)]
struct ScanDependencies<'a> {
    inventory: Vec<&'a MapEntry>,
    targets: BTreeMap<u64, &'a MapEntry>,
    invalid_span: bool,
    /// A target charge was refused: the span was not checked, so it is
    /// neither valid nor proven invalid. Holds the refusal's stop reason.
    refused: Option<&'static str>,
}

impl<'a> ScanDependencies<'a> {
    fn retain_tables(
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
                let mapping = maps.containing(table.address)?;
                if mapping.permissions[0] != b'r' || end > mapping.end {
                    return None;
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

    fn validate(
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

/// Failure of [`acquire_scan_maps`]: the refusal reason plus whether the
/// snapshot itself read successfully but carried no mappings — the shape a
/// kernel thread (and a zombie) always presents, classified at the initial
/// call site instead of refused outright.
struct AcquireMapsError {
    reason: String,
    empty_snapshot: bool,
}

impl AcquireMapsError {
    fn refused(reason: String) -> Self {
        Self {
            reason,
            empty_snapshot: false,
        }
    }

    fn empty(reason: String) -> Self {
        Self {
            reason,
            empty_snapshot: true,
        }
    }
}

fn acquire_scan_maps(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Result<Vec<MapEntry>, AcquireMapsError> {
    if let Some(reason) = budget.stopped_now() {
        return Err(AcquireMapsError::refused(reason.into()));
    }
    let reader = view
        .run_while_same(|| io.open_maps(view, budget))
        .map_err(AcquireMapsError::refused)?
        .map_err(|error| AcquireMapsError::refused(error.to_string()))?;
    budget
        .spend(1)
        .map_err(|error| AcquireMapsError::refused(error.to_owned()))?;
    read_and_parse_maps(reader, budget, || io.maps_now())
}

/// Read, limit-check and parse one maps snapshot: shared by the leader
/// maps read and the cold survivor-maps read, so both charge and
/// classify identically.
fn read_and_parse_maps(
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
    if let Some(reason) = reasons.first().copied().or(budget.stopped_now()) {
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
    let maps = parse_maps(&bytes).map_err(AcquireMapsError::refused)?;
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
fn acquire_cold_survivor_maps(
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
    let reader = view
        .run_while_same(|| io.open_maps(view, budget))
        .ok()?
        .ok()?;
    budget.spend(1).ok()?;
    read_and_parse_maps(reader, budget, || io.maps_now()).ok()
}

/// The scan-level exited outcome: the engine proves the end through the
/// view's pin (`original_exited`) and stays silent when proven, so this is
/// never a public refusal skip and never an admitted scanned-absent view.
/// Shared by the entry check and the empty-maps classifier so the zombie /
/// exiting shape follows exactly the existing exited path.
fn exited_before_discovery(pid: u32) -> String {
    format!("pid {pid} exited before discovery")
}

/// How a successfully read but empty initial maps snapshot classifies.
/// Only a positively identified kernel thread is verified absence;
/// everything unproven keeps the refusal.
enum EmptyMapsClass {
    KernelThread,
    Refuse,
}

/// Classify an initial maps snapshot that read successfully but carried no
/// mappings.
///
/// A kernel thread has no user address space, so its `/proc/<pid>/maps`
/// always reads 0 bytes — verified absence (it can never call a
/// provider), not a refusal. Identification is positive only: the
/// `PF_KTHREAD` flag in `/proc/<pid>/stat` field 9, read under the same
/// pidfd/start-time generation pin as the maps read, so a recycled pid
/// can never be misclassified. A lost generation, or empty maps with no
/// kernel-thread flag and no executable (a zombie or an exiting process),
/// follows the exited path ([`exited_before_discovery`]): an error the
/// engine proves or keeps as loss, never an admitted scanned-absent view
/// and never a public refusal skip. Empty maps with an executable, an
/// unreadable or malformed stat, a stat from another generation, or any
/// other error keeps the refusal (fail closed).
fn classify_empty_maps_snapshot(
    view: &ProcessView,
    io: &mut impl ScanIo,
) -> Result<EmptyMapsClass, String> {
    let stat = match view.run_while_same(|| io.stat_text(view)) {
        Err(_) => return Err(exited_before_discovery(view.pid())),
        Ok(Err(_)) => return Ok(EmptyMapsClass::Refuse),
        Ok(Ok(stat)) => stat,
    };
    let flags = match crate::process::stat_flags_from_stat_text(&stat) {
        Some(flags) => flags,
        None => return Ok(EmptyMapsClass::Refuse),
    };
    // Byte-level generation binding: the stat line must describe the
    // view's own pinned generation. Flags from a recycled pid — however
    // kernel-thread-shaped — refuse instead of classifying.
    let bound = crate::process::start_time_from_stat(&stat)
        .is_ok_and(|start| Some(start) == view.start_time());
    if !bound {
        return Ok(EmptyMapsClass::Refuse);
    }
    if flags & crate::process::PF_KTHREAD != 0 {
        return Ok(EmptyMapsClass::KernelThread);
    }
    // Not a kernel thread: only a missing executable (zombie/exiting)
    // follows the exited path; a live executable keeps the refusal.
    match view.run_while_same(|| io.exe_target(view)) {
        Err(_) => Err(exited_before_discovery(view.pid())),
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(exited_before_discovery(view.pid()))
        }
        Ok(_) => Ok(EmptyMapsClass::Refuse),
    }
}

/// Scan through an already accepted process-generation pin. Capture discovery uses
/// this entry point so one monotonically allocated `ProcessViewId` owns every result.
pub fn scan_process_view(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> Result<ScanOutcome, String> {
    let result = scan_process_view_with_io(request, view, budget, &mut ProcScanIo::new());
    #[cfg(test)]
    crate::first_use_probe::scan_returned(view, true, budget, &result);
    result
}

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

fn scan_process_view_with_io(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
) -> Result<ScanOutcome, String> {
    scan_process_view_with_io_mode(request, view, budget, io, true)
}

/// The real scan over `view` with one scripted maps line and a
/// `/proc/<pid>/mem` open that fails with the no-errno `message` (as
/// `ProcScanIo::open_mem` wraps `with_filesystem` failures), for engine
/// tests that compose the scan's mem classification with the engine's
/// latch decision.
#[cfg(test)]
pub(crate) fn scan_with_wrapped_mem_failure_for_test(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    message: &str,
) -> Result<ScanOutcome, String> {
    struct WrappedMemFailure(String);
    impl ScanIo for WrappedMemFailure {
        type Memory = File;
        fn open_maps(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<Box<dyn Read>> {
            Ok(Box::new(std::io::Cursor::new(
                b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec(),
            )))
        }
        fn open_mem(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<File> {
            Err(std::io::Error::other(self.0.clone()))
        }
        fn final_generation(
            &mut self,
            view: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> Result<(), String> {
            view.run_while_same(|| ())
        }
    }
    scan_process_view_with_io(
        request,
        view,
        budget,
        &mut WrappedMemFailure(message.into()),
    )
}

/// The live exit shape: [`scan_with_wrapped_mem_failure_for_test`]'s
/// scan whose closing bracket the same exit also fails — the re-read of
/// the maps refuses and the final generation check reports the original
/// process gone — so the bracket clears its modules.
/// The scripted maps line names no provider file, so the first read's
/// stashed listing is empty.
#[cfg(test)]
pub(crate) fn scan_with_exit_cut_bracket_for_test(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    message: &str,
) -> Result<ScanOutcome, String> {
    scan_with_exit_cut_bracket_maps_for_test(
        request,
        view,
        budget,
        message,
        b"00400000-00401000 r--p 00000000 08:01 1234 /bin/true\n".to_vec(),
    )
}

/// [`scan_with_exit_cut_bracket_for_test`] with the first read's maps
/// text supplied by the caller.
#[cfg(test)]
pub(crate) fn scan_with_exit_cut_bracket_maps_for_test(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    message: &str,
    maps: Vec<u8>,
) -> Result<ScanOutcome, String> {
    struct ExitCutBracket {
        message: String,
        maps_reads: usize,
        maps: Vec<u8>,
    }
    impl ScanIo for ExitCutBracket {
        type Memory = File;
        fn open_maps(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<Box<dyn Read>> {
            self.maps_reads += 1;
            if self.maps_reads > 1 {
                return Err(std::io::Error::other(
                    "process generation changed before target access",
                ));
            }
            Ok(Box::new(std::io::Cursor::new(self.maps.clone())))
        }
        fn open_mem(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> std::io::Result<File> {
            Err(std::io::Error::other(self.message.clone()))
        }
        fn final_generation(
            &mut self,
            _: &ProcessView,
            _: &mut CaptureWorkBudget,
        ) -> Result<(), String> {
            Err("original process exited during cold filesystem proof".into())
        }
    }
    scan_process_view_with_io(
        request,
        view,
        budget,
        &mut ExitCutBracket {
            message: message.into(),
            maps_reads: 0,
            maps,
        },
    )
}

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

fn scan_process_view_with_io_mode(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
) -> Result<ScanOutcome, String> {
    scan_view_with_examined(request, view, budget, io, scan_memory)
        .map(|(outcome, _, _, _)| outcome)
}

/// Post-read pin check: the export facts read after `before` are trusted only
/// when a fresh pin still matches it. A mismatch refuses with the changed-file
/// retry message; a failed re-pin refuses with the pin's own I/O message so a
/// non-change error is never misdescribed as a change. Fail-safe either way.
fn check_pin_after_read(after: Result<Pin, String>, before: &Pin) -> Result<(), String> {
    match after {
        Ok(pin) if pin == *before => Ok(()),
        Ok(_) => Err("file changed while it was being scanned - retry".into()),
        Err(error) => Err(error),
    }
}

/// Opt-in inventory identity scan. Custody receives the already opened file,
/// never a pathname to reconstruct after the scan has completed.
#[allow(dead_code)]
pub(crate) fn scan_process_view_held(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    custody: &mut super::kernel_identity::ExaminedCustody,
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
fn scan_view_with_custody(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
    custody: &mut super::kernel_identity::ExaminedCustody,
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

fn scan_view_with_examined(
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
fn stripped_deleted_hint_matches(raw_path: &[u8], hints: &[PathBuf]) -> Vec<usize> {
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

/// Sub-stage wall time inside one member scan, accumulated per
/// thread only while `P11SCOPE_STAGE_TIMINGS=1` (the same gate as
/// the stage readout): [maps, open+key guard, held+range guard,
/// provider facts, snapshot reads, table/interface detection].
/// Busy-host diagnosis only; never rendered in any document.
pub(crate) mod substage {
    use std::cell::Cell;
    use std::time::Instant;

    thread_local! {
        static TOTALS: Cell<[u64; 6]> = const { Cell::new([0; 6]) };
        static ENABLED: Cell<Option<bool>> = const { Cell::new(None) };
    }

    pub(crate) fn enabled() -> bool {
        ENABLED.with(|flag| {
            flag.get().unwrap_or_else(|| {
                let on = crate::inspect_system::stage_timings_requested();
                flag.set(Some(on));
                on
            })
        })
    }

    pub(crate) fn add(bucket: usize, start: Instant) {
        if !enabled() {
            return;
        }
        TOTALS.with(|totals| {
            let mut values = totals.get();
            values[bucket] = values[bucket]
                .saturating_add(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX));
            totals.set(values);
        });
    }

    pub(crate) fn take() -> [u64; 6] {
        TOTALS.with(|totals| totals.replace([0; 6]))
    }
}

fn scan_view_examined_mode(
    request: &ScanRequest<'_>,
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    io: &mut impl ScanIo,
    scan_memory: bool,
    mut custody: Option<(&mut super::kernel_identity::ExaminedCustody, u64)>,
) -> Result<(ScanOutcome, Vec<ExaminedObject>, bool, BTreeSet<ObjectKey>), String> {
    // First: consume the engine's held mark for this scan, so each mark
    // is taken exactly once, on every path (even the refusals below).
    // A held view is frozen mid-loader: its empty decode proves no absence.
    let view_held = budget.take_scan_view_held();
    if crate::run::capture_diagnostics_env_on() {
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: decode-scan pid={} held={}",
            request.pid, view_held
        ));
    }
    if request.pid != view.pid() {
        return Err("scan request pid does not match its process view".into());
    }
    if !view.still_the_same() {
        return Err(exited_before_discovery(request.pid));
    }
    let started = Instant::now();
    let pid = request.pid;
    let refused_initial = |reason: String| {
        let mut skipped = vec![scan_skip(
            "capture discovery",
            format!("{INITIAL_MAPS_UNAVAILABLE_REASON}: {reason}"),
        )];
        if capture_scan_reason(&reason) {
            skipped.push(scan_skip("capture discovery", reason));
        }
        (
            ScanOutcome::Scanned {
                modules: Vec::new(),
                skipped,
                scan_ms: started.elapsed().as_millis() as u64,
            },
            Vec::new(),
            false,
            BTreeSet::new(),
        )
    };
    let sub_maps = Instant::now();
    let maps = match acquire_scan_maps(view, budget, io) {
        Ok(maps) => maps,
        Err(error) if error.empty_snapshot => match classify_empty_maps_snapshot(view, io) {
            Ok(EmptyMapsClass::KernelThread) => {
                budget.note_kernel_thread_absence();
                return Ok((
                    ScanOutcome::Scanned {
                        modules: Vec::new(),
                        skipped: Vec::new(),
                        scan_ms: started.elapsed().as_millis() as u64,
                    },
                    Vec::new(),
                    false,
                    BTreeSet::new(),
                ));
            }
            Ok(EmptyMapsClass::Refuse) => return Ok(refused_initial(error.reason)),
            // A zombie leader with one live survivor scans the
            // survivor's maps instead of exiting; every other
            // unproven shape keeps the exact existing error.
            Err(error) => match acquire_cold_survivor_maps(view, budget, io) {
                Some(maps) => maps,
                None => return Err(error),
            },
        },
        Err(error) => return Ok(refused_initial(error.reason)),
    };
    let map_index = match index_maps_or_refuse(&maps, budget) {
        Ok(index) => index,
        Err(reason) => return Ok(refused_initial(reason)),
    };
    // View-collapse fix4: this scan's own provider shape, read from the
    // same initial maps the candidate groups below come from — never a
    // caller-side pre-read, so churn between the sweep and this read
    // cannot credit a shape this scan never saw.
    let own_shape: BTreeSet<ObjectKey> = maps
        .iter()
        .filter(|entry| is_provider_mapping(entry))
        .map(ObjectKey::of)
        .collect();
    substage::add(0, sub_maps);
    let mut modules = Vec::new();
    let mut examined: Vec<ExaminedObject> = Vec::new();
    let mut dependencies = BTreeMap::new();
    let mut skipped = Vec::new();
    // Provider files visited but left with no decoded table because a
    // table-decode admission refused them: the counted remainder gap
    // below names them instead of leaving each file's no-table row to
    // imply its table is missing.
    let mut undecoded_ceiling_files = 0usize;
    let mut foreign_failures: Vec<ForeignOpenFailure> = Vec::new();
    // Group construction also consumes the capture's existing work allowance.
    if let Err(reason) = budget.spend(maps.len() as u64) {
        return Ok(refused_initial(reason.into()));
    }
    // The closing bracket's generation check is bought now, before the
    // scan's work can spend the allowance it would need; a refused
    // reservation stops the view before it acquires memory.
    let Some(mut closing) = ClosingGeneration::reserve(budget) else {
        let reason = budget.stopped_reason().unwrap_or(COLLECTION_STOP_REASON);
        return Ok(refused_initial(reason.into()));
    };
    // `/proc/<pid>/mem` is gated by PTRACE_MODE_ATTACH and Yama; losing it costs the
    // tables, never the object inventory (spec §4.1 step 3). Only an access refusal is
    // a ptrace refusal — a pid that died mid-scan gets its own label.
    let (mem, unavailable) = if scan_memory {
        let mem = match view.run_while_same(|| io.open_mem(view, budget)) {
            Ok(mem) => mem,
            Err(reason) => {
                return Ok(refused_initial(format!(
                    "{SCAN_GENERATION_CHANGED_REASON}: {reason}"
                )));
            }
        };
        // A mem open that proves the whole original process exited
        // takes the exited error path (the engine drops the view
        // silently, like a pid that exited before discovery) instead of
        // latching a global `scan_unavailable`: the ordinary end of a
        // process is never a memory-unreadable loss. The ruling's
        // per-class count for this silent path is owned by MT-EXIT-SCAN
        // and is not the exit ledger's descendant gaps. A short-lived
        // child exiting mid-scan — reaped (`ENOENT`), zombie (`ESRCH`),
        // or churning through the cold-filesystem exit states — must not
        // fail a never-mapped cell, while a live group's refusal stays
        // loud (the pin proves the group, never just its leader).
        if let Err(error) = &mem
            && mem_open_exited_for_view(view, pid, error)
        {
            return Err(exited_before_discovery(pid));
        }
        let unavailable = mem.as_ref().err().map(|error| {
            let (class, publishes) = mem_unavailable(error);
            if class == "ptrace" {
                crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
            }
            if publishes {
                skipped.push(Skipped {
                    subject: mem_open_subject(pid),
                    reason: error.to_string(),
                });
            }
            class
        });
        (mem.ok(), unavailable)
    } else {
        (None, None)
    };

    let mut wanted = request.hooks.names();
    wanted.extend(standard_function_names());
    wanted.sort_unstable();
    wanted.dedup();
    let hint_ids: Vec<Option<(u64, u64)>> =
        request.hints.iter().map(|h| hint_identity(h)).collect();
    let mut hint_matched = vec![false; request.hints.len()];
    // `--exclude-module`: full paths resolve once to observer (device, inode)
    // (follow symlinks, like `--module`); bare names match by basename or ELF
    // soname below. Unresolvable paths match nothing (reported as unmatched
    // by the caller aggregating `budget.excluded()`).
    let exclude_paths: ExcludePaths = budget
        .excludes()
        .iter()
        .filter(|e| e.as_os_str().as_bytes().contains(&b'/'))
        .filter_map(|e| {
            std::fs::metadata(e)
                .ok()
                .map(|m| (e.clone(), m.dev(), m.ino()))
        })
        .collect();
    let exclude_names: ExcludeNames = budget
        .excludes()
        .iter()
        .filter(|e| !e.as_os_str().as_bytes().contains(&b'/'))
        .map(|e| (e.clone(), e.as_os_str().as_bytes().to_vec()))
        .collect();

    let groups = candidate_groups(&maps);
    // One mount-table read serves every object this scan opens (H-3).
    let mut mounts = crate::process::MountTableCache::default();
    // Oldest-unfinished-first: objects an earlier pass left unfinished
    // scan before new ones (stable otherwise), so small new objects
    // cannot starve them. Without unfinished cursors this keeps B-tree
    // order exactly.
    let ordered = budget.order_groups_for_resume(pid, view.start_time(), groups);
    // Staged decode-cursor writes, recorded after the bracket accepts
    // their modules (rejected decodes never ride the bundle).
    let mut pending_cursors: Vec<PendingCursor> = Vec::new();
    // The view's executable image, read once for cursor keys (an exec
    // keeps pid and start time, so the image disambiguates it). One
    // classification readlink per scanned view, like the existing
    // stat/exe classification reads; single-shot scans skip it.
    let mut view_exec: Option<Option<Vec<u8>>> = None;
    // Retire provably ineligible cursors at this scan's own lifecycle
    // boundaries (no new process I/O: the fresh maps and the view's
    // pinned generation prove all three): a reused pid drops its older
    // generations, and objects the maps no longer cover drop theirs.
    // Pids this scan never touches keep theirs until cap pressure or a
    // later scan retires them.
    if budget.resume_armed()
        && let Some(start_time) = view.start_time()
    {
        budget.drop_superseded_decode_cursors(pid, start_time);
        let mapped: BTreeSet<(Device, u64)> = maps
            .iter()
            .map(|entry| (entry.device, entry.inode))
            .collect();
        budget.drop_unmapped_decode_cursors(pid, start_time, &mapped);
    }
    // One mount-namespace plus one root comparison serve every pre-open
    // consult below. Charged: the comparisons are consult work even when
    // no group consults.
    let _ = budget.spend(1);
    let consult_same_mount_ns = preopen_same_mount_ns(view);
    let _ = budget.spend(1);
    let consult_same_root = preopen_same_root(view);
    // A provider object the first read could not open, identify, guard
    // or read: its listing below is then incomplete.
    let mut first_read_lost = false;
    for (key, group) in ordered {
        if budget.scan_stopped() {
            break;
        }
        if budget.check_deadline_now().is_some() {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(scan_skip("capture discovery", reason.into()));
            }
            break;
        }
        // A group with no `/`-rooted pathname (memfd, pseudo-path) is still a real
        // object: it is recorded as skipped rather than silently dropped.
        let named = group
            .iter()
            .find_map(|entry| match map_index.resolve(entry.start) {
                Resolved::File { path, raw_path, .. } => Some((path, raw_path)),
                _ => None,
            });
        let mut usable = match &named {
            Some((MappedPath::Usable(path), _)) => Some(path.clone()),
            _ => None,
        };
        // Path equality is the stronger evidence, so it wins when both hold.
        let matched: Vec<(usize, HintMatch)> = (0..request.hints.len())
            .filter_map(|index| {
                if usable.as_deref() == Some(request.hints[index].as_path()) {
                    Some((index, HintMatch::Path))
                } else if hint_ids[index].is_some_and(|(inode, _)| inode == key.inode) {
                    Some((index, HintMatch::Inode))
                } else {
                    None
                }
            })
            .collect();
        let hinted = !matched.is_empty();
        // A file replaced on disk still renders its old mappings as
        // "<path> (deleted)". A `--module` hint naming that path matches
        // the group, so the scan names the replaced-file gap below
        // instead of reporting the hint as not mapped. The group still
        // has no usable path, so it is never opened or attached.
        let deleted_hint_matched: Vec<usize> = match &named {
            Some((MappedPath::Unusable { reason }, raw_path)) if reason == "deleted mapping" => {
                stripped_deleted_hint_matches(raw_path, request.hints)
            }
            _ => Vec::new(),
        };
        // F5: the exclusion match is evaluated before the `--module` hint
        // filter, so a disjoint `--exclude-module` is recorded as excluded —
        // never misreported as "matched no mapped file" — even for mappings
        // the narrowing skips. A narrowed-out mapping stays silent on every
        // pre-exclusion failure (it was never examined) and skips the scan
        // body once exclusion has been evaluated; with no excludes the old
        // fast path skips it before any open.
        let narrowed_out = !request.hints.is_empty() && !hinted && deleted_hint_matched.is_empty();
        let excludes_present = !exclude_paths.is_empty() || !exclude_names.is_empty();
        if narrowed_out && !excludes_present {
            continue;
        }
        // Path equality in the target view already confirms the hint
        // here. An inode-only candidate confirms only after the gate
        // below accepts it, so an unopenable or refused alias still
        // owes its miss instead of masking it.
        for (index, kind) in &matched {
            if *kind == HintMatch::Path {
                hint_matched[*index] = true;
            }
        }
        // The stripped-path match above is the same verbatim evidence as
        // a Path match: the hint named this mapping.
        for index in &deleted_hint_matched {
            hint_matched[*index] = true;
        }
        let subject = match &named {
            Some((_, raw_path)) => String::from_utf8_lossy(raw_path).into_owned(),
            None => format!(
                "device {}:{} inode {}",
                key.device.major, key.device.minor, key.inode
            ),
        };
        // A file replaced on disk still runs its old bytes while
        // mapped: open the VMA's own file through `map_files` and
        // prove it like-for-like, so a replaced provider joins the
        // ordinary scan body below with its replaced marker still
        // published. Only a proven file joins; a served stranger
        // refuses by name, and an attempt that never produced a
        // provable file (notably an unprivileged EPERM) keeps the
        // exact replaced-file gap below — byte-identical degradation.
        let mut deleted_open: Option<OpenedMappedObject> = None;
        let mut deleted_published: Option<String> = None;
        // A memfd rendering (`/memfd:name (deleted)`) is anonymous
        // memory, never a replaced disk file: it keeps the
        // replaced-file gap below, with no `map_files` attempt.
        let memfd = named.as_ref().is_some_and(|(_, raw_path)| {
            raw_path
                .strip_suffix(b" (deleted)".as_slice())
                .is_some_and(|prefix| prefix.starts_with(b"/memfd:"))
        });
        if usable.is_none()
            && !narrowed_out
            && !memfd
            && let Some((MappedPath::Unusable { reason }, raw_path)) = &named
            && reason == "deleted mapping"
            && group.iter().any(|entry| entry.permissions[2] == b'x')
        {
            match map_files_open_proven(io, view, key, &group, budget, &mut mounts) {
                Ok(opened) => {
                    if let Some(prefix) = raw_path.strip_suffix(b" (deleted)".as_slice()) {
                        deleted_published = Some(subject.clone());
                        usable = Some(PathBuf::from(std::ffi::OsStr::from_bytes(prefix)));
                        deleted_open = Some(opened);
                    }
                }
                Err(MapFilesRefusal::Refused(reason)) => {
                    skipped.push(Skipped {
                        subject: subject.clone(),
                        reason,
                    });
                    first_read_lost = true;
                    continue;
                }
                Err(MapFilesRefusal::Unproven(_)) => {}
            }
        }
        let Some(usable) = usable else {
            if !narrowed_out {
                // A deleted mapping with executable code still mapped is
                // a running copy the scan cannot open or identify — the
                // file on disk was replaced while running — so the skip
                // names the replaced file as loss, never "not loss".
                let reason = match named {
                    Some((MappedPath::Unusable { reason }, _))
                        if reason == "deleted mapping"
                            && group.iter().any(|entry| entry.permissions[2] == b'x') =>
                    {
                        // A running copy that may be a provider: the
                        // first read cannot list it.
                        first_read_lost = true;
                        REPLACED_PROVIDER_REASON.into()
                    }
                    Some((MappedPath::Unusable { reason }, _)) => reason,
                    _ => NO_ABSOLUTE_PATHNAME_REASON.into(),
                };
                skipped.push(Skipped { subject, reason });
            }
            continue;
        };
        let path = usable.display().to_string();
        // Pre-open consult: reuse proven facts for this exact generation
        // without opening it. A hit on a non-provider file synthesizes
        // the examined entry and skips the open, the guards and the
        // parse; anything else (including hook-bearing files, which
        // always re-prove) takes the full path below.
        let mut preopen_key: Option<PreopenFileKey> = None;
        // Hinted and excluded runs evaluate per-file attribution below
        // that needs the open file, so they keep the full path; the
        // consult only skips unhinted, unexcluded examinations.
        if preopen_call_site_eligible(
            deleted_open.is_some(),
            narrowed_out,
            custody.is_some(),
            request.hints.is_empty(),
            exclude_paths.is_empty(),
            exclude_names.is_empty(),
        ) {
            match preopen_consult(
                view,
                key,
                &group,
                &map_index,
                &usable,
                budget,
                consult_same_mount_ns,
                consult_same_root,
            ) {
                PreopenConsult::Skip => {}
                PreopenConsult::Miss(candidate) => {
                    preopen_key = Some(candidate);
                }
                PreopenConsult::Hit(facts, mapped) => {
                    let hit_has_hooks = facts
                        .exports
                        .iter()
                        .any(|(name, _)| request.hooks.abi(name).is_some());
                    if !hit_has_hooks {
                        examined.push(ExaminedObject {
                            key,
                            identity: mapped.identity,
                            key_is_identity: mapped.key_is_identity(key),
                        });
                        continue;
                    }
                }
            }
        }
        let sub_open = Instant::now();
        // A joined replaced file is already open and proven above; every
        // other group opens in the target root (with the fallback).
        let (file, guard_exempt) = match deleted_open {
            Some(opened) => (opened.file, opened.guard_exempt),
            None => match io.open_mapped_object(view, &path, budget) {
                Ok(file) => (file, false),
                Err(failure) => {
                    match open_object_with_map_files_fallback(
                        io,
                        view,
                        failure,
                        key,
                        &group,
                        budget,
                        &mut mounts,
                    ) {
                        Ok(opened) => (opened.file, opened.guard_exempt),
                        Err(failure) => {
                            if !narrowed_out {
                                match failure.foreign_target_root {
                                    Some(root) => foreign_failures.push(ForeignOpenFailure {
                                        subject,
                                        reason: failure.reason,
                                        root,
                                    }),
                                    None => skipped.push(Skipped {
                                        subject,
                                        reason: failure.reason,
                                    }),
                                }
                                first_read_lost = true;
                            }
                            continue;
                        }
                    }
                }
            },
        };
        // Uncollapsed: the inner line is the pinned guard call.
        #[allow(clippy::collapsible_if)]
        if !guard_exempt {
            if let Err(reason) = opened_file_identity_guard(view, &file, key, &mut mounts, budget) {
                if !narrowed_out {
                    skipped.push(Skipped { subject, reason });
                }
                first_read_lost |= !narrowed_out;
                continue;
            }
        }
        substage::add(1, sub_open);
        let sub_guard = Instant::now();
        let held = budget
            .retained_mapped_identity(&file)
            .or_else(|| io.held_identity(&file));
        let mut scanned_identity = held.map(|held| held.identity);
        // The `MappedFile` the module below is built from: the opened
        // file's, or the proven lower file's after a copy-up join. Its
        // key-global proof decides shape credit (fix5 F1).
        let mut module_mapped = held;
        let guarded = match mapped_file_guard(io, view, held, key, &group, budget) {
            Ok(outcome) => outcome,
            Err(reason) => {
                if !narrowed_out {
                    skipped.push(Skipped { subject, reason });
                    first_read_lost = true;
                }
                continue;
            }
        };
        substage::add(2, sub_guard);
        // The attributed hint is also the operator-named signal the
        // planner reads; naming follows the narrowing exactly.
        let (mut named_hint, attributable, refusal) =
            attribute_module_hint(&matched, request.hints, &file, &mut hint_matched);
        if hinted && !attributable {
            skipped.push(Skipped {
                subject,
                reason: refusal
                    .unwrap_or_else(|| "no --module hint could be attributed here".into()),
            });
            first_read_lost = true;
            continue;
        }
        // Evaluated for narrowed-out mappings too (F5), which then skip
        // the scan body.
        match evaluate_excludes(
            &path,
            &file,
            hinted,
            &subject,
            pid,
            &exclude_paths,
            &exclude_names,
            budget,
        ) {
            ExcludeDecision::Keep => {}
            ExcludeDecision::Excluded => continue,
            ExcludeDecision::Contradiction(reason) => return Err(reason),
        }
        if narrowed_out {
            continue;
        }
        // The key's (device, inode) is the maps identity the guard
        // above validated against the opened file.
        let sub_facts = Instant::now();
        let mut facts = match provider_facts_for(&file, key, &wanted, budget) {
            Ok(facts) => facts,
            Err(reason) => {
                skipped.push(Skipped { subject, reason });
                first_read_lost = true;
                continue;
            }
        };
        // The decode-cursor file key for the winning file (re-pointed at
        // the proven lower file after a copy-up join below): `None`
        // scans fresh every pass, never worse than no cursor.
        let mut cursor_file_key = cursor_file_key_for(&file, key, budget);
        substage::add(3, sub_facts);
        let mut hook_exports: Vec<String> = facts
            .exports
            .iter()
            .filter(|(name, _)| request.hooks.abi(name).is_some())
            .map(|(name, _)| name.clone())
            .collect();
        let mut getter_object = hook_exports.is_empty() && budget.scans_getter_object(&file);
        if request.hints.is_empty() && hook_exports.is_empty() && !getter_object {
            // Opened, identified, and read: examined, and not a provider.
            if let Some(held) = held {
                offer_examined_file(&mut examined, &mut custody, key, held, file, budget);
            }
            // Warm the pre-open consult: proven non-provider facts under
            // the pre-open key. Overlay-unproven files resolve later via
            // the witness, so only cleanly guarded examinations store;
            // hook-bearing files never store (their hits fall through to
            // a fresh proof below).
            if let Some((candidate, now_ns)) =
                preopen_should_store(preopen_key, guarded, crate::attach::monotonic_ns())
            {
                budget.note_preopen_facts(
                    candidate,
                    PreopenEntry {
                        facts: facts.clone(),
                        stored_ns: now_ns,
                    },
                );
            }
            continue;
        }
        let same_file_loads = duplicate_exec_load_count(&group);
        // A provider file the guard could not prove needs the kernel
        // witness before its row joins: one query over the group's first
        // witness-requiring range. A same-file verdict joins the held
        // file; an other-file verdict falls back to the mount-table
        // lower candidates (the copy-up shape), and anything else —
        // or no proven lower — refuses with the finite gap, never a
        // join, except an unavailable witness under scoped collection,
        // which degrades to publish-with-gap below. Files that prove
        // not to be providers (above) never spend witness work.
        let mut pre_copy_up: Option<u32> = None;
        // Scoped (cgroup) collection is userspace-only by design: the
        // kernel witness never runs there, so without a degrade step
        // every overlay provider would refuse and the inventory would
        // publish an empty view. An unavailable witness degrades to
        // publish-with-gap below (the named reason stands, PARTIAL
        // coverage downstream, no proof claimed); every decisive
        // refusal — proven another file, budget exhaustion, anchor
        // failure — keeps refusing, and unscoped scans keep
        // fail-closed too.
        let mut witness_unproven = false;
        if let (GuardOutcome::UnprovenOverlay { range }, Some(held)) = (guarded, held) {
            match witness_join_with_copyup(
                io,
                view,
                &file,
                &held,
                key,
                range,
                Path::new(&path),
                budget,
            ) {
                Err(reason) => {
                    if !(budget.has_collection_work() && witness_unavailable_refusal(&reason)) {
                        skipped.push(Skipped { subject, reason });
                        first_read_lost = true;
                        continue;
                    }
                    witness_unproven = true;
                    skipped.push(Skipped {
                        subject: subject.clone(),
                        reason,
                    });
                }
                Ok(CopyUpJoin::Held) => {}
                Ok(CopyUpJoin::LowerProven(proof)) => {
                    // The stale shape with a proven lower file: this
                    // process runs the lower bytes, so everything
                    // file-derived is re-derived from the proven lower
                    // file — upper offsets are never reused.
                    // The stale shape with a proven lower file re-derives
                    // everything file-derived from that file through the
                    // shared metered resolve on this scan's budget.
                    let lower_key = match lower_proven_key(&proof.file, budget) {
                        Ok(lower_key) => lower_key,
                        Err(reason) => {
                            skipped.push(Skipped { subject, reason });
                            first_read_lost = true;
                            continue;
                        }
                    };
                    let lower_facts =
                        match provider_facts_for(&proof.file, lower_key, &wanted, budget) {
                            Ok(lower_facts) => lower_facts,
                            Err(reason) => {
                                skipped.push(Skipped { subject, reason });
                                first_read_lost = true;
                                continue;
                            }
                        };
                    // The joined lower file is the object this module now
                    // describes: the cursor follows it too.
                    cursor_file_key = cursor_file_key_for(&proof.file, lower_key, budget);
                    let lower_hooks: Vec<String> = lower_facts
                        .exports
                        .iter()
                        .filter(|(name, _)| request.hooks.abi(name).is_some())
                        .map(|(name, _)| name.clone())
                        .collect();
                    // The joined lower file is the object this module now
                    // describes: the getter-object decision follows it, or
                    // the no-table remedy below would judge the upper file.
                    let lower_getter_object =
                        lower_hooks.is_empty() && budget.scans_getter_object(&proof.file);
                    if request.hints.is_empty() && lower_hooks.is_empty() && !lower_getter_object {
                        // Opened, identified, and read: examined, and not
                        // a provider.
                        offer_examined_file(
                            &mut examined,
                            &mut custody,
                            key,
                            proof.mapped,
                            proof.file,
                            budget,
                        );
                        continue;
                    }
                    let (lower_hint, lower_attributable, lower_refusal) = attribute_module_hint(
                        &matched,
                        request.hints,
                        &proof.file,
                        &mut hint_matched,
                    );
                    if hinted && !lower_attributable {
                        skipped.push(Skipped {
                            subject,
                            reason: lower_refusal.unwrap_or_else(|| {
                                "no --module hint could be attributed here".into()
                            }),
                        });
                        first_read_lost = true;
                        continue;
                    }
                    match evaluate_excludes(
                        &path,
                        &proof.file,
                        hinted,
                        &subject,
                        pid,
                        &exclude_paths,
                        &exclude_names,
                        budget,
                    ) {
                        ExcludeDecision::Keep => {}
                        ExcludeDecision::Excluded => continue,
                        ExcludeDecision::Contradiction(reason) => return Err(reason),
                    }
                    facts = lower_facts;
                    hook_exports = lower_hooks;
                    getter_object = lower_getter_object;
                    named_hint = lower_hint;
                    scanned_identity = Some(proof.mapped.identity);
                    module_mapped = Some(proof.mapped);
                    pre_copy_up = Some(proof.candidate);
                }
            }
        }
        let ElfExportFacts {
            abi,
            exports,
            getter_present,
            witness_fault,
            excluded_anchor_ranges,
        } = facts;
        let layout = target_layout(abi);
        // The operator-named signal is the narrowing's own attribution: the
        // first matched hint the alias gate accepted above. Recorded only;
        // the planner reads it for the operator-named closure exception.
        let module_hint = named_hint;
        let mut module = ScannedModule {
            // Fail closed: no attempt is claimed until the module
            // actually enters the memory-backed table sweep below
            // (metadata-only scans and mem-unavailable pushes never
            // get there). Only the sweep entry originates `true`.
            table_decode_attempted: false,
            // Fix5 F1: key-global proof for shape credit — without it a
            // same-key different file (Btrfs subvolumes) must not credit.
            key_is_identity: module_mapped.is_some_and(|mapped| mapped.key_is_identity(key)),
            module_hint,
            mapped_identity: scanned_identity,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key,
            double_loaded: same_file_loads >= 2,
            same_file_loads,
            pre_copy_up,
            // A joined replaced file publishes its replaced marker:
            // `-v`/JSON name the running copy this scan examined.
            path: deleted_published.unwrap_or(path),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(abi),
            exports: hook_exports,
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let dependency = dependencies.entry(key).or_insert_with(|| ScanDependencies {
            inventory: group.clone(),
            ..ScanDependencies::default()
        });
        // Per-module completeness for the sole-table gate: snapshot the
        // truncating signals before this module's tables scan. A module that
        // never scans (no mem, allowance exhausted, or stopped) keeps
        // `tables_scan_finished` false.
        let refusals_before_module = budget.refusal_counts();
        let stop_before_module = budget.stopped_reason();
        let skipped_before_module = skipped.len();
        let Some(mem) = &mem else {
            modules.push(module);
            continue;
        };

        // Tables live in readable data pages: r-- (.data.rel.ro after RELRO) and rw-.
        let data: Vec<&MapEntry> = group
            .iter()
            .filter(|entry| entry.permissions[0] == b'r' && entry.permissions[2] != b'x')
            .copied()
            .collect();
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
                        view_exec = resume_view_exec(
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
                        && (!cursor.validated || cursor_targets_match(&cursor.targets, &map_index))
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
                    let carried =
                        match reprove_cached_table(layout, table, &extent, &map_index, budget) {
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
                        &map_index,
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
                continue;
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
                        version_word: u64::from(table.version.0)
                            | (u64::from(table.version.1) << 8),
                        usable: table.decoded_slot_count(),
                    });
                }
            }
            let mut carried_tables: Vec<ScannedTable> =
                Vec::with_capacity(cursor.cached_tables.len());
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
                let carried = match reprove_cached_table(layout, table, &extent, &map_index, budget)
                {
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
                continue;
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
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: no_table_found_reason(&module.path, hinted),
                });
            }
            // Fully decoded (validated), regardless of pass stops: the
            // re-emit is complete even when the pass stopped elsewhere.
            // An unproven witness still withholds finished-ness.
            module.tables_scan_finished = !witness_unproven;
            // A completed decode proved unstopped on an earlier pass: the
            // replay carries it clear, witness or not.
            module.tables_decode_stopped = false;
            modules.push(module);
            continue;
        }
        // ATTEMPT-PRODUCER: past the mem gate and the replay branch,
        // this module enters the memory-backed table sweep with live
        // mem — the single site that originates a decode attempt
        // (even a zero-byte completion entered the sweep; the
        // large-empty twin pins that shape). Stops and refusals past
        // here still count as attempted; mem-absent pushes never
        // arrive.
        module.table_decode_attempted = true;
        // Decode frontiers: resume partial progress, else start fresh.
        let mut frontier_tables = SweepFrontier {
            snapshot: 0,
            word: 0,
        };
        let mut frontier_ifaces = SweepFrontier {
            snapshot: 0,
            word: 0,
        };
        let mut resume_anchors = None;
        let mut cached_tables = Vec::new();
        let mut cached_ifaces = Vec::new();
        // A resumed pass that owes its tables prefix a re-proof and
        // has finished advancing re-sweeps the TABLES sweep from word
        // zero: bytes its earlier passes read pre-proof are re-read now
        // that the layout has proven stable. Mid-advance passes keep
        // advancing (never stall for re-proof), so tight shapes converge
        // with one extra pass; the interface sweep is untouched by the
        // debt and keeps its resumed progress. The staged frontier below
        // keeps progress, so the re-sweep never moves a cursor backward.
        // Held passes don't reset: frozen bytes re-prove nothing.
        let mut tables_reproving: Option<SweepFrontier> = None;
        let mut progress_tables = frontier_tables;
        if let Some(cursor) = &resumed {
            frontier_tables = cursor.tables;
            frontier_ifaces = cursor.interfaces;
            resume_anchors = cursor.anchors.clone();
            cached_tables = cursor.cached_tables.clone();
            cached_ifaces = cursor.cached_interfaces.clone();
            progress_tables = frontier_tables;
            if let (Some(target), false) = (cursor.tables_reprove_below, view_held)
                && frontier_tables.snapshot >= data.len()
            {
                frontier_tables = SweepFrontier {
                    snapshot: 0,
                    word: 0,
                };
                tables_reproving = Some(target);
            }
        }
        // Cross-pass repeat recognition: the resumed sweeps re-examine
        // the read overlap, so cached rows re-decode there. Admit their
        // identities up front (bypassing the retained ceilings exactly
        // like in-pass repeats), so re-decoded cached rows stay free
        // and cannot starve genuinely new rows behind them. Rows
        // without a file identity skip this and re-admit normally.
        for table in &cached_tables {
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
        for interface in &cached_ifaces {
            let table = interface.table.and_then(|index| cached_tables.get(index));
            if let Some(table) = table
                && let Some(id) = observed_interface_identity(
                    table,
                    interface.name_class,
                    &interface.name_private,
                    interface.flags,
                    &map_index,
                    Some(view.id()),
                    budget,
                )
            {
                budget.note_resumed_interface_admitted(id);
            }
        }
        // v0.8.0: no whole-size gate on the data range. The chunked
        // mapping reads below enforce the allowances incrementally, so a
        // large data range degrades through the I/O ceiling's named gap
        // (one object still never aborts the scan).
        let sub_tables = Instant::now();
        // Snapshots fully swept by both sweeps are not re-read: their
        // tables are cached and their bytes were examined. The resumed
        // snapshot itself re-reads from the byte frontier minus one
        // max-table overlap, so candidates spanning the previous read's
        // end still decode; later snapshots read whole.
        let width = layout.word_bytes();
        // Word-aligned (rounded up): the continuation read and the sweep
        // below both step whole words from it.
        let resume_overlap = table_bytes(layout, 104)
            .unwrap_or(width.saturating_mul(105))
            .div_ceil(width)
            .saturating_mul(width);
        let read_from = frontier_tables.snapshot.min(frontier_ifaces.snapshot);
        let frontier_byte = |frontier: SweepFrontier, data_idx: usize| {
            (frontier.snapshot == data_idx).then(|| (frontier.word as usize).saturating_mul(width))
        };
        let mut snapshots: Vec<DataSnapshot> = Vec::with_capacity(data.len());
        let mut operation_bytes = 0u64;
        let mut io_exhausted = false;
        let mut data_stopped_short = false;
        for (data_idx, entry) in data.iter().enumerate() {
            if data_idx < read_from {
                continue;
            }
            let read_start = if data_idx == read_from {
                frontier_byte(frontier_tables, data_idx)
                    .into_iter()
                    .chain(frontier_byte(frontier_ifaces, data_idx))
                    .min()
                    .unwrap_or(0)
                    .saturating_sub(resume_overlap)
            } else {
                0
            };
            let (bytes, short, exhausted) =
                read_mapping_from(mem, entry, read_start, budget, &mut operation_bytes);
            // A zero-length read against a provably exited group names
            // the exit exactly: the mapping vanished with its process.
            // The byte counts stay — they say how much went
            // unexamined. The proof is whole-group only (see
            // `zero_read_names_exit`): an unproven group — a fallback
            // pin, a live member, an exhausted proof budget, a reused
            // pid — keeps the read wording.
            let short = match short {
                Some(reason)
                    if !exhausted
                        && reason.contains(ZERO_READ_CAUSE)
                        && zero_read_names_exit(view) =>
                {
                    Some(reason.replace(ZERO_READ_CAUSE, ZERO_READ_EXIT_CAUSE))
                }
                short => short,
            };
            // Bytes past a failed read were never examined; saying nothing here would
            // present a partial decode as a complete one.
            let short_here = short.is_some();
            if short_here {
                data_stopped_short = true;
            }
            if let Some(reason) = short {
                skipped.push(scan_skip(&module.path, reason));
            }
            // A stop already reported elsewhere still truncates this
            // snapshot: only bytes actually read were examined.
            let truncated = short_here || exhausted;
            let base = entry.start.saturating_add(read_start as u64);
            snapshots.push(DataSnapshot {
                index: data_idx,
                base,
                bytes,
                truncated,
                read_start,
            });
            if exhausted {
                io_exhausted = true;
                break;
            }
        }
        substage::add(4, sub_tables);
        let sub_tables = Instant::now();
        let mut new_tables = Vec::new();
        let mut swept_tables = 0u64;
        for shot in &snapshots {
            // Fully table-swept on earlier passes (read for the
            // interface sweep): skip without charges.
            if shot.index < frontier_tables.snapshot {
                continue;
            }
            let evidence = ObjectExports {
                object: key,
                symbols: &exports,
                getter_present,
                witness_fault,
            };
            let start_word = if shot.index == frontier_tables.snapshot {
                let (resume, start) = super::scan_pass::sweep_resume_words(
                    frontier_tables.word,
                    shot.read_start,
                    width,
                    (resume_overlap / width) as u64,
                );
                budget.set_table_resume(resume, resume_anchors.clone());
                start
            } else {
                0
            };
            let (tables, exhausted) = detect_tables_with_clock(
                layout,
                &shot.bytes,
                shot.base,
                &map_index,
                budget,
                Some(&evidence),
                &excluded_anchor_ranges,
                crate::attach::monotonic_ns,
            );
            let (swept, finished) = budget.take_table_swept();
            swept_tables += swept;
            if let Some(anchors) = budget.take_table_anchors_out() {
                resume_anchors = Some(anchors);
            }
            // Advance the frontier over fully examined words; a snapshot
            // left incomplete (a stop, a cardinality break, or a read
            // that stopped short of the mapping end) holds the frontier
            // at the first unread word. A resumed pass defers later
            // snapshots to the next pass, when the budget (and the
            // per-pass admission caps) are fresh; a single-shot pass
            // keeps the historical traversal and sweeps on without
            // moving the held frontier (its frontiers are unrecorded).
            let finished = finished && !shot.truncated;
            if shot.index == frontier_tables.snapshot {
                if finished {
                    frontier_tables.snapshot += 1;
                    frontier_tables.word = 0;
                } else {
                    frontier_tables.word = start_word.saturating_add(swept);
                }
            }
            dependency.retain_tables(&tables, &shot.bytes, shot.base, layout, &map_index, budget);
            // A resumed frontier word is re-examined (breaks exclude
            // it), so a repeat of a cached table decodes again: dedup
            // keeps each table once.
            for table in tables {
                if !cached_tables.contains(&table) && !new_tables.contains(&table) {
                    new_tables.push(table);
                }
            }
            skipped.extend(
                exhausted
                    .into_iter()
                    .map(|reason| scan_skip(&module.path, reason)),
            );
            if snapshot_defers_to_next_pass(finished, budget) {
                break;
            }
            if budget.scan_stopped() {
                break;
            }
        }
        module.interfaces = std::mem::take(&mut cached_ifaces);
        module.tables = merge_resumed_module_tables(
            std::mem::take(&mut cached_tables),
            new_tables,
            &mut module.interfaces,
            layout,
        );
        // A re-prove pass that recovered tables re-examines the interface
        // sweep from word zero: earlier passes walked those bytes with no
        // tables to link against, so only a re-walk with the recovered
        // tables links them. The sweep below stages its natural reach, so
        // a stopped re-examination resumes as an ordinary sweep (tables
        // run first, so their coverage never starves for this).
        if tables_reproving.is_some() && !module.tables.is_empty() {
            frontier_ifaces = SweepFrontier {
                snapshot: 0,
                word: 0,
            };
        }
        // Proof carried forward for an empty decode: a first sighting
        // owes re-proof of everything it read; a re-prove pass clears the
        // debt once it covers the owed prefix (a short re-sweep keeps it
        // — the same budget covers more without the first pass's prologue
        // work, so coverage is deterministic); a frozen pass re-owes
        // everything swept so far, since its bytes prove nothing.
        // Decoded tables prove their bytes outright, but a running
        // re-prove still owes its whole target: the tables may sit below
        // a stopped-short reach. An empty decode completes only once the
        // debt clears: never from a first sighting, never while held, and
        // never over a prefix some earlier pass read pre-proof. A
        // re-prove pass stages its resumed progress (not its re-swept
        // reach): the union of the just re-proven prefix with the
        // stably-read suffix is proven, so no re-advance is owed.
        // Unarmed finished-ness is the sole-gate input and still completes
        // (the engine's prompt rescan, not a cursor, revisits it there);
        // only the verified-absence row withholds there.
        let mut staged_tables = frontier_tables;
        if tables_reproving.is_some() {
            staged_tables = progress_tables;
        }
        let tables_reprove_below = if !module.tables.is_empty()
            && tables_reproving.is_none_or(|target| frontier_tables >= target)
        {
            None
        } else if resumed.is_none() {
            Some(frontier_tables)
        } else if view_held {
            match resumed
                .as_ref()
                .and_then(|cursor| cursor.tables_reprove_below)
            {
                Some(owed) => Some(owed.max(frontier_tables)),
                None => Some(frontier_tables),
            }
        } else if let Some(target) = tables_reproving {
            if frontier_tables >= target {
                None
            } else {
                Some(target)
            }
        } else {
            resumed
                .as_ref()
                .and_then(|cursor| cursor.tables_reprove_below)
        };
        let withhold_complete =
            budget.resume_armed() && (view_held || tables_reprove_below.is_some());
        let row_suppressed = view_held || withhold_complete;
        if budget.scan_stopped() {
            // Stage before leaving: the stop is exactly what the next
            // pass resumes from (no new interfaces: their sweep never
            // ran, but earlier passes' cached ones still re-emit above).
            // A stopped module is never complete. The bracket below
            // decides whether this staging records.
            // The interface sweep never ran here: carried hints ride
            // through unstaged-linking, plus anything recorded so far.
            let mut stopped_unlinked = resumed
                .as_ref()
                .map(|cursor| cursor.unlinked.clone())
                .unwrap_or_default();
            for address in budget.take_unlinked_triples() {
                if !stopped_unlinked.contains(&address) {
                    stopped_unlinked.push(address);
                }
            }
            // The interface sweep never ran on this path: its frontier
            // keeps whatever the resumed cursor carried. Tables stage
            // the re-prove progress (not the re-swept reach).
            pending_cursors.push(PendingCursor {
                key: cursor_key,
                module_key: key,
                fingerprint,
                tables: staged_tables,
                ifaces: frontier_ifaces,
                tables_reprove_below,
                anchors: resume_anchors.clone(),
                decoded_tables: module.tables.clone(),
                decoded_ifaces: module.interfaces.clone(),
                targets: dependency.targets.values().copied().cloned().collect(),
                swept_tables,
                swept_ifaces: 0,
                data_len: data.len(),
                complete: false,
                unlinked: stopped_unlinked,
            });
            if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
                undecoded_ceiling_files += 1;
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: undecoded_file_reason(budget),
                });
            }
            if crate::run::capture_diagnostics_env_on() {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: decode-staged module={:?} tables={} finished={} complete=false withheld={} row_suppressed={} stopped=true",
                    module.path,
                    module.tables.len(),
                    module.tables_scan_finished,
                    withhold_complete,
                    row_suppressed,
                ));
            }
            // A stopped module sets the decode stop verdict: the stop proves
            // no absence, so the backstop owes it no row.
            module.tables_decode_stopped = true;
            modules.push(module);
            break;
        }
        let mut new_ifaces = Vec::new();
        let mut swept_ifaces = 0u64;
        for shot in &snapshots {
            // Fully interface-swept on earlier passes: skip without
            // charges (the snapshot was read for the table sweep).
            if shot.index < frontier_ifaces.snapshot {
                continue;
            }
            let start_word = if shot.index == frontier_ifaces.snapshot {
                let (resume, start) = super::scan_pass::sweep_resume_words(
                    frontier_ifaces.word,
                    shot.read_start,
                    width,
                    (resume_overlap / width) as u64,
                );
                budget.set_iface_resume(resume);
                start
            } else {
                0
            };
            let (interfaces, exhausted) = scan_interfaces_for_layout(
                layout,
                &shot.bytes,
                shot.base,
                mem,
                &module.tables,
                &map_index,
                key,
                budget,
                &mut operation_bytes,
                Some(view.id()),
            );
            let (swept, finished) = budget.take_iface_swept();
            swept_ifaces += swept;
            // Like the table sweep: a truncated snapshot holds the
            // frontier at its first unread word; resumed passes defer
            // the rest, single-shot passes sweep on detached.
            let finished = finished && !shot.truncated;
            if shot.index == frontier_ifaces.snapshot {
                if finished {
                    frontier_ifaces.snapshot += 1;
                    frontier_ifaces.word = 0;
                } else {
                    frontier_ifaces.word = start_word.saturating_add(swept);
                }
            }
            // A resumed frontier word is re-examined, so a repeat of a
            // cached interface decodes again: dedup (index-blind; the
            // shared loop below re-indexes) keeps each interface once.
            // The cached rows already moved into `module.interfaces`
            // above, so that is the dedup baseline (the taken
            // `cached_ifaces` binding is empty from here on).
            for interface in interfaces {
                if !module
                    .interfaces
                    .iter()
                    .any(|known| same_interface(known, &interface))
                    && !new_ifaces
                        .iter()
                        .any(|known| same_interface(known, &interface))
                {
                    new_ifaces.push(interface);
                }
            }
            let interface_io_exhausted = exhausted.iter().any(|reason| reason == IO_CEILING_REASON);
            skipped.extend(
                exhausted
                    .into_iter()
                    .map(|reason| scan_skip(&module.path, reason)),
            );
            if snapshot_defers_to_next_pass(finished, budget) {
                break;
            }
            if interface_io_exhausted {
                io_exhausted = true;
                break;
            }
            if budget.scan_stopped() {
                break;
            }
        }
        module.interfaces.extend(new_ifaces);
        // Link carried triple hints against this pass's final tables:
        // triples an earlier pass examined before their table decoded
        // re-read from current memory and link now (or stay carried).
        // The sweep above and this step share the one admission rule.
        let mut triple_candidates = resumed
            .as_ref()
            .map(|cursor| cursor.unlinked.clone())
            .unwrap_or_default();
        for address in budget.take_unlinked_triples() {
            if !triple_candidates.contains(&address) {
                triple_candidates.push(address);
            }
        }
        let (unlinked_remaining, link_io_exhausted) = link_carried_triples(
            layout,
            mem,
            &module.tables,
            &mut module.interfaces,
            &map_index,
            key,
            budget,
            &mut operation_bytes,
            Some(view.id()),
            triple_candidates,
            &mut skipped,
            &module.path,
        );
        if link_io_exhausted {
            io_exhausted = true;
        }
        substage::add(5, sub_tables);
        for (index, interface) in module.interfaces.iter_mut().enumerate() {
            interface.index = index;
        }
        // A module that yielded nothing is owed an answer, whoever decided it was a
        // provider: an operator who named it with `--module`, or this scan itself,
        // which classified it by its exports and will report it in `discovery[]` and
        // `capture.modules[]` as a module the capture observed. Without this the
        // gap has nothing to show — no entry to skip, no attach to fail, no counter.
        // A ceiling-refused file gets the plain ceiling row instead: no
        // disappearance is proven, and the no-table manifest remedy cannot
        // help a ceiling. The row stays even when mapping reads exhausted
        // or the scan stopped mid-module — the counted gap below names the
        // file (data-always) — matching the stop-break site above. Only
        // the genuine no-table row needs an unstopped scan: a stop proves
        // no absence. It also needs a complete snapshot: when any data
        // mapping stopped short — zero bytes or a partial read followed
        // by a zero stop — the per-mapping partial rows above already name
        // each failure, and the no-table marker would claim a verified
        // absence from a truncated snapshot. A module with no data
        // mappings at all keeps its row — all zero bytes of its
        // file-backed data were examined. A multi-pass proof can
        // complete on a pass that reads nothing fresh (both frontiers
        // already at end, the debt cleared on an earlier stopped pass):
        // the cleared debt is the whole-region proof, so the row files
        // from the accumulated proof, not from fresh bytes. A first
        // sighting or frozen pass always owes its debt, so this arm
        // never fires unproven. A held or otherwise unconfirmed empty
        // decode files nothing yet: the absence is unverified, and the
        // later rescan (or the render backstop) names it instead.
        let snapshot_bytes: usize = snapshots.iter().map(|shot| shot.bytes.len()).sum();
        if module.tables.is_empty() {
            if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: undecoded_file_reason(budget),
                });
            } else if !io_exhausted
                && !budget.scan_stopped()
                && !(getter_object && !hinted)
                && !data_stopped_short
                && !row_suppressed
                && (data.is_empty() || snapshot_bytes > 0 || tables_reprove_below.is_none())
            {
                // A getter manifest's program object with no file-backed
                // table is no loss: its getter hooks publish a runtime
                // table, and an unreturned getter names its own cause.
                skipped.push(Skipped {
                    subject: module.path.clone(),
                    reason: no_table_found_reason(&module.path, hinted),
                });
            }
        }
        // The sole-table gate's "exactly one" needs a finished scan: no
        // truncating skip, I/O exhaustion, stop or refusal on this module.
        // The benign no-table skip above never truncates, so an empty module
        // from a complete scan still finishes (it refuses sole by count).
        let truncated = skipped[skipped_before_module..]
            .iter()
            .any(|skip| scan_skip_truncates(&skip.reason));
        let decode_finished = !io_exhausted
            && !truncated
            && budget.refusal_counts() == refusals_before_module
            && stop_before_module.is_none()
            && budget.stopped_reason().is_none();
        module.tables_scan_finished = decode_finished && !witness_unproven && !withhold_complete;
        // The table-gap backstop's exclusion verdict: the pre-withhold
        // stop above. An unproven (held, re-prove-debt) decode leaves it
        // clear — only a stop, exhaustion, short read or refusal sets
        // it, matching the no-table row's own exclusions.
        module.tables_decode_stopped = !decode_finished;
        // Stage this object's decode cursor: the next pass resumes from
        // these frontiers instead of restarting. Completeness is the
        // unstopped verdict just proved — full acquisition, decoding and
        // validation — never bare frontier arithmetic. An unavailable
        // witness is not unfinished decoding: no later pass decodes
        // more, the replay re-derives the witness gap on every pass and
        // withholds finished-ness there, so the cursor completes and the
        // view holds no scan in progress. The bracket below decides
        // whether this staging records.
        if crate::run::capture_diagnostics_env_on() {
            let _ = crate::sink::try_stderr_line(&format!(
                "p11scope: decode-staged module={:?} tables={} finished={} complete={} withheld={} row_suppressed={}",
                module.path,
                module.tables.len(),
                module.tables_scan_finished,
                decode_finished && !withhold_complete,
                withhold_complete,
                row_suppressed,
            ));
        }
        pending_cursors.push(PendingCursor {
            key: cursor_key,
            module_key: key,
            fingerprint,
            tables: staged_tables,
            ifaces: frontier_ifaces,
            tables_reprove_below,
            anchors: resume_anchors.clone(),
            decoded_tables: module.tables.clone(),
            decoded_ifaces: module.interfaces.clone(),
            targets: dependency.targets.values().copied().cloned().collect(),
            swept_tables,
            swept_ifaces,
            data_len: data.len(),
            complete: decode_finished && !withhold_complete,
            unlinked: unlinked_remaining,
        });
        if module_refused_undecoded(&module, refusals_before_module, budget.refusal_counts()) {
            undecoded_ceiling_files += 1;
        }
        modules.push(module);
    }

    // One named, counted gap for every visited provider file the table
    // ceiling left undecoded. Each such file already carries its plain
    // per-file ceiling row above; this summary names the remainder the
    // scan could not decode. Files never visited fall under the stop gap
    // instead — the scan cannot know whether they are providers.
    if undecoded_ceiling_files > 0 {
        skipped.push(scan_skip(
            UNDECODED_GAP_SUBJECT,
            undecoded_files_reason(undecoded_ceiling_files, budget),
        ));
    }

    skipped.extend(foreign_root_skips(foreign_failures));

    for (hint, matched) in request.hints.iter().zip(hint_matched) {
        if !matched {
            skipped.push(Skipped {
                subject: hint.display().to_string(),
                reason: HINT_NOT_MAPPED_REASON.into(),
            });
        }
    }

    // No pending module escapes until the second complete snapshot, dependency
    // comparisons and final generation check have all succeeded. A failed bracket
    // remains an explicit occurrence even when a later scan or manifest attaches.
    // The one exception is a non-work budget-starved bracket over a live
    // view (below): decoded modules publish with the failure named,
    // never silently dropped. A work-starved bracket clears instead.
    // Each module's check verdict, outside the closure so a later starved
    // step cannot throw a proven change away: `Some(false)` is a module
    // the check itself proved changed, `Some(true)` passed, `None` never
    // ran (the bracket starved first).
    // A mem open that failed as an exit keeps this first read's provider
    // listing for the engine's exit-rescan record: the same exit usually
    // fails the closing bracket below, which clears the modules. The
    // listing is complete only when no provider object was lost and no
    // work stop cut the read; otherwise the stash says unknown. Modules
    // a later bracket drops (or clears) stay listed: they were mapped.
    if unavailable == Some("gone") {
        let complete = !first_read_lost && !budget.scan_stopped();
        budget.exit_rescans_mut().stash_first_read(
            pid,
            complete.then(|| modules.iter().map(|module| module.key).collect()),
        );
    }
    let mut bracket_verdicts: Vec<Option<bool>> = vec![None; modules.len()];
    let validation = (|| {
        let maps_b = acquire_scan_maps(view, budget, io).map_err(|error| error.reason)?;
        let index_b = index_maps_or_refuse(&maps_b, budget)?;
        budget.spend(maps_b.len() as u64).map_err(str::to_owned)?;
        let groups_b = candidate_groups(&maps_b);
        let mut accepted = Vec::with_capacity(modules.len());
        for (index, module) in modules.iter().enumerate() {
            let verdict = dependencies[&module.key]
                .validate(module, &index_b, &groups_b, budget)
                .map_err(str::to_owned)?;
            bracket_verdicts[index] = Some(verdict);
            accepted.push(verdict);
        }
        if let Some(reason) = budget.stopped_now() {
            return Err(reason.into());
        }
        Ok::<_, String>(accepted)
    })();
    let generation = io.final_generation(view, budget);
    match (validation, generation) {
        (Ok(accepted), Ok(())) => {
            modules = modules
                .into_iter()
                .zip(accepted)
                .filter_map(|(module, accepted)| {
                    if accepted {
                        // Validated: the staged frontier and rows record.
                        record_pending_cursor(budget, &pending_cursors, &module.key);
                        Some(module)
                    } else {
                        // Proven mapping change: the candidate decode is
                        // discarded (rows and frontier alike), never
                        // carried as a resume point for shifted bytes.
                        skipped.push(scan_skip(&module.path, MAPPING_CHANGED_REASON.into()));
                        budget.drop_stale_decode_cursors(pid, module.key.device, module.key.inode);
                        None
                    }
                })
                .collect();
        }
        (validation, generation) => {
            if let Err(ref reason) = validation {
                skipped.push(scan_skip(
                    "capture discovery",
                    format!("{FINAL_MAPS_UNAVAILABLE_REASON}: {reason}"),
                ));
            }
            if let Err(ref reason) = generation {
                skipped.push(scan_skip(
                    "capture discovery",
                    format!("{SCAN_GENERATION_CHANGED_REASON}: {reason}"),
                ));
            }
            // A budget-starved bracket other than a work-starved one keeps
            // what the scan decoded: the budget bought a full allowance
            // of decode work and only the re-validation ran dry, so the
            // decoded modules publish with the bracket failure named
            // above — never an empty view (owner data-always rule
            // 2026-11-09). A work-starved bracket clears instead: its
            // pins cannot succeed, so publishing would only feed the
            // fail-closed key rejection. The live pin must still hold
            // (a dead pin is a proven change). The keep needs EVERY
            // failing half to name a kept budget reason: a passed half
            // beside a starved half keeps, but one starved half never
            // overrides a genuine failure in the other (a proven mapping
            // change, an unreadable maps snapshot, a lost generation, a
            // truncated maps ceiling, a work-starved half). This arm
            // always has at least one Err, so no separate sticky-stop
            // check is needed: a stop both halves agree on keeps,
            // anything else clears. The check's own failure reasons are
            // read, not the sticky stop: DetailedLegacy IO exhaustion
            // names its ceiling without setting one.
            // Absence evidence always needs the full bracket.
            let resource_starved = validation
                .as_ref()
                .err()
                .is_none_or(|reason| bracket_keep_exhaustion(reason))
                && generation
                    .as_ref()
                    .err()
                    .is_none_or(|reason| bracket_keep_exhaustion(reason));
            if resource_starved
                && closing.verdict(|admit| view.metered_generation(admit))
                    == GenerationProof::Current
            {
                // A module the check PROVED changed is dropped with its
                // mapping-changed row, like the healthy arm; only passed
                // and never-validated modules keep. Kept modules never
                // claim a finished tables scan: the sole-complete-table
                // grant needs the full check. Staging follows the
                // verdict: proved mappings ride validated for count-only
                // resume, while a module the check never validated rides
                // unvalidated — its rows and frontiers accumulate across
                // starved passes (a restart would livelock under tight
                // recurring budgets), and the next use re-proves their
                // bytes and re-collects their targets instead of
                // replaying, so a mid-pass flap the unrun check cannot
                // see cannot poison the resume.
                let mut kept = Vec::with_capacity(modules.len());
                for (mut module, verdict) in modules.into_iter().zip(bracket_verdicts) {
                    if verdict == Some(false) {
                        skipped.push(scan_skip(&module.path, MAPPING_CHANGED_REASON.into()));
                        budget.drop_stale_decode_cursors(pid, module.key.device, module.key.inode);
                    } else {
                        module.tables_scan_finished = false;
                        record_pending_cursor_uncompleted(
                            budget,
                            &pending_cursors,
                            &module.key,
                            verdict == Some(true),
                        );
                        kept.push(module);
                    }
                }
                modules = kept;
            } else {
                // A work-starved bracket over a live view clears its
                // publication (flood contract) but still stages its
                // frontiers and rows unvalidated: without the staging,
                // an object larger than one pass would restart every
                // pass and never converge. Staging follows the verdict
                // like the keep arm. Anything else clears with no
                // staging (unproven bytes are not a resume point); a
                // proven generation loss or death additionally retires
                // the pid's carried cursors at this proved lifecycle
                // boundary.
                let budget_starved = validation
                    .as_ref()
                    .err()
                    .is_none_or(|reason| bracket_budget_exhaustion(reason))
                    && generation
                        .as_ref()
                        .err()
                        .is_none_or(|reason| bracket_budget_exhaustion(reason));
                if budget_starved
                    && closing.verdict(|admit| view.metered_generation(admit))
                        == GenerationProof::Current
                {
                    for (index, module) in modules.iter().enumerate() {
                        let verdict = bracket_verdicts.get(index).copied().flatten();
                        record_pending_cursor_uncompleted(
                            budget,
                            &pending_cursors,
                            &module.key,
                            verdict == Some(true),
                        );
                    }
                }
                modules.clear();
                // Pid-wide retirement needs a proved exit or reuse; a
                // failed check that proves nothing (a denied namespace
                // read, a poll error) keeps the carried cursors.
                if budget.resume_armed()
                    && closing.verdict(|admit| view.metered_generation(admit))
                        == GenerationProof::Changed
                {
                    budget.drop_decode_cursors_for_pid(pid);
                }
            }
            examined.clear();
        }
    }

    // Resume view state: while this view holds unfinished cursors, name
    // the in-progress gap once (done/total) and drop the raw pass-budget
    // stops it continues. Every sticky-stop reader (take sites, spend
    // failures, bracket compositions) would otherwise republish the
    // exhausted wording; a pass budget reached mid-pass is a
    // continuation, never an exhausted final. Views without unfinished
    // cursors keep every gap verbatim, so a stall stays loud.
    if let Some((subject, reason)) =
        continued_view_gap(&mut skipped, budget, pid, view.start_time())
    {
        skipped.push(Skipped { subject, reason });
    }

    let outcome = match unavailable {
        None => ScanOutcome::Scanned {
            modules,
            skipped,
            scan_ms: started.elapsed().as_millis() as u64,
        },
        Some(reason) => ScanOutcome::Unavailable {
            reason,
            modules,
            skipped,
        },
    };
    Ok((outcome, examined, true, own_shape))
}

#[cfg(test)]
pub(crate) fn bracket_refusal_for_test(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
) -> ScanOutcome {
    tests::bracket_refusal(view, budget)
}

#[cfg(test)]
pub(crate) fn final_maps_refusal_for_test(
    view: &ProcessView,
    budget: &mut CaptureWorkBudget,
    read_failure: bool,
) -> ScanOutcome {
    tests::final_maps_refusal(view, budget, read_failure)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "export_linkage_tests.rs"]
mod export_linkage_tests;

#[cfg(test)]
#[path = "scan_kthread_tests.rs"]
mod scan_kthread_tests;

#[cfg(test)]
#[path = "hostile_tables_tests.rs"]
mod hostile_tables_tests;
