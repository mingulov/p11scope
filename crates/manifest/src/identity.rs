//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Per-object identity for manifest-reuse decisions. A manifest may only be
//! reused against a file whose identity matches (Gate G1: reuse refused on
//! content mismatch). Whole-file SHA-256 is authoritative; a GNU build ID is
//! retained as producer-supplied evidence. Non-ELF/unreadable input is
//! explicitly not reusable.
//!
//! v0.8.0: no per-object size cap remains. Identity reads the file once
//! through the caller's reader and parses from those bytes (never a
//! mapping: watched files must not be mapped); any remaining allowance
//! is enforced incrementally by the caller's reader as a time/progress
//! budget with a named gap, never as a size refusal.

#[cfg(feature = "identify")]
use object::Object as _;
use serde::{Deserialize, Serialize};
#[cfg(feature = "identify")]
use sha2::{Digest as _, Sha256};
#[cfg(feature = "identify")]
use std::os::fd::AsRawFd as _;
#[cfg(feature = "identify")]
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
#[cfg(feature = "identify")]
use std::path::Path;

#[cfg(feature = "identify")]
use crate::elf::{
    DUPLICATE_FLOOD_REFUSAL, ElfAbi, ExportWalk, MAX_BOUNDED_PROOF_BYTES, classified_object,
    classified_validated_object, exports_matching_in_object, exports_proof_within_prefix,
    found_exports_resolve_within_prefix, function_starts_in_object, read_table_bounds_with,
    validated_segment_ranges,
};
#[cfg(feature = "identify")]
use crate::elf_hash::HashWorkBudget;
#[cfg(feature = "identify")]
use crate::io_capped::{MAX_CONSECUTIVE_INTERRUPTED_READS, loop_read_capped_at};
#[cfg(feature = "identify")]
use crate::maps::ObjectKey;
#[cfg(feature = "identify")]
use crate::ranged::ranged_exports_authoritative;

#[cfg(feature = "identify")]
mod mapping;
#[cfg(feature = "identify")]
mod proof_gaps;
#[cfg(feature = "identify")]
pub use mapping::{
    SelfMappedFallback, fd_fstatfs_type, fd_is_on_btrfs, fd_is_on_overlayfs, has_mappable_bytes,
    kernel_maps_key_for, opened_file_matches_maps, read_self_maps_key_for,
    read_self_maps_key_for_reader, self_mapped_fallback_detailed, self_mapped_fallback_key,
};
#[cfg(all(test, feature = "identify"))]
mod tests;

#[cfg(feature = "identify")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MappingFileKey {
    /// The fd's mount identity from `/proc/self/fdinfo`. Zero for lexical
    /// map-derived values that have no opened fd and are therefore not
    /// comparable, and for a proven opened fd whose mount row is
    /// unresolvable (an honestly unknown id); never compare mount ids
    /// across that boundary.
    pub mount_id: u64,
    pub device_major: u64,
    pub device_minor: u64,
    pub inode: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    GnuBuildId,
    Sha256,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectIdentity {
    pub kind: IdentityKind,
    /// Hex digest; `None` only when `kind == Unavailable`.
    pub value: Option<String>,
    /// Whole-file cryptographic identity used for authorization. GNU build IDs
    /// remain useful evidence but are producer-chosen and cannot authenticate
    /// a byte-identical safe copy on their own.
    pub sha256: Option<String>,
    /// Whether a manifest may be reused against a file with this identity.
    pub reusable: bool,
    pub note: Option<String>,
}

/// Bound on an accepted GNU build ID: 64 bytes (128 hex chars). Real
/// linkers emit at most 32 bytes (20 measured max over 6,356 system
/// ELFs), so longer or empty IDs are not GNU build-ID identities:
/// the inspection falls back to SHA-256 with a note instead of
/// retaining an unbounded producer-chosen string or emitting an
/// identity the manifest round-trip refuses.
#[cfg(feature = "identify")]
pub const MAX_BUILD_ID_BYTES: usize = 64;

#[cfg(feature = "identify")]
pub fn identify(path: &Path) -> ObjectIdentity {
    match open_object(path).and_then(|file| inspect_file(&file)) {
        Ok(inspected) => inspected.identity,
        Err(note) => unavailable(note),
    }
}

#[cfg(feature = "identify")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedObject {
    pub identity: ObjectIdentity,
    pub executable_ranges: Vec<(u64, u64)>,
    pub abi: ElfAbi,
    /// `.dynsym` exports of the names the caller asked for, as
    /// `(name, file offset)` in dynsym order — the same walk and the
    /// export whitelist as [`crate::elf::exports_matching`] (defined
    /// `STT_FUNC`/`STT_GNU_IFUNC`, global or weak, default or
    /// protected visibility, nonzero value). Read from the bytes
    /// already hashed, so it costs no I/O. Empty when nothing was
    /// asked for.
    pub exports: Vec<(String, u64)>,
    /// The `STT_FUNC` definitions among [`Self::exports`]: the only
    /// offsets that may witness a function table. An `STT_GNU_IFUNC`
    /// entry counts in `exports` (ruling D presence) but its offset
    /// names its resolver, never the function.
    pub definition_exports: Vec<(String, u64)>,
    /// A 3.x interface getter name (`C_GetInterface`/`C_GetInterfaceList`)
    /// appears among the image's dynamic symbols in any symbol type —
    /// including shapes the export whitelist excludes from `exports`
    /// (absolute, TLS, hidden). False when nothing was asked for (no
    /// walk ran).
    pub getter_present: bool,
    /// Sticky: the exports walk skipped a symbol it could not read
    /// (unreadable name) or translate (a wanted definition outside every
    /// segment), so `exports` may be incomplete.
    pub witness_fault: bool,
    /// File offsets of proven function entries (every `STT_FUNC`
    /// definition plus every `.eh_frame_hdr` FDE start resolving
    /// through an executable segment), sorted and deduplicated. The
    /// target-safety witness for uncorroborated table entries: a uprobe
    /// is only placed at an offset in this set (or at an export-agreed
    /// offset) or the entry is refused. Empty when the object carries
    /// no symbol or unwind proof.
    pub function_starts: Vec<u64>,
}

#[cfg(feature = "identify")]
impl InspectedObject {
    pub fn contains_executable_offset(&self, offset: u64) -> bool {
        self.executable_ranges
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
    }
}

/// An [`open_object`] failure with the open(2)-family errno preserved
/// when the failure came from opening (fix6 A3): type refusals carry
/// `None` and never classify as exhaustion.
#[cfg(feature = "identify")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenObjectError {
    pub reason: String,
    pub errno: Option<i32>,
}

#[cfg(feature = "identify")]
pub fn open_object(path: &Path) -> Result<std::fs::File, String> {
    open_object_errno(path).map_err(|error| error.reason)
}

/// [`open_object`] with the open errno preserved: identical reasons,
/// plus the errno for handle-exhaustion classification.
#[cfg(feature = "identify")]
pub fn open_object_errno(path: &Path) -> Result<std::fs::File, OpenObjectError> {
    let file = open_regular_errno(path)?;
    file.metadata().map_err(|error| OpenObjectError {
        reason: format!("metadata failed: {error}"),
        errno: error.raw_os_error(),
    })?;
    Ok(file)
}

/// Returns the device/inode tuple rendered for this fd's mappings in
/// `/proc/*/maps`. On filesystems such as btrfs, `st_dev` can be an anonymous
/// subvolume device while maps reports the containing mount's device.
#[cfg(feature = "identify")]
pub fn mapping_file_key(file: &std::fs::File) -> Result<MappingFileKey, String> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|error| format!("reading mount table failed: {error}"))?;
    mapping_file_key_in_mountinfo(file, &mountinfo)
}

/// The mount ID an opened fd was opened through, from its fdinfo
/// (`mnt_id:`): the key every mount-table resolution matches exactly.
/// Split out so metered callers scan in strides without duplicating
/// the lookup; the error strings stay this function's, shared by all
/// resolutions.
#[cfg(feature = "identify")]
pub fn fd_mount_id(file: &std::fs::File) -> Result<String, String> {
    use std::os::unix::io::AsRawFd as _;

    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .map_err(|error| format!("reading fd mount identity failed: {error}"))?;
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:\t"))
        .map(str::to_string)
        .ok_or_else(|| "fd mount identity is missing".to_string())
}

/// Resolves an opened fd's mount ID in the mount table of the process view
/// through which it was opened. Mount IDs name mounts, not global devices, so a
/// foreign `/proc/<pid>/root` fd must not be resolved through the observer's table.
#[cfg(feature = "identify")]
pub fn mapping_file_key_in_mountinfo(
    file: &std::fs::File,
    mountinfo: &str,
) -> Result<MappingFileKey, String> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    let mount_id = fd_mount_id(file)?;
    let parsed_mount_id = mount_id
        .parse()
        .map_err(|_| format!("invalid fd mount identity {mount_id:?}"))?;
    let device = mountinfo
        .lines()
        .find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            (fields.next()? == mount_id)
                .then(|| fields.nth(1))
                .flatten()
        })
        .ok_or_else(|| format!("fd mount {mount_id} is missing from the mount table"))?;
    let (major, minor) = device
        .split_once(':')
        .ok_or_else(|| format!("invalid mount device {device:?}"))?;
    Ok(MappingFileKey {
        mount_id: parsed_mount_id,
        device_major: major
            .parse()
            .map_err(|_| format!("invalid mount device {device:?}"))?,
        device_minor: minor
            .parse()
            .map_err(|_| format!("invalid mount device {device:?}"))?,
        inode: metadata.ino(),
    })
}

/// True when `error` is the missing-mount-id failure from
/// [`mapping_file_key_in_mountinfo`] — the only resolution failure a
/// mount-table re-read can heal (mount churn races the first read). Matches
/// the wrapped form too (`mapping identity unavailable: ...`); no other
/// constructor emits the substring.
#[cfg(feature = "identify")]
pub fn is_missing_mount_id_error(error: &str) -> bool {
    error.contains("is missing from the mount table")
}

/// Pins the pathname without invoking device/FIFO open semantics, verifies
/// the pinned inode is regular, then obtains a readable descriptor for that
/// same inode. Normal provider symlinks remain supported safely.
#[cfg(feature = "identify")]
pub fn open_regular(path: &Path) -> Result<std::fs::File, String> {
    open_regular_errno(path).map_err(|error| error.reason)
}

/// [`open_regular`] with the open errno preserved: identical reasons,
/// plus the errno for handle-exhaustion classification.
#[cfg(feature = "identify")]
pub fn open_regular_errno(path: &Path) -> Result<std::fs::File, OpenObjectError> {
    let pinned = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| OpenObjectError {
            reason: format!("open failed: {error}"),
            errno: error.raw_os_error(),
        })?;
    let metadata = pinned.metadata().map_err(|error| OpenObjectError {
        reason: format!("metadata failed: {error}"),
        errno: error.raw_os_error(),
    })?;
    if !metadata.file_type().is_file() {
        return Err(OpenObjectError {
            reason: "not a regular file".into(),
            errno: None,
        });
    }
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .map_err(|error| OpenObjectError {
            reason: format!("opening pinned regular file failed: {error}"),
            errno: error.raw_os_error(),
        })
}

#[cfg(feature = "identify")]
pub fn inspect_file(file: &std::fs::File) -> Result<InspectedObject, String> {
    inspect_file_with_reader(file, |file, bytes, offset| file.read_at(bytes, offset))
}

/// Inspect one object while letting a caller enforce accounting at each actual read.
#[cfg(feature = "identify")]
pub fn inspect_file_with_reader(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<InspectedObject, String> {
    inspect_file_with_reader_exporting(file, reader, &[])
}

/// Identity for a parsed object with a whole-file SHA-256: the GNU
/// build ID when exactly one valid one is present (1..=64 bytes),
/// else the digest with a note. Shared by the whole-file and bounded
/// inspections so both report the same identities for complete bytes.
// object reads the build-id from PT_NOTE program headers too, so a
// stripped section table does not lose it (review finding, 2026-08-11).
#[cfg(feature = "identify")]
fn identify_parsed_object(object: &object::File<'_>, sha256: &str) -> ObjectIdentity {
    match object.build_id() {
        Ok(Some(id)) if id.is_empty() || id.len() > MAX_BUILD_ID_BYTES => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: Some(format!(
                "GNU build-id is {} bytes (expected 1..={MAX_BUILD_ID_BYTES}); using SHA-256",
                id.len()
            )),
        },
        Ok(Some(id)) => ObjectIdentity {
            kind: IdentityKind::GnuBuildId,
            value: Some(hex(id)),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: None,
        },
        Ok(None) => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: None,
        },
        Err(error) => ObjectIdentity {
            kind: IdentityKind::Sha256,
            value: Some(sha256.to_string()),
            sha256: Some(sha256.to_string()),
            reusable: true,
            note: Some(format!("build-id read failed: {error}")),
        },
    }
}

/// [`inspect_file_with_reader`] that also records the `.dynsym` definitions
/// of `wanted` (see [`InspectedObject::exports`]) from the same bytes.
#[cfg(feature = "identify")]
pub fn inspect_file_with_reader_exporting(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
) -> Result<InspectedObject, String> {
    // One bounded read through the caller's reader (which charges its
    // own time/progress budget and reports read failures): the digest
    // and the parse share these bytes, so read errors keep their
    // historical precedence over parse errors below. Never a mapping:
    // files the instance hooks already watch must not be mapped by the
    // observer, and a truncation landing mid-parse must surface a
    // catchable error, never SIGBUS. Callers keep their pin-before/after
    // discipline around this call. The digest streams over the same
    // chunks the parse accumulates, so no second pass reads the file.
    let (data, digest) = read_object_bytes_with_digest(file, reader)?;
    // The shared validated parse: corrupt segment ranges refuse here, before
    // the export walk below; the executable ranges arrive validated with it.
    let (object, abi, executable_ranges) = classified_validated_object(&data)?;
    let sha256 = hex(&digest);
    let identity = identify_parsed_object(&object, &sha256);
    let walk = if wanted.is_empty() {
        ExportWalk::default()
    } else {
        exports_matching_in_object(&object, wanted)
    };
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    let function_starts = function_starts_in_object(&object)?;
    Ok(InspectedObject {
        identity,
        executable_ranges,
        abi,
        exports: walk.exports,
        definition_exports: walk.definition_exports,
        getter_present: walk.getter_present,
        witness_fault: walk.witness_fault,
        function_starts,
    })
}

/// An inspection that retains at most [`MAX_BOUNDED_PROOF_BYTES`]:
/// the inspected proof plus whether its exports answer is
/// authoritative. Files past the retention are proven from their
/// leading prefix with an unavailable identity (a prefix digest is
/// not the file's identity); under `exports_authoritative == true`
/// a miss is certain and every found export resolves through the
/// loader's hash table, while under `false` both are unproven, never
/// a negative or a positive. The authoritative flag folds the
/// exports witness fault in: a faulted walk is partial even over
/// whole bytes.
#[cfg(feature = "identify")]
#[derive(Debug)]
pub struct BoundedInspection {
    pub inspected: InspectedObject,
    pub exports_authoritative: bool,
    /// The section/dynamic extent proof held: same starts, loader
    /// ranges inside the section spans, the loader-chosen hash
    /// count equal to the section's.
    pub agree: bool,
    /// Every found export resolved through the loader's hash table:
    /// vacuous when nothing was found, and false when names were
    /// found but the extent proof failed (resolution is skipped
    /// past a failed agreement) — the same definition on the
    /// contiguous and scattered arms.
    pub resolved: bool,
    /// A wanted name matched a symbol outside the export whitelist.
    pub uncovered: bool,
    /// The per-open hash-work account ran out mid-proof: the gap
    /// names the exhaustion instead of a borrowed disagreement.
    pub hash_exhausted: bool,
    /// Hash-proof bytes moved (`bytes_moved` of the one per-open
    /// account, cumulative across a prefix→scattered fallback):
    /// the spend a looping caller debits to its pass budget.
    pub hash_bytes: u64,
    /// Hash-proof chain steps spent from that account, likewise
    /// cumulative across the fallback.
    pub hash_steps: u64,
    pub file_len: u64,
    /// The read reached past the retention although the pre-read
    /// length was within it: the file grew during the read, so the
    /// retained prefix is a partial proof of a moving file.
    pub grew: bool,
    /// The exports answer came from scattered ranged reads past the
    /// retention instead of the leading prefix (see
    /// [`inspect_scattered_with_reader`]): identity and function
    /// starts stay unproven on that path, by name.
    pub scattered: bool,
    /// Why the scattered fallback stayed unproven, on a prefix
    /// result whose own proof is partial: the prefix gap plus this
    /// name the whole outcome. `None` on scattered results (their
    /// gap is the whole reason) and when the fallback ran clean or
    /// never ran.
    pub scattered_attempt: Option<String>,
}

#[cfg(feature = "identify")]
impl BoundedInspection {
    /// The named reason a partial proof is unproven, or `None` when
    /// the exports answer is authoritative.
    pub fn partial_reason(&self) -> Option<String> {
        if self.exports_authoritative {
            return None;
        }
        if self.scattered {
            return Some(self.scattered_gap());
        }
        let retained = self.file_len.min(MAX_BOUNDED_PROOF_BYTES);
        let base = if self.inspected.witness_fault {
            format!(
                "exports witness is incomplete for {file_len} bytes (fault past {retained} retained)",
                file_len = self.file_len,
            )
        } else if self.grew {
            format!(
                "prefix proof only: file grew past the {MAX_BOUNDED_PROOF_BYTES}-byte retention during the read; exports past it are unproven",
            )
        } else if retained < self.file_len {
            format!(
                "prefix proof only: {retained} of {file_len} bytes retained; exports past the retention are unproven",
                file_len = self.file_len,
            )
        } else {
            // Whole bytes, no fault, no growth, unproven: name the
            // first failing conjunct in proof order. A found export
            // or an uncovered match proves a table is present, so a
            // bare miss without either keeps the historical no-table
            // text; a disagreement with either names the split
            // views. The final else is unreachable (authority false
            // with every conjunct true cannot happen) and keeps the
            // historical text as the fallthrough.
            let table_seen = !self.inspected.exports.is_empty() || self.uncovered;
            if self.hash_exhausted {
                "whole bytes retained but the hash-work budget was exhausted; exports are unproven"
                    .to_string()
            } else if !self.agree && table_seen {
                "whole bytes retained but the section and dynamic-segment views disagree; exports are unproven"
                    .to_string()
            } else if self.agree && self.uncovered {
                "whole bytes retained but a wanted name matches a symbol outside the export whitelist; the miss is unproven"
                    .to_string()
            } else if self.agree && !self.resolved {
                "whole bytes retained but a found export is not loader-resolvable through the loader's hash table; exports are unproven"
                    .to_string()
            } else {
                "whole bytes retained but no dynamic symbol table found in them; \
                 segment-side exports are unproven"
                    .to_string()
            }
        };
        match &self.scattered_attempt {
            Some(attempt) => Some(format!("{base}; scattered proof unproven: {attempt}")),
            None => Some(base),
        }
    }

    /// The capture-visible name of an unproven proof: the drain files
    /// one gap row per name plus the aggregate count. Classified from
    /// the proof's own reason (see [`proof_gap_reason`]).
    pub fn gap_reason(&self) -> Option<ProofGapReason> {
        self.partial_reason()
            .map(|reason| proof_gap_reason(&reason))
    }

    /// The gap of an unproven scattered result: a faulted witness
    /// (a span truncated at its cap, or an unreadable name), else
    /// the first failing proof conjunct in order — disagreement,
    /// an uncovered wanted match, an unresolving found export. The
    /// final else keeps the historical disagreement text: the
    /// ranged authority folds truncation and shape conjuncts beyond
    /// these bits, so an unforeseen shape keeps today's wording.
    fn scattered_gap(&self) -> String {
        let file_len = self.file_len;
        if self.inspected.witness_fault {
            format!(
                "scattered proof only: the exports witness is incomplete for {file_len} bytes; exports past the fetched ranges are unproven"
            )
        } else if self.hash_exhausted {
            format!(
                "scattered proof only: the hash-work budget was exhausted for {file_len} bytes; exports are unproven"
            )
        } else if !self.agree {
            format!(
                "scattered proof only: the section and dynamic-segment views disagree for {file_len} bytes; exports are unproven"
            )
        } else if self.uncovered {
            format!(
                "scattered proof only: a wanted name matches a symbol outside the export whitelist for {file_len} bytes; the miss is unproven"
            )
        } else if !self.resolved {
            format!(
                "scattered proof only: a found export is not loader-resolvable through the loader's hash table for {file_len} bytes; exports are unproven"
            )
        } else {
            format!(
                "scattered proof only: the section and dynamic-segment views disagree for {file_len} bytes; exports are unproven"
            )
        }
    }
}

/// [`inspect_file_with_reader_exporting`] that retains at most
/// [`MAX_BOUNDED_PROOF_BYTES`], for callers that check untrusted
/// files without their own byte budget (the file-learning drain,
/// doctor). No length comes from stat: one capped read takes
/// `cap + 1`, so complete files prove whole and files past the
/// retention — statically huge or grown mid-read — prove from the
/// held prefix with an unavailable identity (a prefix digest is not
/// the file's identity). A grown file names its growth in the gap.
/// The single stat below feeds messages and segment validation only,
/// never an allocation or loop bound. The bounds probe runs before
/// any large retention on both arms, so over-cap tables and non-ELF
/// files refuse with their named reasons first. Read errors keep
/// their precedence over parse errors, exactly as on the whole-file
/// path. Never a mapping, for the same reason as the whole-file path.
/// An unproven over-cap prefix — tables past the retention, like a
/// section table at end-of-file — falls back to
/// [`inspect_scattered_with_reader`], which proves from ranged reads
/// instead of refusing; a complete read never dispatches (every byte
/// is already held, so a second pass could only repeat the verdict).
#[cfg(feature = "identify")]
pub fn inspect_file_with_reader_bounded(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
) -> Result<BoundedInspection, String> {
    // Message/validation length only: the capped read below enforces
    // the retention at the read call however the file moves, so this
    // stat can neither raise the retention nor skip the proof.
    let metadata = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let file_len = metadata.len();
    // The bounds probe runs first through the same reader, so
    // over-cap tables and non-ELF files refuse with their named
    // reasons before any large retention. It shares the parse gate,
    // so its refusals agree with the parse path exactly.
    let mut reader = reader;
    let (bounds, _) = read_table_bounds_with(|bytes, offset| reader(file, bytes, offset), file_len);
    bounds?;
    let (data, digest, grew) =
        match read_object_bytes_capped_with_digest(file, &mut reader, MAX_BOUNDED_PROOF_BYTES)? {
            CappedRead::Complete { data, digest } => (data, digest, false),
            CappedRead::OverCap { prefix } => (prefix, None, file_len <= MAX_BOUNDED_PROOF_BYTES),
        };
    let complete = digest.is_some();
    // Segments validate against the held bytes' length when complete
    // (exact) and against the message length past the retention
    // (best-effort under a racing file; either way the parser stays
    // inside the retained bytes, so staleness only refuses or doubts,
    // never proves beyond them).
    let validation_len = if complete {
        data.len() as u64
    } else {
        file_len
    };
    let prefix = classified_object(&data).and_then(|(object, abi)| {
        let executable_ranges = validated_segment_ranges(&object, validation_len)?;
        Ok((object, abi, executable_ranges))
    });
    match prefix {
        Ok((object, abi, executable_ranges)) => {
            let walk = if wanted.is_empty() {
                ExportWalk::default()
            } else {
                exports_matching_in_object(&object, wanted)
            };
            if walk.duplicate_flood {
                return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
            }
            let found: Vec<&str> = walk.exports.iter().map(|(name, _)| name.as_str()).collect();
            // Authority is extent plus resolution plus coverage: the
            // section must cover the runtime extent (a miss is
            // certain), every found name must resolve through the
            // loader's hash table (a positive is loader-resolvable,
            // never a blind-table false positive), and no wanted
            // name may sit present-but-uncovered (its miss doubts).
            // Both halves share one per-open hash-work account; the
            // named conjuncts below feed the gap reason.
            let mut hash_budget = HashWorkBudget::per_open();
            let agree = exports_proof_within_prefix(&data, &mut hash_budget);
            let uncovered = walk.uncovered;
            // One `resolved` definition on both arms: vacuous when
            // nothing was found, else the extent proof must hold
            // and every found name must resolve — resolution is
            // skipped outright past a failed agreement, exactly
            // like the scattered arm.
            let resolved = found.is_empty()
                || (agree && found_exports_resolve_within_prefix(&data, &found, &mut hash_budget));
            let exports_authoritative = agree && !walk.witness_fault && !uncovered && resolved;
            let retained = data.len() as u64;
            let identity = if complete {
                let sha256 = hex(&digest.expect("a complete read streams its digest"));
                identify_parsed_object(&object, &sha256)
            } else {
                let note = if grew {
                    format!(
                        "prefix proof only: file grew past the {MAX_BOUNDED_PROOF_BYTES}-byte retention during the read; identity unproven"
                    )
                } else {
                    format!(
                        "prefix proof only: {retained} of {file_len} bytes retained; identity unproven"
                    )
                };
                ObjectIdentity {
                    kind: IdentityKind::Unavailable,
                    value: None,
                    sha256: None,
                    reusable: false,
                    note: Some(note),
                }
            };
            let prefix = BoundedInspection {
                inspected: InspectedObject {
                    identity,
                    executable_ranges,
                    abi,
                    exports: walk.exports,
                    definition_exports: walk.definition_exports,
                    getter_present: walk.getter_present,
                    witness_fault: walk.witness_fault,
                    function_starts: function_starts_in_object(&object)?,
                },
                exports_authoritative,
                agree,
                resolved,
                uncovered,
                hash_exhausted: hash_budget.exhausted(),
                hash_bytes: hash_budget.bytes_moved(),
                hash_steps: hash_budget.steps_spent(),
                file_len,
                grew,
                scattered: false,
                scattered_attempt: None,
            };
            // A complete read holds every byte, so a second pass over
            // the same bytes could only repeat the verdict (the ranged
            // walks mirror the contiguous ones); an authoritative
            // prefix already proves. Only an unproven over-cap prefix
            // — tables past the retention — earns the scattered pass.
            if complete || prefix.exports_authoritative {
                return Ok(prefix);
            }
            // The scattered fallback shares the prefix proof's
            // per-open account: one allowance per open, never two.
            let shared =
                HashWorkBudget::resumed(hash_budget.steps_spent(), hash_budget.bytes_moved());
            Ok(finish_with_scattered(
                file, reader, wanted, file_len, prefix, shared,
            ))
        }
        Err(prefix_reason) => {
            // A complete read that will not parse is corrupt, not
            // scattered: every byte is held and the parser refused
            // them. Past the retention the parser may simply be
            // missing tables, so the scattered pass gets its chance:
            // when it examines the file its verdict and gap replace
            // the prefix refusal (the scattered verdict carries its
            // own exports; a refusal must not drop them); only when
            // both refuse do both reasons join the refusal.
            if complete {
                return Err(prefix_reason);
            }
            match inspect_scattered_with_reader(file, reader, wanted, file_len) {
                Ok(scattered) => Ok(scattered),
                Err(reason) => Err(format!(
                    "{prefix_reason}; scattered proof unproven: {reason}"
                )),
            }
        }
    }
}

/// The scattered counterpart of [`inspect_file_with_reader_bounded`]:
/// the same exports verdicts from positioned reads at the tables'
/// offsets instead of a leading prefix. Proves past any file offset:
/// every fetched range is length-capped (program table 64 KiB,
/// section table 1 MiB, dynamic segment 1 MiB, each symbol/string
/// span 64 MiB), so an offset never sizes retention, and a
/// size/timestamp pin brackets the fetch and every hash read the
/// proof uses — a file that moves under it refuses as torn by name
/// instead of mixing generations. The
/// exports-authority rule mirrors the prefix proof exactly: the
/// section must cover the hash-established runtime extent (a miss
/// is certain), and every found export must resolve through the
/// loader's hash table (a positive is loader-resolvable) — a blind
/// hash over live section bytes doubts, never an authoritative
/// positive. Identity stays unavailable — ranges prove exports, not
/// the file's bytes — and function starts report empty (unproven
/// past the retention, named in the identity note). `file_len` is
/// the dispatching message length. Read errors refuse; hash reads
/// doubt on any failure, inside the same pin bracket.
#[cfg(feature = "identify")]
pub fn inspect_scattered_with_reader(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    file_len: u64,
) -> Result<BoundedInspection, String> {
    inspect_scattered_with_reader_budget(
        file,
        reader,
        wanted,
        file_len,
        &mut HashWorkBudget::per_open(),
    )
}

/// [`inspect_scattered_with_reader`] over a caller-owned account
/// (the prefix proof's resumed spend, so one per-open allowance
/// covers both arms).
#[cfg(feature = "identify")]
pub(crate) fn inspect_scattered_with_reader_budget(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    file_len: u64,
    budget: &mut HashWorkBudget,
) -> Result<BoundedInspection, String> {
    let proof = crate::ranged::fetch_ranged_elf_with_proof_budget(file, reader, wanted, budget)?;
    let crate::ranged::RangedProof {
        ranged,
        walk,
        agree,
        resolved,
        hash_bytes: _,
        hash_steps: _,
        hash_exhausted,
    } = proof;
    if walk.duplicate_flood {
        return Err(DUPLICATE_FLOOD_REFUSAL.to_string());
    }
    // Authority is extent plus resolution plus coverage, exactly
    // like the prefix proof: the section must cover the runtime
    // extent, every found name must resolve through the loader's
    // hash table, and no wanted name may sit present-but-uncovered.
    let uncovered = walk.uncovered;
    let exports_authoritative =
        ranged_exports_authoritative(&ranged, agree, walk.witness_fault, uncovered) && resolved;
    let note = format!(
        "scattered proof: exports proven from ranged reads past the {MAX_BOUNDED_PROOF_BYTES}-byte retention; identity and function starts unproven"
    );
    Ok(BoundedInspection {
        inspected: InspectedObject {
            identity: ObjectIdentity {
                kind: IdentityKind::Unavailable,
                value: None,
                sha256: None,
                reusable: false,
                note: Some(note),
            },
            executable_ranges: ranged.executable_ranges,
            abi: ranged.abi,
            exports: walk.exports,
            definition_exports: walk.definition_exports,
            getter_present: walk.getter_present,
            witness_fault: walk.witness_fault,
            function_starts: Vec::new(),
        },
        exports_authoritative,
        agree,
        resolved,
        uncovered,
        hash_exhausted,
        hash_bytes: budget.bytes_moved(),
        hash_steps: budget.steps_spent(),
        file_len,
        grew: false,
        scattered: true,
        scattered_attempt: None,
    })
}

/// Runs the scattered fallback for an unproven over-cap prefix: an
/// authoritative scattered proof replaces the prefix, otherwise the
/// prefix stands with the attempt named.
#[cfg(feature = "identify")]
fn finish_with_scattered(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    wanted: &[&str],
    file_len: u64,
    prefix: BoundedInspection,
    budget: HashWorkBudget,
) -> BoundedInspection {
    // The attempt spends from a clone of the resumed account: its
    // tallies are already cumulative (prefix spend included), so a
    // standing prefix reports the whole open's spend, never a
    // discarded attempt.
    let mut attempt = budget.clone();
    match inspect_scattered_with_reader_budget(file, reader, wanted, file_len, &mut attempt) {
        Ok(scattered) if scattered.exports_authoritative => scattered,
        Ok(scattered) => BoundedInspection {
            scattered_attempt: scattered.partial_reason(),
            hash_bytes: attempt.bytes_moved(),
            hash_steps: attempt.steps_spent(),
            ..prefix
        },
        Err(reason) => BoundedInspection {
            scattered_attempt: Some(reason),
            hash_bytes: attempt.bytes_moved(),
            hash_steps: attempt.steps_spent(),
            ..prefix
        },
    }
}

#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes(file: &std::fs::File) -> Result<Vec<u8>, String> {
    read_object_bytes_with(file, |file, bytes, offset| file.read_at(bytes, offset))
}

/// Backstop on the whole-object retention below: 1 GiB. The
/// retention loop itself refuses past `cap + 1`, so a reader that
/// never reports end-of-file — or a file growing mid-read — fails
/// the read instead of growing a `Vec` without bound. The backstop
/// sits above the pinned whole-retention success (a 513 MiB sparse
/// provider inspects whole); caller readers still enforce their
/// tighter spans first with their own messages: the reader is
/// consulted before any byte is retained, so its refusal always
/// wins at or under this bound. Files past the backstop are served
/// by the bounded and ranged proofs, never by whole retention.
#[cfg(feature = "identify")]
pub(crate) const MAX_RETAINED_OBJECT_BYTES: u64 = 1024 * 1024 * 1024;

/// Outcome of a length-capped object read: either the complete
/// bytes (EOF at or under the cap, with a pre/post pin agreeing the
/// file did not change under the read) or the retained capped prefix
/// (the read reached past the cap, so the file exceeds it or grew
/// past it mid-read). The digest is `Some` only when the caller
/// asked for it ([`read_object_bytes_capped_with_digest`]) and the
/// bytes are pin-stable; facts queries skip the hash and see `None`.
/// The over-cap bytes never carry a digest: capped bytes are not
/// the file's identity.
#[cfg(feature = "identify")]
pub(crate) enum CappedRead {
    Complete {
        data: Vec<u8>,
        digest: Option<[u8; 32]>,
    },
    OverCap {
        prefix: Vec<u8>,
    },
}

/// Reads the object through `reader` with the byte bound enforced at
/// the read call itself: at most `cap + 1` bytes are ever retained,
/// and the `+1` only witnesses over-cap (it is not kept). No length
/// comes from stat — the loop ends at EOF (`Ok(0)`), at a reader
/// refusal, or past the cap — so a file that grows mid-read cannot
/// grow the retention: growth surfaces as [`CappedRead::OverCap`],
/// never as an unbounded `Vec`. A size/mtime/ctime pin taken before
/// and after the read refuses torn reads by name. No identity digest
/// is hashed: facts and snapshot queries parse these bytes without
/// identifying the file, and hashing everything they touch costs a
/// full extra pass (an 11 MiB library hashes for 280 ms in a debug
/// build). Callers that identify the bytes use
/// [`read_object_bytes_capped_with_digest`]. Interrupted reads retry
/// up to [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive
/// interrupts; past that the read fails instead of spinning.
/// Short nonzero reads continue at the new offset; a reader reporting
/// more than it was offered is clamped to what it was offered.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_capped(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
) -> Result<CappedRead, String> {
    read_object_bytes_capped_inner(file, reader, cap, false)
}

/// The digesting capped read: same bound, pin and torn-read refusal
/// as [`read_object_bytes_capped`], plus a SHA-256 over the retained
/// bytes for the caller's file identity. Only pin-stable bytes earn
/// a digest; over-cap bytes never do.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_capped_with_digest(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
) -> Result<CappedRead, String> {
    read_object_bytes_capped_inner(file, reader, cap, true)
}

/// The size/timestamp pin bracketing a capped read: length plus
/// mtime/ctime with nanoseconds.
#[cfg(feature = "identify")]
fn read_pin(metadata: &std::fs::Metadata) -> (u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt as _;
    (
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

/// Whether the retained over-cap head still matches the settled
/// file: re-reads the head through the caller's reader and compares
/// chunk by chunk (one megabyte of scratch, never a second full
/// retention), then re-pins — a file that moves again under the
/// re-read is torn, never intact. Only a proven-intact head keeps
/// its prefix proof; anything else fails closed to torn.
#[cfg(feature = "identify")]
fn overcap_head_intact(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    head: &[u8],
    pin_now: (u64, i64, i64, i64, i64),
) -> Result<bool, String> {
    let mut slot = vec![0u8; 1024 * 1024];
    for (index, chunk) in head.chunks(1024 * 1024).enumerate() {
        let at = (index as u64).saturating_mul(1024 * 1024);
        let (moved, error) = loop_read_capped_at(&mut slot[..chunk.len()], at, |window, at| {
            reader(file, window, at)
        });
        if error.is_some() || moved != chunk.len() || &slot[..chunk.len()] != chunk {
            return Ok(false);
        }
    }
    let again = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    Ok(read_pin(&again) == pin_now)
}

#[cfg(feature = "identify")]
fn read_object_bytes_capped_inner(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
    want_digest: bool,
) -> Result<CappedRead, String> {
    // A capped read needs a real cap: u64::MAX would disable
    // over-cap detection, so refuse it loudly rather than read
    // unbounded.
    debug_assert!(cap < u64::MAX, "a capped read needs a real cap");
    let before = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    if !before.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let pin = read_pin(&before);
    let mut interrupted = 0u32;
    let cap_len = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut digest = want_digest.then(Sha256::new);
    let mut data = Vec::new();
    loop {
        let done = data.len();
        if done > cap_len {
            data.truncate(cap_len);
            // The closing pin runs before an over-cap return too: a
            // prefix retained before a mid-read rewrite is torn proof
            // input, never a prefix to parse. Growth that leaves the
            // retained head intact still proves — but only after the
            // head re-validates against the settled file, never on
            // the pin mismatch alone.
            let after = file
                .metadata()
                .map_err(|error| format!("metadata failed: {error}"))?;
            let pin_now = read_pin(&after);
            if pin_now != pin && !overcap_head_intact(file, &mut reader, &data, pin_now)? {
                return Err("file changed during read; whole-file identity unproven".into());
            }
            return Ok(CappedRead::OverCap { prefix: data });
        }
        let want = (cap_len.saturating_add(1).saturating_sub(done)).min(1024 * 1024);
        data.resize(done + want, 0);
        let read = match reader(file, &mut data[done..], done as u64) {
            Ok(read) => {
                interrupted = 0;
                read.min(want)
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                data.truncate(done);
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return Err(format!("read failed: {error}"));
                }
                continue;
            }
            Err(error) => {
                data.truncate(done);
                return Err(format!("read failed: {error}"));
            }
        };
        if read == 0 {
            data.truncate(done);
            break;
        }
        data.truncate(done + read);
        if let Some(running) = digest.as_mut() {
            running.update(&data[done..done + read]);
        }
    }
    let after = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    if read_pin(&after) != pin {
        return Err("file changed during read; whole-file identity unproven".into());
    }
    Ok(CappedRead::Complete {
        data,
        digest: digest.map(|running| running.finalize().into()),
    })
}
/// Whether `offset` is at end-of-file: one positioned byte read
/// outside any allowance. A bounding reader whose allowance is
/// exhausted uses this to tell a clean end from a shortfall: the
/// whole-read loop terminates on a zero read, so an exactly-spent
/// allowance must still return `Ok(0)` at EOF instead of refusing
/// the terminating probe. I/O errors propagate.
#[cfg(feature = "identify")]
pub fn eof_at(file: &std::fs::File, offset: u64) -> std::io::Result<bool> {
    let mut probe = [0u8; 1];
    file.read_at(&mut probe, offset).map(|read| read == 0)
}

/// Reads the whole object through `reader`, returning the bytes with
/// the SHA-256 the same chunks streamed into. Callers that only need
/// the bytes drop the digest.
///
/// No length comes from stat: the loop ends at end-of-file (a zero
/// read), at a reader stop, or past [`MAX_RETAINED_OBJECT_BYTES`]
/// retained — the byte bound is enforced at the read call itself,
/// so a reader that never reports end-of-file, or a file growing
/// mid-read, fails the read instead of growing the retention. Caller
/// readers still enforce their tighter spans first with their own
/// messages (pin, scan and discover allowances refuse past their
/// span at the read call; the reader is consulted before any byte
/// is retained, so its refusal wins ties). A bounding reader that
/// refuses an empty allowance must still let the terminating
/// zero-read through: probe [`eof_at`] before spending allowance
/// and return `Ok(0)` at end-of-file, so an exactly-spent allowance
/// ends the read instead of refusing it as a shortfall (and, on
/// budgets that latch stops, instead of latching a stop for a
/// completed read). Interrupted reads retry up to
/// [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive interrupts;
/// short nonzero reads continue at the new offset; a reader
/// reporting more than it was offered is clamped to what it was
/// offered.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_with(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<Vec<u8>, String> {
    let (data, _) = read_object_bytes_with_inner(file, reader, false)?;
    Ok(data)
}

/// The digesting whole-object read: same bound and reader contract
/// as [`read_object_bytes_with`], plus a SHA-256 over the retained
/// bytes for the caller's file identity.
#[cfg(feature = "identify")]
pub(crate) fn read_object_bytes_with_digest(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let (data, digest) = read_object_bytes_with_inner(file, reader, true)?;
    Ok((
        data,
        digest.expect("the digesting read always fills the digest"),
    ))
}

#[cfg(feature = "identify")]
fn read_object_bytes_with_inner(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    want_digest: bool,
) -> Result<(Vec<u8>, Option<[u8; 32]>), String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("metadata failed: {error}"))?;
    if !metadata.file_type().is_file() {
        return Err("not a regular file".into());
    }
    let mut digest = want_digest.then(Sha256::new);
    let mut data = Vec::new();
    let mut interrupted = 0u32;
    let cap_len = usize::try_from(MAX_RETAINED_OBJECT_BYTES).unwrap_or(usize::MAX);
    loop {
        let done = data.len();
        if done > cap_len {
            return Err(format!(
                "read failed: object past the {MAX_RETAINED_OBJECT_BYTES}-byte retained bound: \
                 the reader never reported end-of-file or the file grew mid-read"
            ));
        }
        let want = (cap_len.saturating_add(1).saturating_sub(done)).min(1024 * 1024);
        data.resize(done + want, 0);
        let read = match reader(file, &mut data[done..], done as u64) {
            Ok(read) => {
                interrupted = 0;
                read.min(want)
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                data.truncate(done);
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return Err(format!("read failed: {error}"));
                }
                continue;
            }
            Err(error) => {
                data.truncate(done);
                return Err(format!("read failed: {error}"));
            }
        };
        if read == 0 {
            data.truncate(done);
            break;
        }
        data.truncate(done + read);
        if let Some(running) = digest.as_mut() {
            running.update(&data[done..done + read]);
        }
    }
    Ok((data, digest.map(|running| running.finalize().into())))
}

#[cfg(feature = "identify")]
fn unavailable(note: String) -> ObjectIdentity {
    ObjectIdentity {
        kind: IdentityKind::Unavailable,
        value: None,
        sha256: None,
        reusable: false,
        note: Some(note),
    }
}

#[cfg(feature = "identify")]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The pre-6.8 overlayfs maps-identity split, and its exact fallback.
///
/// Before 6.8, overlayfs installs the real (backing) file in the VMA, so
/// `/proc/<pid>/maps` prints the backing `s_dev:i_ino` while the opened fd —
/// resolved through mountinfo — names the overlay device. Both name the same
/// physical file, yet every maps-key-vs-opened-fd comparison refuses it.
/// Since 6.8 maps prints the overlay identity and the keys agree.
///
/// The self-mapping identity probe closes the split without weakening the
/// proof: when the keys differ and the fd is on overlayfs, mmap one page of
/// the already-opened fd (`PROT_READ`, `MAP_PRIVATE`, never `PROT_EXEC`),
/// read this process's own `/proc/self/maps` line for that address, and
/// accept iff the kernel-rendered `(device, inode)` exactly equals the
/// target's maps key. The same kernel code produces both lines, so the
/// accept is exact physical identity, not a heuristic. Every other outcome —
/// non-overlay, unmappable, probe failure, mismatch — refuses exactly as
/// before, with the caller's own message unchanged.
///
/// One implementation serves the observer and `p11scope-discover`: the trait
/// and seam, the real mmap probe, and the bounded maps reader with its
/// parser all live here. Budget accounting is the caller's: the observer
/// passes a thin adapter over `CaptureWorkBudget` (identical charging), the
/// helper passes [`UnboundedProbeBudget`].
#[cfg(feature = "identify")]
pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794c_7630;
/// Btrfs `f_type`: files reached directly (not through overlay) whose
/// mount-table device can differ from the maps-rendered device, like the
/// overlay split, so the same self-mapping proof applies.
#[cfg(feature = "identify")]
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

/// The accounting surface the probe's `/proc/self/maps` read charges. The
/// observer adapts `CaptureWorkBudget` 1:1 (deadline, per-chunk and per-line
/// units, bytes); the helper has no budget and passes
/// [`UnboundedProbeBudget`]. The 1 MiB single-line cap and stop-at-match
/// bound apply in both.
#[cfg(feature = "identify")]
pub trait ProbeBudget {
    /// True when the caller is already stopped (deadline or ceiling).
    fn probe_expired(&mut self) -> bool;
    /// Bytes the read may take this chunk, honouring the caller's ceilings.
    fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize;
    /// Spend one work unit; false refuses (exhausted).
    fn probe_spend(&mut self) -> bool;
    /// Record bytes actually read.
    fn probe_record_io(&mut self, bytes: usize);
}

/// [`ProbeBudget`] for callers without a capture budget: never expires,
/// always allows, always spends, records nothing. The probe's own bounds
/// (stop at the mapping's line, 1 MiB single-line cap, fail closed) still
/// apply.
#[cfg(feature = "identify")]
pub struct UnboundedProbeBudget;

#[cfg(feature = "identify")]
impl ProbeBudget for UnboundedProbeBudget {
    fn probe_expired(&mut self) -> bool {
        false
    }

    fn probe_allowed_io(&mut self, _operation_bytes: u64, wanted: usize) -> usize {
        wanted
    }

    fn probe_spend(&mut self) -> bool {
        true
    }

    fn probe_record_io(&mut self, _bytes: usize) {}
}

#[cfg(feature = "identify")]
pub trait SelfMappingProbe {
    /// Whether `file` was reached through an overlay mount (`fstatfs` magic).
    fn fd_is_on_overlayfs(&self, file: &std::fs::File) -> bool;
    /// Whether `file` was reached directly on btrfs (`fstatfs` magic, not
    /// through overlay: overlay reports its own magic). Like overlay, the
    /// mount-table device can differ from the maps rendering, so the same
    /// proof applies.
    fn fd_is_on_btrfs(&self, file: &std::fs::File) -> bool;
    /// The checked overlay answer: `Err` when the membership could
    /// not be asked, so callers that must not mistake "could not
    /// ask" for "not overlay" fail closed. Defaults to the plain
    /// answer; the kernel probe asks for real.
    fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        Ok(self.fd_is_on_overlayfs(file))
    }
    /// The checked btrfs answer, like the overlay one.
    fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        Ok(self.fd_is_on_btrfs(file))
    }
    /// How the kernel renders `file` in `/proc` maps: one private read-only
    /// page of the fd, then its own maps line. `None` is inconclusive and
    /// always refuses. The read is charged to `budget` and stops at the
    /// mapping's line.
    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey>;
}

/// [`SelfMappingProbe`] against the live kernel.
#[cfg(feature = "identify")]
pub struct KernelSelfMappingProbe;

#[cfg(feature = "identify")]
impl SelfMappingProbe for KernelSelfMappingProbe {
    fn fd_is_on_overlayfs(&self, file: &std::fs::File) -> bool {
        fd_is_on_overlayfs(file)
    }

    fn fd_is_on_btrfs(&self, file: &std::fs::File) -> bool {
        fd_is_on_btrfs(file)
    }

    fn fd_is_on_overlayfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        fd_fstatfs_type(file).map(|magic| magic == OVERLAYFS_SUPER_MAGIC)
    }

    fn fd_is_on_btrfs_checked(&self, file: &std::fs::File) -> Result<bool, String> {
        fd_fstatfs_type(file).map(|magic| magic & 0xffff_ffff == BTRFS_SUPER_MAGIC)
    }

    fn kernel_maps_key(
        &self,
        file: &std::fs::File,
        budget: &mut dyn ProbeBudget,
    ) -> Option<ObjectKey> {
        kernel_maps_key_for(file, budget)
    }
}
#[cfg(feature = "identify")]
pub use crate::identity::proof_gaps::{ProofGapReason, proof_gap_reason};
