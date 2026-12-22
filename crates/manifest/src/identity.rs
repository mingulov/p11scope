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
pub use self::bounded::*;

#[cfg(feature = "identify")]
mod bounded;
#[cfg(feature = "identify")]
use std::os::unix::fs::FileExt as _;
#[cfg(feature = "identify")]
use std::path::Path;

#[cfg(feature = "identify")]
use crate::maps::ObjectKey;
#[cfg(feature = "identify")]
use scopekit_elf::ProofMeter;
#[cfg(feature = "identify")]
use scopekit_elf::ranged_exports_authoritative;
#[cfg(feature = "identify")]
use scopekit_elf::{
    DUPLICATE_FLOOD_REFUSAL, ElfAbi, ExportWalk, MAX_BOUNDED_PROOF_BYTES, classified_object,
    classified_validated_object, exports_matching_in_object, exports_proof_within_prefix,
    found_exports_resolve_within_prefix, function_starts_in_object, read_table_bounds_with,
    validated_segment_ranges,
};
#[cfg(feature = "identify")]
use scopekit_heldfile::{
    CappedRead, ProbeBudget, hex, read_object_bytes_capped_with_digest,
    read_object_bytes_with_digest,
};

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
    match scopekit_heldfile::open_object(path)
        .map_err(String::from)
        .and_then(|file| inspect_file(&file))
    {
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
    /// export whitelist as [`scopekit_elf::exports_matching`] (defined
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
