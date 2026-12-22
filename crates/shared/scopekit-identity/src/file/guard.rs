//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The per-range proof verdicts: one shared core for the scan-side
//! guard and the pin-side fallback.
//!
//! Ports `RangeProofVerdict`, `range_proof_verdict`, `GuardOutcome`
//! (`src/discovery/scan/witness.rs`), `original_file_witness_required`
//! (`src/discovery/overlay_witness.rs`), and the pin-side proof
//! (`pin_proof_outcome`, `pin_proof_assembly`, the deleted-marker
//! helpers in `src/discovery/identity/file_proofs_keys.rs`) so the two sides can never
//! diverge again on witness, stranger or best-effort-skip handling.
//!
//! Three deliberate extractions (the crate has no maps or view types):
//! callers pass `is_caller` (computed by `is_caller_range`, which stays
//! parser-side), deleted-marker bits (computed by the byte predicates
//! here), and pre-read range identities. The batch-shape check ("one
//! verdict per range") stays with the driver's batched read, and the
//! replaced-file reason arrives as a parameter (gap vocabulary stays
//! with the app's records, never hardcoded here). The snapshot
//! selection helpers (`pin_proof_ranges`, `pin_fallback_ranges`) stay
//! app-side: they query the scan snapshot, while this module proves
//! the selected group.

use crate::file::allowlist::OVERLAYFS_SUPER_MAGIC;
use crate::file::keys::{MapsFileKey, StatFileId};
use crate::file::map_files::MapFilesRefusal;
use crate::file::mapped::MappedFile;
use crate::file::probe::SelfMappingProbe;
use scopekit_heldfile::ProbeBudget;

/// What one range's `map_files` identity proves against the held
/// file: the per-range verdict shared by the scan-side guard and the
/// pin-side `map_files` fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeProofVerdict {
    /// The range is the held file and needs no witness.
    Proven,
    /// An equal caller range that still needs the original-file
    /// witness before it may join.
    NeedsWitness,
    /// The range is proven another file.
    Stranger(StatFileId),
    /// The range identity was unreadable (or the capability lacking):
    /// best effort keeps the path open and key match as the proof.
    Skipped,
}

/// Whether the held file plus the target identity needs the witness:
/// the held file sits on overlayfs (or its filesystem is unproven,
/// fail closed) and the target range's `(dev, ino)` equals the held
/// file, so equality alone cannot tell a stale lower mapping from the
/// fresh upper one. There is deliberately no kernel-version arm: on
/// older kernels the stale mapping already separates by `(dev, ino)`
/// (the legacy refusal, no witness spent) and the fresh one proves
/// like on newer kernels.
pub fn original_file_witness_required(held: &MappedFile, target: &StatFileId) -> bool {
    held.fs_magic
        .is_none_or(|magic| magic == OVERLAYFS_SUPER_MAGIC)
        && target == &held.identity
}

/// One range's verdict against the held file: equality proves, a
/// proven different file is a stranger, and an unreadable range — or
/// a refused capability, named once before the proof falls back to
/// mountinfo — skips best-effort. An equal caller range on overlayfs
/// (or an unproven filesystem) still needs the original-file witness,
/// since equality alone cannot tell a stale lower mapping from the
/// fresh upper file.
///
/// `is_caller` is the caller's `is_caller_range` answer for the range
/// (parser-side); `note_caps` runs exactly where the in-tree code
/// notes the missing `map_files` capability.
pub fn range_proof_verdict(
    held: &MappedFile,
    is_caller: bool,
    mapped: &std::io::Result<StatFileId>,
    note_caps: &mut dyn FnMut(),
) -> RangeProofVerdict {
    match mapped {
        Ok(identity) if *identity == held.identity => {
            if is_caller && original_file_witness_required(held, identity) {
                RangeProofVerdict::NeedsWitness
            } else {
                RangeProofVerdict::Proven
            }
        }
        Ok(identity) => RangeProofVerdict::Stranger(*identity),
        Err(error) if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => {
            note_caps();
            RangeProofVerdict::Skipped
        }
        Err(_) => RangeProofVerdict::Skipped,
    }
}

/// What the guard established for one candidate file: either the
/// legacy equality proved the join, or an overlay (or unproven
/// filesystem) caller range matched by `(dev, ino)` and still needs
/// the kernel witness before a provider row may join it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOutcome {
    /// The join is proved (or nothing needed proving).
    Proven,
    /// One caller range still needs the original-file witness.
    UnprovenOverlay {
        /// The first witness-requiring range, in group order.
        range: (u64, u64),
    },
}

/// One guard-group range with its pre-read `map_files` identity.
pub struct GuardRange {
    /// The range start (for messages and the witness handoff).
    pub start: u64,
    /// The range end.
    pub end: u64,
    /// The caller's `is_caller_range` answer for this range.
    pub is_caller: bool,
    /// The range's `vm_file` identity read (`Err` skips best-effort).
    pub identity: std::io::Result<StatFileId>,
}

/// Physical proof that the opened path is the mapped file: when
/// `map_files` can be followed, every mapped range's `vm_file` must
/// equal the opened fd's own self-mapped `vm_file` — like for like.
/// Best effort by design: without the privilege, or for a range
/// unmapped since, the path open and key match stay the proof; only a
/// proven different file refuses. A caller range the equality cannot
/// prove marks the join unproven instead of spending the witness here.
///
/// Ports the `mapped_file_guard` verdict loop over pre-read
/// identities: `None` held proves vacuously (no proof to run), and a
/// stranger refuses with the in-tree message naming `key`.
pub fn mapped_guard_outcome(
    held: Option<MappedFile>,
    key: MapsFileKey,
    ranges: &[GuardRange],
    note_caps: &mut dyn FnMut(),
) -> Result<GuardOutcome, String> {
    let Some(held) = held else {
        return Ok(GuardOutcome::Proven);
    };
    let expected = held.identity;
    let mut unproven: Option<(u64, u64)> = None;
    for range in ranges {
        match range_proof_verdict(&held, range.is_caller, &range.identity, note_caps) {
            RangeProofVerdict::Proven | RangeProofVerdict::Skipped => {}
            RangeProofVerdict::NeedsWitness => {
                if unproven.is_none() {
                    unproven = Some((range.start, range.end));
                }
            }
            RangeProofVerdict::Stranger(identity) => {
                return Err(format!(
                    "mapped range {:x}-{:x} is another file (st_dev {} st_ino {}) than the opened \
                     object (st_dev {} st_ino {}): maps key {}:{} inode {} names more than one file",
                    range.start,
                    range.end,
                    identity.dev.word(),
                    identity.ino,
                    expected.dev.word(),
                    expected.ino,
                    key.dev.major,
                    key.dev.minor,
                    key.ino
                ));
            }
        }
    }
    Ok(match unproven {
        Some(range) => GuardOutcome::UnprovenOverlay { range },
        None => GuardOutcome::Proven,
    })
}

/// Whether a pathname carries the kernel's replaced-file marker: a
/// scan-produced deleted path names an unlinked file, never a live
/// pathname to open.
pub fn path_is_deleted_marker(path: &str) -> bool {
    path.ends_with(" (deleted)")
}

/// Whether a maps entry's kernel-rendered pathname bytes carry the
/// replaced-file marker: the byte predicate behind the in-tree
/// `entry_is_deleted_marker` (which reads `entry.raw_path`).
pub fn range_path_is_deleted_marker(raw_path: Option<&[u8]>) -> bool {
    raw_path.is_some_and(|path| path.ends_with(b" (deleted)".as_slice()))
}

/// One pin-proof range: a same-key group member with its fresh
/// `map_files` identity read.
pub struct PinProofRange<'a> {
    /// The range start (for messages).
    pub start: u64,
    /// The range end.
    pub end: u64,
    /// The caller's `is_caller_range` answer for this range.
    pub is_caller: bool,
    /// The caller's [`range_path_is_deleted_marker`] answer.
    pub deleted_marker: bool,
    /// The fresh `map_files` identity read for this range.
    pub identity: &'a std::io::Result<StatFileId>,
}

/// The pinned raw the proof binds: the scanned path's marker bit and
/// the maps key every message names.
pub struct PinRaw {
    /// The caller's [`path_is_deleted_marker`] answer for the raw path.
    pub path_deleted: bool,
    /// The maps key under proof.
    pub key: MapsFileKey,
}

/// The pin-side proof over the complete same-key group: the opened
/// range (at `opened`) must be the held file — the first
/// held-versus-range inequality refusal — and then every proof range,
/// the opened one included, runs the per-range verdict, so a proven
/// stranger refuses and a caller range whose equality needs the
/// original-file witness stays unproven (the pin cannot spend the
/// scan's per-scan witness).
///
/// `replaced_reason` is the caller's replaced-file gap text (never
/// hardcoded here); `note_caps` threads through to
/// [`range_proof_verdict`].
pub fn pin_proof_outcome(
    held_file: &MappedFile,
    proof: &[PinProofRange<'_>],
    opened: usize,
    raw: &PinRaw,
    replaced_reason: &str,
    note_caps: &mut dyn FnMut(),
) -> Result<(), MapFilesRefusal> {
    use MapFilesRefusal::{Refused, Unproven};
    // A replaced file never proves here, however equal its still-
    // mapped copy reads: a deleted marker on the scanned path or on
    // any same-key proof range refuses with the named gap.
    if raw.path_deleted || proof.iter().any(|range| range.deleted_marker) {
        return Err(Refused(replaced_reason.into()));
    }
    let Some(first) = proof.get(opened) else {
        return Err(Unproven("the group has no VMA range to open".into()));
    };
    let ranged = match first.identity {
        Ok(ranged) => ranged,
        Err(error) => {
            return Err(Unproven(format!("VMA identity unreadable: {error}")));
        }
    };
    if held_file.identity != *ranged {
        return Err(Refused(format!(
            "map_files range {:x}-{:x} is another file (st_dev {} st_ino {}) than the \
             opened VMA file (st_dev {} st_ino {}): maps key {}:{} inode {} was refused \
             without a proven file",
            first.start,
            first.end,
            ranged.dev.word(),
            ranged.ino,
            held_file.identity.dev.word(),
            held_file.identity.ino,
            raw.key.dev.major,
            raw.key.dev.minor,
            raw.key.ino
        )));
    }
    for range in proof {
        match range_proof_verdict(held_file, range.is_caller, range.identity, note_caps) {
            RangeProofVerdict::Proven | RangeProofVerdict::Skipped => {}
            RangeProofVerdict::NeedsWitness => {
                return Err(Unproven(format!(
                    "map_files range {:x}-{:x} needs the original-file witness; the pin cannot spend it",
                    range.start, range.end
                )));
            }
            RangeProofVerdict::Stranger(identity) => {
                return Err(Refused(format!(
                    "mapped range {:x}-{:x} is another file (st_dev {} st_ino {}) than the opened \
                     object (st_dev {} st_ino {}): maps key {}:{} inode {} names more than one file",
                    range.start,
                    range.end,
                    identity.dev.word(),
                    identity.ino,
                    held_file.identity.dev.word(),
                    held_file.identity.ino,
                    raw.key.dev.major,
                    raw.key.dev.minor,
                    raw.key.ino
                )));
            }
        }
    }
    Ok(())
}

/// The shared accept/refuse comparison for one opened fd against its maps
/// key: equal keys accept; a split identity accepts only when the kernel
/// renders this exact fd at the maps key.
///
/// Ports `check_opened_key` (`src/discovery/scan/witness.rs`) over the crate's
/// probe seam: the probe arrives as a parameter (the in-tree code
/// hardcodes `KernelSelfMappingProbe`; the switch passes it), so tests
/// script both arms. On pre-6.8 kernels an overlayfs fd and its mappings
/// legitimately carry different keys; the probe asks the kernel how it
/// renders this exact fd before refusing.
pub fn check_opened_key(
    file: &std::fs::File,
    actual: MapsFileKey,
    expected: MapsFileKey,
    budget: &mut dyn ProbeBudget,
    probe: &impl SelfMappingProbe,
) -> Result<(), String> {
    if crate::file::probe::opened_file_matches_maps(file, actual, expected, budget, probe) {
        return Ok(());
    }
    Err(opened_key_mismatch(actual, expected))
}

/// The resolution-impossible comparison: the fd's own key against the
/// maps key, with the kernel's rendering deciding splits on any
/// filesystem. Ports `check_unresolved_key` (`src/discovery/scan/witness.rs`);
/// same refusal wording as [`check_opened_key`].
pub fn check_unresolved_key(
    file: &std::fs::File,
    actual: MapsFileKey,
    expected: MapsFileKey,
    budget: &mut dyn ProbeBudget,
) -> Result<(), String> {
    if crate::file::probe::unresolved_fd_matches_maps(file, actual, expected, budget) {
        return Ok(());
    }
    Err(opened_key_mismatch(actual, expected))
}

/// The opened-vs-mapped identity mismatch text both key checks refuse
/// with. Ports `opened_key_mismatch` (`src/discovery/scan/witness.rs`) exactly.
pub fn opened_key_mismatch(actual: MapsFileKey, expected: MapsFileKey) -> String {
    format!(
        "opened object identity {}:{} inode {} does not match mapped object {}:{} inode {}",
        actual.dev.major,
        actual.dev.minor,
        actual.ino,
        expected.dev.major,
        expected.dev.minor,
        expected.ino
    )
}

/// Splice the opened range's already-read identity into its maps-order
/// position among the sibling proofs: the fallback reads the opened
/// VMA range first (it must open before proving), then every other
/// same-key range, and the proof must run in maps order with the
/// opened index known. Verifies the threading instead of trusting it:
/// `opened` must address `first` in `group`, and `siblings` must be
/// exactly the group's other ranges in order (pointer identity on
/// both sides). `None` fails the caller closed to `Unproven` — a
/// racing VMA that left its group, never a misordered proof.
///
/// One assembled pin proof: the group in maps order, each entry with
/// its fresh identity read. Generic over the entry type like its
/// assembler below (the in-tree alias names `MapEntry`).
pub type PinProof<'a, T> = Vec<(&'a T, std::io::Result<StatFileId>)>;

/// Generic over the entry type (the in-tree copy names `MapEntry`):
/// only pointer identity and order matter here.
pub fn pin_proof_assembly<'a, T>(
    group: &[&'a T],
    opened: usize,
    first: &'a T,
    ranged: std::io::Result<StatFileId>,
    siblings: PinProof<'a, T>,
) -> Option<(PinProof<'a, T>, usize)> {
    if !group
        .get(opened)
        .is_some_and(|entry| std::ptr::eq(*entry, first))
    {
        return None;
    }
    if siblings.len() != group.len().saturating_sub(1) {
        return None;
    }
    let mut rest = siblings.iter();
    for (index, entry) in group.iter().enumerate() {
        if index == opened {
            continue;
        }
        match rest.next() {
            Some((sibling, _)) if std::ptr::eq(*sibling, *entry) => {}
            _ => return None,
        }
    }
    let mut proof = siblings;
    proof.insert(opened, (first, ranged));
    Some((proof, opened))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::allowlist::BTRFS_SUPER_MAGIC;

    fn held(dev: u64, ino: u64, magic: Option<u64>) -> MappedFile {
        MappedFile {
            identity: StatFileId::from_word(dev, ino),
            fs_magic: magic,
        }
    }

    #[test]
    fn deleted_markers_match_on_exact_suffix() {
        assert!(path_is_deleted_marker("/lib/x.so (deleted)"));
        assert!(!path_is_deleted_marker("/lib/x.so"));
        assert!(!path_is_deleted_marker("/lib/x.so (deleted) "));
        assert!(range_path_is_deleted_marker(Some(
            b"/lib/x.so (deleted)".as_slice()
        )));
        assert!(!range_path_is_deleted_marker(Some(b"/lib/x.so".as_slice())));
        assert!(!range_path_is_deleted_marker(None));
    }

    #[test]
    fn witness_needed_only_for_equal_overlay_identities() {
        let overlay = held(37, 9, Some(OVERLAYFS_SUPER_MAGIC));
        let ext4 = held(libc::makedev(8, 1), 42, Some(0xef53));
        assert!(original_file_witness_required(&overlay, &overlay.identity));
        assert!(!original_file_witness_required(
            &overlay,
            &StatFileId::from_word(47, 9)
        ));
        assert!(!original_file_witness_required(&ext4, &ext4.identity));
        assert!(!original_file_witness_required(
            &held(37, 9, Some(BTRFS_SUPER_MAGIC)),
            &held(37, 9, Some(BTRFS_SUPER_MAGIC)).identity
        ));
    }

    #[test]
    fn assembly_rejects_a_racing_group() {
        let (a, b) = (1u32, 2u32);
        let group = [&a, &b];
        let ok = |id: StatFileId| -> std::io::Result<StatFileId> { Ok(id) };
        let id = StatFileId::from_word(37, 9);
        assert!(pin_proof_assembly(&group, 0, &a, ok(id), vec![(&b, ok(id))]).is_some());
        // Opened index addresses the wrong entry.
        assert!(pin_proof_assembly(&group, 1, &a, ok(id), vec![(&b, ok(id))]).is_none());
        // Sibling set is short.
        assert!(pin_proof_assembly(&group, 0, &a, ok(id), vec![]).is_none());
        // Sibling order swapped.
        assert!(pin_proof_assembly(&group, 1, &b, ok(id), vec![(&b, ok(id))]).is_none());
    }
}
