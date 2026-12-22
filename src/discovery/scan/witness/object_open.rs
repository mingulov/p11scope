//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/witness.rs
//!
//! Opening a mapped object and guarding its identity.

use super::*;

/// Cause recorded when a mapping read returns zero bytes. Against a live
/// pin this is a short file-backed read; against a dead pin the snapshot
/// loop below renames it to [`ZERO_READ_EXIT_CAUSE`] — a zero-length read
/// from `/proc/<pid>/mem` proves the target's mm is gone (an unmapped VMA
/// in a live process fails with EIO instead).
pub(in crate::discovery::scan) const ZERO_READ_CAUSE: &str = "the read returned no bytes";

/// Exact cause for a zero-length mapping read against a dead pin: the
/// target exited mid-snapshot, so the mapping vanished with its process.
/// Keeps the `partial snapshot` prefix (and its byte counts) so the gap
/// still truncates the scan it came from.
pub(in crate::discovery::scan) const ZERO_READ_EXIT_CAUSE: &str =
    "the process exited during the snapshot";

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
pub(in crate::discovery::scan) fn target_maps_now_empty(pid: u32) -> bool {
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
pub(in crate::discovery::scan) fn zero_read_names_exit(view: &ProcessView) -> bool {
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
pub(in crate::discovery::scan) fn zero_read_names_exit_with(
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

/// One foreign-root open failure held for its own per-object gap record.
pub(in crate::discovery::scan) struct ForeignOpenFailure {
    pub(in crate::discovery::scan) subject: String,
    pub(in crate::discovery::scan) reason: String,
    pub(in crate::discovery::scan) root: String,
}

/// Per-object gaps for foreign-root open failures: JSON and `-v`
/// keep every object (the fold belongs to concise rendering only, grouped
/// per distinct reason there). Only a retained-root open failure gains the
/// target-root suffix that names the foreign root; any other refusal keeps
/// its exact wording and its own record.
pub(in crate::discovery::scan) fn foreign_root_skips(
    failures: Vec<ForeignOpenFailure>,
) -> Vec<Skipped> {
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
pub(in crate::discovery::scan) struct OpenedMappedObject {
    pub(in crate::discovery::scan) file: File,
    pub(in crate::discovery::scan) guard_exempt: bool,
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
pub(in crate::discovery::scan) fn map_files_fallback_triggered(failure: &MappedOpenError) -> bool {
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
pub(in crate::discovery::scan) enum MapFilesRefusal {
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
pub(in crate::discovery::scan) fn map_files_open_proven(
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
pub(in crate::discovery::scan) fn open_object_with_map_files_fallback(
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
pub(in crate::discovery::scan) fn hint_identity(hint: &Path) -> Option<(u64, u64)> {
    let metadata = open_object(hint).ok()?.metadata().ok()?;
    Some((metadata.ino(), metadata.len()))
}

/// How a `--module` hint matched a mapped object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::scan) enum HintMatch {
    /// The target's rendered pathname equals the hint verbatim.
    Path,
    /// The hint's own inode number equals the mapped object's.
    Inode,
}

/// Physical identity read from an already-open object. Unlike the device rendered in
/// `/proc/<pid>/maps`, two `st_dev` values read by this observer are comparable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::discovery::scan) struct OpenedHintIdentity {
    pub(in crate::discovery::scan) device: u64,
    pub(in crate::discovery::scan) inode: u64,
    pub(in crate::discovery::scan) size: u64,
}

pub(in crate::discovery::scan) fn opened_hint_identity(
    file: &File,
) -> Result<OpenedHintIdentity, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat opened module object: {error}"))?;
    Ok(OpenedHintIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        size: metadata.len(),
    })
}

pub(in crate::discovery::scan) fn opened_hint_identity_gate(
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
pub(in crate::discovery::scan) fn hint_gate(
    kind: HintMatch,
    hint: &Path,
    actual: &File,
) -> Result<(), String> {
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
pub(in crate::discovery::scan) fn first_attributable_hint(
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

/// Why `/proc/<pid>/mem` could not be opened, and whether that is a published
/// discovery loss. `ESRCH` is proof the process ended — the ordinary end of a
/// process, dropped silently like a pid that exited before discovery (the
/// exit ledger counts the generation), and nothing a capture that keeps
/// running can still read. It would otherwise publish one undeduplicable
/// record per finished subprocess, the pid in both the subject and the message,
/// on every `--cgroup` capture of a workload that forks per unit of work. Every
/// refusal — ptrace, Yama, anything unreadable — is a real loss and stays loud.
pub(in crate::discovery::scan) fn opened_file_identity_guard(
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
pub(in crate::discovery::scan) fn check_opened_key(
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
        &scopekit_identity::file::probe::KernelSelfMappingProbe,
    ) {
        return Ok(());
    }
    Err(opened_key_mismatch(actual, expected))
}

/// The resolution-impossible comparison: the fd's own key against the
/// maps key, with the kernel's rendering deciding splits on any
/// filesystem (see `unresolved_fd_matches_maps`). Same refusal wording
/// as [`check_opened_key`].
pub(in crate::discovery::scan) fn check_unresolved_key(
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

pub(in crate::discovery::scan) fn opened_key_mismatch(
    actual: ObjectKey,
    expected: ObjectKey,
) -> String {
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
