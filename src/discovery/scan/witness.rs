//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan.rs

use super::*;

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
/// own `.dynsym` `STT_FUNC` definitions of standard names, `(name, offset)`.
/// Definitions only: an `STT_GNU_IFUNC` value is a resolver, not the
/// function, so IFUNC names count as exports but are absent from
/// `symbols` (their presence rides `getter_present` and the facts list).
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
    pub(super) fn offsets_of<'b>(&'b self, name: &'b str) -> impl Iterator<Item = u64> + 'b {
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
pub(super) fn proven_complete_legacy_prefix(
    table: &ScannedTable,
    exports: &ObjectExports<'_>,
) -> bool {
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

/// Cause recorded when a mapping read returns zero bytes. Against a live
/// pin this is a short file-backed read; against a dead pin the snapshot
/// loop below renames it to [`ZERO_READ_EXIT_CAUSE`] — a zero-length read
/// from `/proc/<pid>/mem` proves the target's mm is gone (an unmapped VMA
/// in a live process fails with EIO instead).
pub(super) const ZERO_READ_CAUSE: &str = "the read returned no bytes";

/// Exact cause for a zero-length mapping read against a dead pin: the
/// target exited mid-snapshot, so the mapping vanished with its process.
/// Keeps the `partial snapshot` prefix (and its byte counts) so the gap
/// still truncates the scan it came from.
pub(super) const ZERO_READ_EXIT_CAUSE: &str = "the process exited during the snapshot";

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
pub(super) fn target_maps_now_empty(pid: u32) -> bool {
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
pub(super) fn zero_read_names_exit(view: &ProcessView) -> bool {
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
pub(super) fn zero_read_names_exit_with(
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
pub(super) struct ForeignOpenFailure {
    pub(super) subject: String,
    pub(super) reason: String,
    pub(super) root: String,
}

/// Per-object gaps for foreign-root open failures: JSON and `-v`
/// keep every object (the fold belongs to concise rendering only, grouped
/// per distinct reason there). Only a retained-root open failure gains the
/// target-root suffix that names the foreign root; any other refusal keeps
/// its exact wording and its own record.
pub(super) fn foreign_root_skips(failures: Vec<ForeignOpenFailure>) -> Vec<Skipped> {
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
pub(super) struct OpenedMappedObject {
    pub(super) file: File,
    pub(super) guard_exempt: bool,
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
pub(super) fn map_files_fallback_triggered(failure: &MappedOpenError) -> bool {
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
pub(super) enum MapFilesRefusal {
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
pub(super) fn map_files_open_proven(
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
pub(super) fn open_object_with_map_files_fallback(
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
pub(super) fn hint_identity(hint: &Path) -> Option<(u64, u64)> {
    let metadata = open_object(hint).ok()?.metadata().ok()?;
    Some((metadata.ino(), metadata.len()))
}

/// How a `--module` hint matched a mapped object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HintMatch {
    /// The target's rendered pathname equals the hint verbatim.
    Path,
    /// The hint's own inode number equals the mapped object's.
    Inode,
}

/// Physical identity read from an already-open object. Unlike the device rendered in
/// `/proc/<pid>/maps`, two `st_dev` values read by this observer are comparable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OpenedHintIdentity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) size: u64,
}

pub(super) fn opened_hint_identity(file: &File) -> Result<OpenedHintIdentity, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat opened module object: {error}"))?;
    Ok(OpenedHintIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        size: metadata.len(),
    })
}

pub(super) fn opened_hint_identity_gate(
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
pub(super) fn hint_gate(kind: HintMatch, hint: &Path, actual: &File) -> Result<(), String> {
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
pub(super) fn first_attributable_hint(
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
pub(super) fn opened_file_identity_guard(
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
pub(super) fn check_opened_key(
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
pub(super) fn check_unresolved_key(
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

pub(super) fn opened_key_mismatch(actual: ObjectKey, expected: ObjectKey) -> String {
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
pub(super) fn unescape_mountinfo_field(field: &str) -> String {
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
pub(super) fn overlay_row_for(
    mountinfo: &str,
    merged: &std::path::Path,
) -> Option<(String, String)> {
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
pub(super) fn overlay_upperdir(super_opts: &str) -> Option<String> {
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
pub(super) fn overlay_lowerdirs(super_opts: &str) -> Option<Vec<String>> {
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
pub(super) fn witness_refusal(outcome: &WitnessOutcome) -> Option<String> {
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
pub(super) struct LowerSkip {
    pub(super) stage: LowerSkipStage,
}

/// Why one lower candidate did not prove: the finite vocabulary behind
/// the refusal notes. Notes name no pids, paths, indexes, addresses
/// or run detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LowerSkipStage {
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
    pub(super) fn note(self) -> String {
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
pub(super) fn prove_lower_candidates(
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
pub(super) fn with_lower_skips(held: &str, skips: &[LowerSkip]) -> String {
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
pub(super) fn mem_unavailable(error: &std::io::Error) -> (&'static str, bool) {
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
pub(super) fn wrapped_mem_failure_names_exit(text: &str) -> bool {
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
pub(super) fn mem_open_exited(pid: u32, error: &std::io::Error) -> bool {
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
pub(super) const COLD_EXIT_CHURN_MESSAGES: [&str; 10] = [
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
pub(super) fn cold_exit_churn_message(text: &str) -> bool {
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
pub(super) fn mem_open_exited_for_view(
    view: &ProcessView,
    pid: u32,
    error: &std::io::Error,
) -> bool {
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

/// The scan-level exited outcome: the engine proves the end through the
/// view's pin (`original_exited`) and stays silent when proven, so this is
/// never a public refusal skip and never an admitted scanned-absent view.
/// Shared by the entry check and the empty-maps classifier so the zombie /
/// exiting shape follows exactly the existing exited path.
pub(super) fn exited_before_discovery(pid: u32) -> String {
    format!("pid {pid} exited before discovery")
}

/// Post-read pin check: the export facts read after `before` are trusted only
/// when a fresh pin still matches it. A mismatch refuses with the changed-file
/// retry message; a failed re-pin refuses with the pin's own I/O message so a
/// non-change error is never misdescribed as a change. Fail-safe either way.
pub(super) fn check_pin_after_read(after: Result<Pin, String>, before: &Pin) -> Result<(), String> {
    match after {
        Ok(pin) if pin == *before => Ok(()),
        Ok(_) => Err("file changed while it was being scanned - retry".into()),
        Err(error) => Err(error),
    }
}
