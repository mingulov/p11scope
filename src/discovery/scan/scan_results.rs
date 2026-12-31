//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan.rs
//!
//! Scan requests, scanned tables and modules, outcomes.

use super::*;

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
    /// it. Set by `decode_candidate` for that, and by `publication_module`
    /// for what `C_GetFunctionList` returned, which has no extension in any
    /// PKCS#11 version; truncation, `decode_observed_words`, and anchor
    /// recovery never set it. A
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

/// Why a part of a returned table lacks the functions of the other files.
pub(crate) const SPLIT_TABLE_REASON: &str =
    "target belongs to another observed code object; provider ownership is uncertain";

impl ScannedTable {
    /// Whether this is the part that one file has of a table whose functions
    /// belong to several. Which provider the table is of stays unknown, so its
    /// return proves no function names.
    pub(crate) fn is_split(&self) -> bool {
        self.unpinned
            .iter()
            .any(|missing| missing.reason == SPLIT_TABLE_REASON)
    }

    /// Slots this table decoded: entries plus NULL holes plus records
    /// reconciliation moved aside. Stable across reconciliation, which
    /// moves entries to `unpinned` without changing the sum — so every
    /// consumer sizes this table by this count, never by re-reading the
    /// declared version's layout.
    pub(crate) fn decoded_slot_count(&self) -> usize {
        self.entries.len() + self.null_entries.len() + self.unpinned.len()
    }

    /// The file named functions of other libraries, without their places.
    pub(crate) fn has_functions_elsewhere(&self) -> bool {
        (self.unpinned.iter()).any(|missing| is_another_library_reason(&missing.reason))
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
#[allow(clippy::disallowed_fields, reason = "its own derives")]
pub struct ScannedModule {
    /// The kernel `vm_file` identity of the file this scan opened and read
    /// (`self_mapped_file`), when `map_files` was readable:
    /// the later pin must reopen exactly this file (a maps key alone is
    /// not one file on btrfs). `None` when unreadable or not scanned.
    pub mapped_identity: Option<scopekit_identity::file::keys::StatFileId>,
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
    /// The scan mint of the inventory requires it; `profile` and `trace` do
    /// not wait for it, because the exports of the file confirm a table
    /// entry by entry. Default `false` for every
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

/// Speculative tables kept per module by `merge_scanned_module`. A
/// provider file holds a legacy function list plus a handful of
/// versioned interface tables (single digits); 64 is far above any
/// legitimate surface while bounding run-long union growth (the
/// run-learned store already caps modules, not tables per module).
/// Past it, fresh heuristic tables drop and count instead of appending;
/// live-returned tables are proof (an observed export return), never
/// speculation, so they admit past this cap — up to
/// `MAX_LIVE_TABLES_PER_MODULE` live tables per module, past which
/// fresh live tables drop counted with live loss (never silent).
pub(crate) const MAX_MERGED_TABLES_PER_MODULE: usize = 64;

impl ScannedModule {
    /// Whether two scan results are one module: the same view, mount
    /// namespace, object key, path and pre-copy-up mark. A pre-copy-up module
    /// is never one with the plain module of the same key: they are different
    /// files under one maps identity. The decoder ABI does not count (of an
    /// ABI-mismatched twin, binding later drops the one it cannot use).
    #[expect(
        clippy::disallowed_fields,
        reason = "one program at two times: its own numbers are compared"
    )]
    pub(crate) fn same_module(&self, other: &Self) -> bool {
        self.view == other.view
            && self.mount_namespace == other.mount_namespace
            && self.key == other.key
            && self.path == other.path
            && self.pre_copy_up == other.pre_copy_up
    }

    /// Whether the entry's function is in the module's own file.
    #[expect(
        clippy::disallowed_fields,
        reason = "both numbers are of one scan of one program"
    )]
    pub(crate) fn has_in_own_file(&self, entry: &ScannedEntry) -> bool {
        entry.object == self.key
    }

    /// The program that has the module. What was read from the file itself shows
    /// none: that row stays when the last program is gone. Who only looks for
    /// running programs to scan them can use `view`: there is none for that row.
    pub(crate) fn user(&self) -> Option<ProcessViewId> {
        (self.view != ProcessViewId::RUN_LEARNED).then_some(self.view)
    }

    /// Stands for the mount namespace of a module that was read from its file
    /// and not from a process. No process has it. The pin of the learned or
    /// named file stands behind such a module, so it never says that a process
    /// had the file mapped.
    pub(crate) const READ_FROM_FILE: MountNamespaceId = MountNamespaceId {
        device: u64::MAX,
        inode: 0,
    };

    pub(crate) fn is_read_from_file(&self) -> bool {
        self.mount_namespace == Self::READ_FROM_FILE
    }

    /// Drops the other tables, and the interfaces that name them.
    pub(crate) fn keep_tables(&mut self, mut keep: impl FnMut(usize, &ScannedTable) -> bool) {
        let mut kept = 0;
        let numbers: Vec<_> = (self.tables.iter().enumerate())
            .map(|(index, table)| {
                keep(index, table).then(|| {
                    kept += 1;
                    kept - 1
                })
            })
            .collect();
        let mut keeps = numbers.iter();
        self.tables
            .retain(|_| keeps.next().is_some_and(Option::is_some));
        self.interfaces.retain_mut(|interface| {
            let named = interface.table;
            interface.table = named.and_then(|table| numbers[table]);
            named.is_none() || interface.table.is_some()
        });
    }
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
