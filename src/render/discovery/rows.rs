//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The rows of a module and of its files, as the report writes them.
#![expect(
    clippy::disallowed_fields,
    reason = "the derives write and compare whole rows"
)]

use super::*;

/// One object this capture pinned. `path` is the pathname the source that found
/// it saw: for anything the memory scan found that is a path in the **target's**
/// mount namespace, which the observer may be unable to open and which may name
/// a different file — or none — on the host. The identity is `{dev, ino, sha256}`;
/// the path is a label.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ObjectSummary {
    /// Tells objects apart, together with the digest; the numbers below repeat and
    /// change. `None` when nothing pinned the object.
    #[serde(skip)]
    pub identity: Option<crate::discovery::identity::KernelFileIdentity>,
    pub dev: (u64, u64),
    pub ino: u64,
    /// `None` when nothing pinned this object, so no digest was ever taken —
    /// an absence, never an empty digest.
    pub sha256: Option<String>,
    pub path: String,
    pub build_id: Option<String>,
    /// `"mountinfo"` when the whole `{dev, ino}` was comparable against the
    /// mapping, `"stat"` when only the inode was, `"unpinned"` when this
    /// capture never pinned the object and compared nothing.
    pub identity_source: &'static str,
    /// Why `identity_source` is `"stat"` rather than `"mountinfo"`.
    pub note: Option<String>,
    /// Exact canonical ownership: `scan`, `manifest`, or both.
    pub sources: Vec<&'static str>,
}

/// One module discovery found, with everything known about how it was found.
/// Same path caveat as `ObjectSummary`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DiscoveredModule {
    /// Capture-local stable ownership ID. It is renderer metadata only and is
    /// deliberately absent from the public report schema.
    #[serde(skip)]
    pub id: ModuleId,
    /// The deciding admission class label, renderer metadata like `id`.
    /// Absent from the schema.
    #[serde(skip)]
    pub admission_class: Option<&'static str>,
    /// What is missing of the calls before its hooks. Renderer metadata like
    /// `id`.
    #[serde(skip)]
    pub early_use: crate::render::completeness::EarlyUse,
    /// The file has other bytes since and is known under a later ID with them.
    /// Renderer metadata like `id`.
    #[serde(skip)]
    pub replaced: bool,
    /// Tells whether a hooked file is this one, together with the digest; the
    /// numbers below repeat and change. `None` when nothing pinned the module.
    #[serde(skip)]
    pub identity: Option<crate::discovery::identity::KernelFileIdentity>,
    pub dev: (u64, u64),
    pub ino: u64,
    /// `None` when nothing pinned the module object itself.
    pub sha256: Option<String>,
    pub path: String,
    pub build_id: Option<String>,
    /// Tells two files with the same path and numbers apart; absent on the
    /// wire for every ordinary module.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer: Option<ModuleLayer>,
    /// Every object this module's **planned slots** attach into — a forwarded
    /// entry lands in a dependency, not in the module that published it. An
    /// entry that never became a slot is in `skipped`, not here.
    pub objects: Vec<ObjectSummary>,
    /// `"scan"`, `"manifest"`, `"prearm"`, or a `+`-joined combination.
    pub sources: Vec<&'static str>,
    /// A second source described the same targets (spec §4.12).
    pub corroborated: bool,
    /// Which §4.12 outcome each source pairing produced, so an agreement and a
    /// conflict are never indistinguishable in the record. One entry per
    /// `--manifest` that named this object, so two manifests naming one object
    /// show both outcomes rather than the first hiding the second:
    /// `single_source` (nothing to corroborate against), `agreed`, `conflict`
    /// (both sources decoded targets and they differ), `scan_empty` (the scan
    /// pinned this object but decoded no table in it — the documented use of
    /// `--manifest`), `uncorroborated` (not mapped in scope, or no scan),
    /// `identity_mismatch` (a manifest naming this object was ignored: the
    /// mapped bytes are not the ones it records).
    pub corroboration: Vec<&'static str>,
    pub tables: Vec<TableSummary>,
    /// How many interfaces were seen — the most any one source saw, never the
    /// sum across sources. Never their names: those are bytes read out of the
    /// target and stay in `inspect` (spec §4.3, allowlist v1).
    pub interfaces: usize,
    /// This module's own unattachable entries, and why.
    pub skipped: Vec<SkippedOut>,
    /// Pre-arm watch interval (packet 6.13). `None` — and absent on the wire —
    /// for every module no `--prearm-module` named. Discovery emits only this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watch: Option<PrearmWatch>,
    /// Per-module attach instant, `CLOCK_MONOTONIC`, merged at evidence
    /// assembly from real attach-complete stamps (never the once-only session
    /// stamp). Triple-state: absent before assembly, null when assembled
    /// with nothing attached, otherwise the max over the declared set's
    /// real stamps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attached_at_ns: Option<Option<u64>>,
    /// Explicit unobserved intervals, merged at evidence assembly. Absent
    /// means undisclosed (never-mapped pre-arm, unattached modules); an
    /// explicitly empty list reads as exact only with an R2-D1-6 proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unobserved_windows: Option<Vec<UnobservedWindow>>,
    /// Mid-capture retires of this module folded into its last
    /// `coverage_retired` window past the per-module window cap, merged at
    /// evidence assembly. Present (0 when nothing folded) exactly when the
    /// module has a counting-coverage retire window; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_retired_folded: Option<u64>,
    /// First complete attach instant, `CLOCK_MONOTONIC`, merged at evidence
    /// assembly: for each endpoint (the declared set under a watch, else
    /// every attach point of the module) the earliest real stamp over
    /// every slot the plan ever held for it, then the maximum over the
    /// endpoints. `attached_at_ns` reads the current slots, so a probe
    /// replaced mid-capture moves it later; this instant stays at the
    /// first attach. Calls after it are observed unless another disclosed
    /// window says otherwise, with one known exception: a mid-capture probe
    /// replacement can miss calls in its detach-reattach interval, which is
    /// not yet disclosed as a window (at most a `physical static probe gap`
    /// row, without times). Absent when any endpoint never attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_attached_at_ns: Option<u64>,
    /// The first attach of each endpoint that ever attached, by file
    /// offset: no call that entered before `began_ns` can be counted and
    /// every call that entered after `attached_ns` is counted unless a
    /// disclosed window says otherwise (or a later probe replacement's
    /// detach-reattach interval, not yet disclosed as a window, missed it).
    /// Absent when no endpoint attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_attach_points: Option<Vec<FirstAttachPoint>>,
    /// Who first loaded this file, learned modules only. `None` — and
    /// absent on the wire — for every module no learn event staged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_loaded_by: Option<FirstLoadedBy>,
}
