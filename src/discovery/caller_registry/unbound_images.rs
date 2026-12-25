//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// How one unidentified caller image's executable was named (or why
/// it stays unknown). The join key is always the row's
/// domain-tagged task cookie against the EXEC record's ticket —
/// never a bare PID. JSON vocabulary: [`ExeResolution::json_label`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ExeResolution {
    /// A live process at the image's pid whose start time predates
    /// the EXEC and whose `/proc/<pid>/exe`, opened and mapped
    /// itself, probes to the joined `(dev, ino)`.
    ProcAlive,
    /// An exe identity the scan already learned from an admitted
    /// caller, with the same `(dev, ino)` (re-verified by the
    /// mapping probe).
    ScanLearned,
    /// The lazy system-binary index matched the joined `(dev, ino)`.
    SystemIndex,
    /// A `(dev, ino)` joined but no source named a path for it
    /// (deleted file, container overlay, or a binary outside the
    /// system index).
    PathUnknown,
    /// The EXEC record arrived but its exe pair is `(0, 0)`: the
    /// kernel read failed.
    ExeUnavailable,
    /// No EXEC record joined this image and no lifecycle loss was
    /// observed: the exec predates the capture, the image is a fork
    /// child that never exec'd, or the ticket was unavailable (PID
    /// scope stamps none).
    NoExecRecord,
    /// No EXEC record joined this image while lifecycle evidence
    /// was lost in its domain: the record may be among the loss.
    ExecRecordLost,
}

impl ExeResolution {
    /// Finite JSON vocabulary for `unbound_use.executables[]`.
    pub(crate) const fn json_label(self) -> &'static str {
        match self {
            Self::ProcAlive => "proc_alive",
            Self::ScanLearned => "scan_learned",
            Self::SystemIndex => "system_index",
            Self::PathUnknown => "path_unknown",
            Self::ExeUnavailable => "exe_unavailable",
            Self::NoExecRecord => "no_exec_record",
            Self::ExecRecordLost => "exec_record_lost",
        }
    }

    /// True once a path names the image.
    pub(crate) const fn is_resolved(self) -> bool {
        matches!(
            self,
            Self::ProcAlive | Self::ScanLearned | Self::SystemIndex
        )
    }
}

/// One unidentified caller image's executable: the EXEC-joined
/// `(dev, ino)` pair with its userspace resolution. Invariants: a
/// resolved image carries `Some` path, a nonzero pair, and every
/// distinct canonical spelling that verified to the pair (sorted,
/// primary included, so exactly one entry when unambiguous); an
/// unknown image carries no path and no candidates.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct UnboundExe {
    pub id: scopekit_identity::KernelExeId,
    pub path: Option<String>,
    pub resolution: ExeResolution,
    pub identity_candidates: Vec<String>,
}

impl UnboundExe {
    /// True when two or more distinct canonical paths verified to
    /// the same pair: the shown path is kept (never dropped to
    /// unknown) and the ambiguity is disclosed beside it.
    pub(crate) fn identity_ambiguous(&self) -> bool {
        self.identity_candidates.len() > 1
    }
}

/// The unidentified caller image one unbound row names (slice 1):
/// the row's domain-tagged task cookie, with the row's host tgid,
/// first-association instant, folded entries, and resolved
/// executable. Cookies are equality-only and never publish; only
/// counts, host pids, and executables reach output.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct UnboundImage {
    pub cookie: DomainCookie,
    pub pid_host: u32,
    pub first_call_ns: u64,
    pub calls: u64,
    pub exe: UnboundExe,
}

/// Slice-1 bounds for unidentified caller-image sets (LIM-1: never
/// lowered). The per-module bound mirrors the pending-exec-newcomer
/// bound (one entry per retainable caller); the run-wide bound
/// mirrors the kernel ticket budget (cookies never reuse
/// in-capture, so distinct images cannot outnumber minted tickets
/// within one domain). Saturation is a disclosed lower bound, never
/// a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnboundImageLimits {
    pub per_module: usize,
    pub global: usize,
}

/// Default per-module unidentified-image bound (LIM-1).
pub(crate) const DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE: usize = 4096;
/// Default run-wide unidentified-image bound (LIM-1).
pub(crate) const DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL: usize = 16_384;

/// Per-module folded-instance join-key bound: named instance rows in
/// one module's departed aggregate (mirroring the identity bounds).
pub(crate) const MAX_FOLDED_INSTANCES_PER_MODULE: usize = 4096;
/// Run-wide folded-instance join-key bound.
pub(crate) const MAX_FOLDED_INSTANCES_GLOBAL: usize = 16_384;

impl Default for UnboundImageLimits {
    fn default() -> Self {
        Self {
            per_module: DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE,
            global: DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL,
        }
    }
}

pub(super) const UNBOUND_USE_SUBJECT: &str = "used by an unidentified caller image";
pub(super) const WITNESS_WITHOUT_MAPPING: &str = "native witness without mapping evidence";
pub(super) const WITNESS_UNKNOWN_MODULE: &str = "native witness for an unknown module";
pub(crate) const WITNESS_SHARED_ENDPOINT: &str = "ambiguous shared endpoint";
pub(crate) const DEMOTED_COUNT_REJECTED: &str = "rejected demoted count";
/// A count refused before any call of its pair was in a row.
pub(crate) const FIRST_COUNT_REJECTED: &str = "counted calls without a row";
pub(crate) const REVIVED_FOLDED_COUNT: &str = "revived folded count";
/// Every gap that names calls of a refused count. With the calls in the rows
/// they give the kernel's own count.
#[cfg(test)]
pub(crate) const REFUSED_COUNT_SUBJECTS: [&str; 3] = [
    DEMOTED_COUNT_REJECTED,
    FIRST_COUNT_REJECTED,
    REVIVED_FOLDED_COUNT,
];
pub(crate) const DEMOTED_COUNT_PLACED: &str = "demoted count placed";

/// Where every decided native witness row went, each row exactly once
/// (C4 review M3): `edge` witnessed one caller edge, `module` became one
/// module's `unbound_use` row, `ambiguous` named an endpoint several
/// admitted modules share (no edge, no module-level use), `unresolved`
/// named no registered module. The sum equals the binder census's
/// `bound + unbound`, and `module` equals the sum of every module's
/// `unbound_use.rows`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WitnessPlacement {
    pub edge: u64,
    pub module: u64,
    pub ambiguous: u64,
    pub unresolved: u64,
}

/// One publication-time pending-count placement (P3): where the count
/// landed — decided together with its witness, from the same committed
/// state, so the two can never diverge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingCountDecision {
    /// The coordinator's handle from [`Mutation::NotePendingCount`].
    pub pending_id: u64,
    pub outcome: PendingCountOutcome,
}

/// A copy of one direct count mutation and its resulting published edge total.
/// This carries no pair identity or implication about native ownership.
#[derive(Clone, Copy)]
pub(crate) struct CountPublication {
    pub caller: CallerId,
    pub module: Option<ModuleId>,
    pub staged: u64,
    pub base: u64,
    pub edge_total: Option<u64>,
}

/// A pending count's publication-time outcome (P3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingCountOutcome {
    /// Exactly one edged, admitted module took the count (and the
    /// witness): the pair binds there.
    Placed { module: ModuleKey },
    /// The count dropped with its witness (module-level or ambiguous):
    /// the pair finalizes, never to promote later.
    Rejected { reason: PendingRejection },
    /// Exactly one edged module, but it is not admitted: the witness
    /// sits on the edge while the count waits — the pair stays pending
    /// and re-resolves on the next advance (self-healing after
    /// admission, like the placed-count path).
    Unadmitted { module: ModuleKey },
}

/// Why a publication rejected a pending count (P3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingRejection {
    /// Two or more edged modules (or none of several candidates): the
    /// witness reads ambiguous.
    Ambiguous,
    /// No edged module: the witness went module-level or unresolved.
    NoEdge,
}

/// One bound row's publication-time placement (P3): the shared witness
/// and count verdict from [`CallerRegistry::place_bound_row`].
#[derive(Debug, Clone)]
pub(super) enum RowPlacement {
    /// Exactly one edged module takes the witness and the count.
    Edge { key: ModuleKey, id: ModuleId },
    /// No edged module, one candidate: module-level use.
    NoMapping { key: ModuleKey },
    /// No candidate at all.
    Unresolved,
    /// Several candidates with no single edge: ambiguous.
    Shared,
}

impl WitnessPlacement {
    #[cfg(test)]
    pub(crate) fn total(&self) -> u64 {
        self.edge + self.module + self.ambiguous + self.unresolved
    }
}
