//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// Physical module-instance identity, reusing the Phase 1 authority: the
/// (device, inode) file identity plus the whole-file SHA-256 that guards
/// against in-place replacement between passes. Two callers mapping
/// different objects at the same path are distinct instances; the path is
/// an attribute, never identity.
///
/// Boundary (F7b, S1): file identity is NOT load-instance authority.
/// A same-file double-load (two loader mappings of one file — notably
/// a `dlmopen` private-namespace double-load, whose objects own
/// distinct PKCS#11 session namespaces) carries one key and merges
/// into one module and one edge. The merge-by-construction stands:
/// same-key notes without scan evidence (a `dlopen` re-scan, a second
/// spelling) still merge, and for `dlopen` in one namespace the merge
/// is correct (same file → same loaded object → one session
/// namespace). What changed is the blind case: scan evidence now
/// carries the double-load verdict (`ScannedModule::double_loaded`,
/// from duplicate executable file-offset coverage), and a flagged
/// note fails the edge closed — live operations end unknown, later
/// calls void, and the `same-file double-load detected` gap names
/// the edge — instead of joining the instances' overlapping numeric
/// session handles. Per-call instance attribution (which instance a
/// call came from) still needs S2's entry-IP capture + mapping join.
/// Pinned by `d2_same_file_double_load_merges_boundary_for_s2`
/// (merge without evidence) and the owned-`dlmopen` detection
/// regression; S2's instance authority must replace both with
/// separation (see `docs/notes/s2-instance-authority.md`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ModuleKey {
    Physical {
        dev_major: u64,
        dev_minor: u64,
        ino: u64,
        sha256: Option<String>,
    },
    /// No comparable file identity (zero device/inode): keyed by path
    /// with an explicit uncertainty gap. Distinct objects that share both
    /// a zero key and a path would merge here — the gap says so.
    Unidentified { path: String },
}

impl ModuleKey {
    pub(crate) fn physical(
        dev_major: u64,
        dev_minor: u64,
        ino: u64,
        sha256: Option<String>,
        path: &str,
    ) -> Self {
        if dev_major == 0 && dev_minor == 0 && ino == 0 {
            Self::Unidentified {
                path: path.to_string(),
            }
        } else {
            Self::Physical {
                dev_major,
                dev_minor,
                ino,
                sha256,
            }
        }
    }
}

impl ModuleKey {
    /// The key as a reason suffix for a gap that has no module id (the
    /// module is not in the registry): gaps for different keys must
    /// stay distinct, since gap identity is the published fields.
    pub(super) fn gap_suffix(&self) -> String {
        match self {
            Self::Physical {
                dev_major,
                dev_minor,
                ino,
                ..
            } => format!(" [module key: dev {dev_major}:{dev_minor} inode {ino}]"),
            Self::Unidentified { path } => format!(" [module key: path {path}]"),
        }
    }
}

/// Scan-only admission verdict for one module instance (Phase 1 catalog
/// semantics, carried over verbatim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionState {
    Admitted,
    Refused,
    Unresolved,
}

impl AdmissionState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Refused => "refused",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Static facts about one module instance, from scan evidence.
#[derive(Debug, Clone)]
pub(crate) struct ModuleInfo {
    pub path: String,
    pub key: ModuleKey,
    /// Scan evidence (F7b): the mapping evidence behind this note
    /// shows this object loaded twice in the noting process
    /// (duplicate executable file-offset coverage — notably a
    /// `dlmopen` private-namespace double-load). Both projection
    /// paths (native and catalog) carry the scan's verdict, so the
    /// edge latch follows the latest note; synthetic notes without
    /// mapping evidence carry `false`.
    pub double_loaded: bool,
    pub build_id: Option<String>,
    pub identity_source: Option<String>,
    pub admission: AdmissionState,
    pub admission_class: Option<String>,
    pub admission_endpoints: Option<usize>,
    pub admission_reasons: Vec<String>,
}

/// How an edge's latest mapping observation was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingEvidence {
    /// A deep scan of the caller (catalog member or native owner).
    DeepScan,
    /// C1b: the caller's confirmed maps show the pinned object by exact
    /// `(device, inode)`; the caller itself was not decoded.
    MapsMatch,
}

impl MappingEvidence {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DeepScan => "deep_scan",
            Self::MapsMatch => "maps_match",
        }
    }
}

/// Lifecycle of one module instance across passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModuleLifecycle {
    Mapped,
    Unloaded,
    Unknown,
}

impl ModuleLifecycle {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Unloaded => "unloaded",
            Self::Unknown => "unknown",
        }
    }
}

/// Mapping state of one caller/module edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingState {
    /// The mapping was observed and neither endpoint has ended.
    Mapped,
    /// Observation ended with proof: the caller exited or retired, or a
    /// complete rescan of the live caller no longer shows the module.
    Ended,
    /// Lifecycle evidence is missing (the member was not scanned this
    /// pass): the mapping is neither confirmed nor refuted.
    Uncertain,
}

impl MappingState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Ended => "ended",
            Self::Uncertain => "uncertain",
        }
    }
}

/// Per-edge usage coverage: what the edge's usage columns can claim.
/// Published at `publish` from staged producer notes; never inferred from
/// a global flag.
///
/// - `Counted`: a counting feed (actual call observations) covers the
///   edge since `since_ns`; the count and recency are meaningful, and
///   `lossy` says records were lost (a zero is then not a fact).
///   `pid_exit` refines a lossy feed whose sole loss cause is a clean
///   PID-target exit (no records dropped): the count ran until the
///   exit and is a lower bound. Any generic loss clears it.
/// - `Witnessed`: positive use was witnessed (first at `first_ns`); count
///   and recency are unavailable. Never rendered idle.
/// - `WatchedNoUse`: every endpoint of the module is attached for this
///   caller since `since_ns` with clean health, and no use was seen — the
///   zero is a fact; `until_ns` is the last proven-clean instant once the
///   producer stopped (`None` while it runs).
/// - `Unknown`: nothing can be claimed, with the reason.
///
/// Positives (`Counted` entries, `Witnessed`) are monotonic history:
/// they survive loss, retirement, and unload. A global health regression
/// demotes every ongoing `WatchedNoUse` interval to `Unknown`; a new
/// interval may start only from the detecting read on. When the producer
/// stops, each watch ends at the last proven-clean instant (`until_ns`)
/// and stays a frozen fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UseCoverage {
    Counted {
        since_ns: u64,
        lossy: bool,
        /// The lossy feed's sole loss cause is a clean PID-target exit
        /// (implies `lossy`; cleared by any generic loss).
        pid_exit: bool,
    },
    Witnessed {
        first_ns: u64,
    },
    WatchedNoUse {
        since_ns: u64,
        until_ns: Option<u64>,
    },
    Unknown(UnknownReason),
}

impl UseCoverage {
    /// Stable state label (`entries.coverage.state`).
    pub(crate) const fn state(&self) -> &'static str {
        match self {
            Self::Counted { .. } => "counted",
            Self::Witnessed { .. } => "witnessed",
            Self::WatchedNoUse { .. } => "watched_no_use",
            Self::Unknown(_) => "unknown",
        }
    }

    pub(crate) const fn is_witnessed(&self) -> bool {
        matches!(self, Self::Witnessed { .. })
    }

    /// What is known of the calls made before the watch of this edge started.
    /// The one place that decides it, for every text and the JSON; `None` when
    /// none can be missing.
    ///
    /// `mapped_first_seen_ns` is the start of the pass that saw the mapping,
    /// which can be before the program loaded the library. So a time before
    /// the probes were set is no proof by itself: `probes` says which came
    /// first. A watch that began again later needs no such proof.
    pub(crate) fn earlier_calls(
        &self,
        mapped_first_seen_ns: u64,
        probes: Option<LibraryProbes>,
    ) -> Option<EarlierCalls> {
        let loaded = probes.map(|probes| probes.loaded);
        let (watch_ns, missing) = match self {
            Self::WatchedNoUse { since_ns, .. } => (
                *since_ns,
                loaded == Some(Loaded::BeforeProbes)
                    || probes.is_none_or(|probes| probes.set_ns < *since_ns),
            ),
            // Its own `since_ns` is only the first counted call.
            Self::Counted { .. } => (probes?.set_ns, loaded == Some(Loaded::BeforeProbes)),
            Self::Witnessed { .. } | Self::Unknown(_) => return None,
        };
        // Zero stands for a mapping whose time is unknown.
        if missing && mapped_first_seen_ns > 0 && mapped_first_seen_ns < watch_ns {
            return Some(EarlierCalls::Missing {
                before_ns: watch_ns,
            });
        }
        (loaded == Some(Loaded::NotKnown)).then_some(EarlierCalls::MayBeMissing {
            before_ns: watch_ns,
        })
    }
}

/// The calls of a program into a library before `before_ns`, when the watch
/// started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EarlierCalls {
    /// The library was mapped earlier: calls before that are not counted.
    Missing { before_ns: u64 },
    /// The program ran earlier, and nothing recorded shows when it loaded the
    /// library: it may have called before that.
    MayBeMissing { before_ns: u64 },
}

impl EarlierCalls {
    pub(crate) fn missing_before_ns(self) -> Option<u64> {
        match self {
            Self::Missing { before_ns } => Some(before_ns),
            Self::MayBeMissing { .. } => None,
        }
    }

    pub(crate) fn may_be_missing_before_ns(self) -> Option<u64> {
        match self {
            Self::MayBeMissing { before_ns } => Some(before_ns),
            Self::Missing { .. } => None,
        }
    }
}

/// The probes of a library, as one program that maps it meets them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LibraryProbes {
    /// When the last of them was set.
    pub set_ns: u64,
    pub loaded: Loaded,
}

/// When a program loaded a library, set against the library's probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Loaded {
    /// It was seen with the library before they were all set.
    BeforeProbes,
    /// It started after they were set, or a complete scan that began after
    /// they were set did not show the library.
    AfterProbes,
    NotKnown,
}

impl LibraryProbes {
    /// The probes set at `set_ns`, for the program of `edge` that started at
    /// `start_tick`.
    pub(crate) fn of(set_ns: u64, edge: &EdgeRecord, start_tick: Option<u64>) -> Self {
        use crate::process::{At, There, there_at};
        let started_later = || {
            start_tick.is_some_and(|tick| there_at(tick, At::Record(set_ns)) == There::BornLater)
        };
        let loaded = if edge.mapped_before_probes {
            Loaded::BeforeProbes
        } else if edge.not_mapped_ns.is_some_and(|at| at >= set_ns) || started_later() {
            Loaded::AfterProbes
        } else {
            Loaded::NotKnown
        };
        Self { set_ns, loaded }
    }
}

pub(crate) use p11scope_model::CoverageNote;

/// The watch half of an edge's coverage (negative evidence).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) enum Watch {
    #[default]
    Unset,
    Watching {
        since_ns: u64,
        /// The last proven-clean instant once the producer stopped; the
        /// interval is then a frozen fact.
        until_ns: Option<u64>,
    },
    Unknown(UnknownReason),
}

/// Staged coverage evidence for one edge: positive history plus the
/// current watch. The published [`UseCoverage`] derives from it.
#[derive(Debug, Clone, Default)]
pub(crate) struct EdgeCoverage {
    pub(super) counted_since_ns: Option<u64>,
    /// Through when the count is complete, known once the counting ended.
    pub(super) counted_until_ns: Option<u64>,
    /// Set by the loss steps below, with `clean_exit`.
    lossy: bool,
    /// The edge's counted loss is (so far) a clean PID-target exit
    /// only: no generic loss touched it. Implies `lossy`; any generic
    /// loss clears it.
    clean_exit: bool,
    pub(super) witnessed_first_ns: Option<u64>,
    pub(super) watch: Watch,
    /// The current watch state is a demotion (a health regression or an
    /// unproven interval): later unknown notes keep its reason. A later
    /// watch note starts a new interval and clears it.
    pub(super) demoted: bool,
    /// Sticky (R-C51-1): an unbound CALLER_USE row named this caller's
    /// pid, so no watch of this edge can be a fact; it reads
    /// `use_before_admission` and no watch starts again.
    pub(super) use_before_admission: bool,
}

impl EdgeCoverage {
    pub(super) fn lossy(&self) -> bool {
        self.lossy
    }

    pub(super) fn clean_exit(&self) -> bool {
        self.clean_exit
    }

    /// Records or counts were lost for a reason other than the target's
    /// exit: the exit alone no longer explains this edge.
    pub(super) fn generic_loss(&mut self) {
        self.lossy = true;
        self.clean_exit = false;
    }

    /// The counted process exited cleanly. An edge already lossy keeps its
    /// earlier cause.
    pub(super) fn loss_by_clean_exit(&mut self) {
        if !self.lossy {
            self.clean_exit = true;
        }
        self.lossy = true;
    }

    /// Counts that arrive after the capture lost its counts are lower
    /// bounds. `by_clean_exit` says the exit alone is why; otherwise the
    /// cause the edge already has stands.
    pub(super) fn counted_after_loss(&mut self, by_clean_exit: bool) {
        if by_clean_exit {
            self.loss_by_clean_exit();
        } else {
            self.lossy = true;
        }
    }
}

/// One admission-state change of a retained module (`from` → `to`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdmissionChange {
    pub from: AdmissionState,
    pub to: AdmissionState,
    pub at_ns: u64,
}

/// One caller/module edge: mapping evidence plus cumulative usage.
#[derive(Debug)]
pub(crate) struct EdgeRecord {
    pub caller: CallerId,
    pub module: ModuleId,
    pub mapping: MappingState,
    pub mapping_reason: Option<String>,
    /// How the latest mapping note was established (`mapping.evidence`).
    pub mapping_evidence: MappingEvidence,
    pub mapping_first_seen_ns: u64,
    pub mapping_last_seen_ns: u64,
    /// Transitions from mapped to absent-while-live observed across
    /// passes (unload/reload evidence).
    pub mapping_interruptions: u64,
    /// The mapping was seen while a probe of the library was still to be set,
    /// so calls made before that are missing from the count.
    pub(super) mapped_before_probes: bool,
    /// The start of the last complete scan of the program before the mapping
    /// was seen: the library was not there yet.
    pub(super) not_mapped_ns: Option<u64>,
    pub entry_count: u64,
    pub entry_saturated: bool,
    /// The call this caller was admitted on, before it is counted.
    pub(super) called_first_ns: Option<u64>,
    pub entry_first_seen_ns: Option<u64>,
    pub entry_last_seen_ns: Option<u64>,
    pub entry_in_flight: bool,
    /// The publication pass that last raised the entry count
    /// (Choice 3): the per-pass activity signal ("rose since
    /// previous pass"), read against the registry's pass clock.
    /// Stamped on every strict count advance; a saturated rest, an
    /// equal re-read, and a pass without counts all read quiet, and
    /// the mark expires on its own when the clock advances — no
    /// per-pass clearing sweep.
    pub entry_rose_pass: u64,
    /// Per-edge semantic state (S1): `None` while semantic capture
    /// stays withheld (the scan lane never materializes it), `Some`
    /// once the semantic feed observes this edge. Materialization is
    /// budgeted by `max_semantic_states`; retirement never deletes
    /// the state (its claims are retained evidence).
    pub semantics: Option<EdgeSemantics>,
    /// Same-file double-load latch (F7b): the latest mapping note's
    /// scan evidence showed this object loaded twice in the caller's
    /// process. While set, observed calls establish no claim (they
    /// cannot attribute to one instance); the latch follows the
    /// latest note, so a resolved double-load unlatches.
    pub double_loaded: bool,
    /// Staged usage-coverage evidence (Task 6 C2); the published
    /// [`UseCoverage`] derives from it through
    /// [`CallerRegistry::coverage`].
    pub coverage: EdgeCoverage,
}

impl EdgeRecord {
    /// The caller's first known call into this module, counted or not. A
    /// scan that started before it may have looked before the module was
    /// loaded, so it proves no absence.
    pub(crate) fn first_call_ns(&self) -> Option<u64> {
        [
            self.called_first_ns,
            self.entry_first_seen_ns,
            self.coverage.witnessed_first_ns,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

/// One module instance: static facts plus lifecycle.
#[derive(Debug, Clone)]
pub(crate) struct ModuleRecord {
    pub id: ModuleId,
    pub key: ModuleKey,
    pub paths: BTreeSet<String>,
    pub build_id: Option<String>,
    pub identity_source: Option<String>,
    pub admission: AdmissionState,
    pub admission_class: Option<String>,
    pub admission_endpoints: Option<usize>,
    pub admission_reasons: Vec<String>,
    /// Admission-state changes after the first verdict, in order. The
    /// state only rises (`unresolved` < `refused` < `admitted`), so this
    /// holds at most two entries.
    pub admission_history: Vec<AdmissionChange>,
    pub lifecycle: ModuleLifecycle,
    /// True once a complete rescan proved the module gone, even if it
    /// later reloaded: unload evidence is retained.
    pub unloaded_observed: bool,
    /// Natively witnessed use no caller edge carries (Task 6 C4): rows the
    /// binder could not bind to a caller incarnation, or bound to one with
    /// no mapping edge. Positive, monotonic, never attributed by pid.
    pub unbound_use: Option<UnboundUse>,
    /// Exact aggregate of folded departed callers' edges and instances
    /// at this module: every count summed, every function/rv breakdown
    /// unioned, every folded caller named up to the shared identity
    /// bounds. `None` until the first fold.
    pub departed_use: Option<DepartedUse>,
}

#[cfg(test)]
mod tests {
    use super::EdgeCoverage;

    fn pair(coverage: &EdgeCoverage) -> (bool, bool) {
        (coverage.lossy(), coverage.clean_exit())
    }

    #[test]
    fn a_generic_loss_outranks_a_clean_exit_in_either_order() {
        let mut exit_first = EdgeCoverage::default();
        assert_eq!(pair(&exit_first), (false, false));
        exit_first.loss_by_clean_exit();
        assert_eq!(pair(&exit_first), (true, true));
        exit_first.generic_loss();
        assert_eq!(pair(&exit_first), (true, false));

        let mut generic_first = EdgeCoverage::default();
        generic_first.generic_loss();
        generic_first.loss_by_clean_exit();
        assert_eq!(pair(&generic_first), (true, false));
    }

    #[test]
    fn a_count_after_a_loss_names_the_exit_only_when_told() {
        let mut fresh = EdgeCoverage::default();
        fresh.counted_after_loss(false);
        fresh.counted_after_loss(true);
        assert_eq!(pair(&fresh), (true, false));

        let mut exited = EdgeCoverage::default();
        exited.counted_after_loss(true);
        exited.counted_after_loss(false);
        assert_eq!(pair(&exited), (true, true));
    }
}
