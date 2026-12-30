//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;
use crate::render::completeness::{EarlyUse, FirstUse, LibraryTimes};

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
    /// Whether both name one file, also when its content changed between them.
    pub(crate) fn same_file(&self, other: &Self) -> bool {
        let file = |key: &Self| match key {
            Self::Physical {
                dev_major,
                dev_minor,
                ino,
                ..
            } => Some((*dev_major, *dev_minor, *ino)),
            Self::Unidentified { .. } => None,
        };
        file(self) == file(other) && (file(self).is_some() || self == other)
    }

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
    /// No look showed the library in the caller: a counted call of the
    /// caller's program ran through a hook on the file, so it was mapped then.
    CountedCall,
    /// A deep scan too, but the kernel has not said yet that the caller maps
    /// this file and not another one with its number.
    Unproven,
}

impl MappingEvidence {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DeepScan | Self::Unproven => "deep_scan",
            Self::MapsMatch => "maps_match",
            Self::CountedCall => "counted_call",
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
}

/// The calls of a program into a library before `before_ns`, when the watch
/// started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EarlierCalls {
    /// The library was mapped before the watch started: calls made then are
    /// not counted.
    Missing { before_ns: u64 },
    /// The program could use the library before its functions were hooked, and
    /// the watch had started: calls until then are not counted.
    BeforeHooks { before_ns: u64 },
    /// The program ran earlier, and nothing shows whether it had the library
    /// then: it may have called before that. `in_watch`: also at a time when the
    /// watch had started.
    MayBeMissing { before_ns: u64, in_watch: bool },
}

impl EarlierCalls {
    /// What is known of the calls made before the watch of an edge started.
    /// The one place that decides it, for every text and the JSON; `None` when
    /// none can be missing.
    ///
    /// `probes_set_ns` is when the last probe of the library was set, and
    /// `began_later` whether the program began after an instant. The start of
    /// the pass that saw the mapping proves nothing: the program may have
    /// loaded the library after it. Neither does a scan that did not show the
    /// library: the program may have used it and unloaded it before.
    ///
    /// `watch_began_ns` is the beginning that the report names. The shared rule
    /// says what is missing since then.
    pub(crate) fn of(
        coverage: &UseCoverage,
        edge: &EdgeRecord,
        watch_began_ns: Option<u64>,
        probes_set_ns: Option<u64>,
        began_later: impl FnOnce(u64) -> bool,
    ) -> Option<Self> {
        let set_after_sight = probes_set_ns
            .zip(edge.probes_at_sight_ns)
            .is_some_and(|(set_ns, at_sight_ns)| set_ns > at_sight_ns);
        let (before_ns, seen_before) = match coverage {
            UseCoverage::WatchedNoUse { since_ns, .. } if probes_set_ns == Some(*since_ns) => {
                (*since_ns, set_after_sight)
            }
            // A watch that began again after a loss.
            UseCoverage::WatchedNoUse { since_ns, .. } => (*since_ns, edge.seen_before_new_watch),
            // Its own `since_ns` is only the first counted call. An unknown
            // usage has no time of its own either. Whatever the reason, what
            // the program could call before the hooks is in no row.
            UseCoverage::Counted { .. } | UseCoverage::Unknown(_) => {
                (probes_set_ns?, set_after_sight)
            }
            UseCoverage::Witnessed { .. } => return None,
        };
        let first_use = if seen_before && edge.mapping_first_seen_ns < before_ns {
            FirstUse::BeforeBeginning
        } else if began_later(before_ns) {
            FirstUse::NotBeforeHooks
        } else {
            FirstUse::Unknown
        };
        let times = LibraryTimes {
            begins_ns: watch_began_ns,
            hooked_ns: Some(before_ns),
            first_use,
        };
        match times.early_use() {
            EarlyUse::Nothing => None,
            EarlyUse::MaybeBeforeWatch => Some(Self::MayBeMissing {
                before_ns,
                in_watch: false,
            }),
            EarlyUse::BeforeWatch => Some(Self::Missing { before_ns }),
            EarlyUse::BeforeHooks if first_use == FirstUse::Unknown => Some(Self::MayBeMissing {
                before_ns,
                in_watch: true,
            }),
            EarlyUse::BeforeHooks => Some(Self::BeforeHooks { before_ns }),
        }
    }

    pub(crate) fn missing_before_ns(self) -> Option<u64> {
        match self {
            Self::Missing { before_ns } | Self::BeforeHooks { before_ns } => Some(before_ns),
            Self::MayBeMissing { .. } => None,
        }
    }

    pub(crate) fn may_be_missing_before_ns(self) -> Option<u64> {
        match self {
            Self::MayBeMissing { before_ns, .. } => Some(before_ns),
            Self::Missing { .. } | Self::BeforeHooks { .. } => None,
        }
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
    /// Whether the count is not a lower bound: nothing was lost, and no
    /// call was seen before its program was admitted.
    pub(super) fn counted_every_call(&self) -> bool {
        !self.lossy && !self.use_before_admission
    }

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

/// What a row has of one counter of the kernel.
#[derive(Debug, Clone, Copy)]
pub(super) struct CounterInRow {
    counter: Option<CounterKey>,
    /// How far it was read. The count is absolute, so what comes again adds
    /// nothing.
    through: u64,
    /// The calls of it that are in the row.
    calls: u64,
}

/// One caller/module edge: mapping evidence plus cumulative usage.
#[derive(Debug)]
pub(crate) struct EdgeRecord {
    pub caller: CallerId,
    pub module: ModuleId,
    pub mapping: MappingState,
    pub mapping_reason: Option<String>,
    /// How the latest mapping note was established (`mapping.evidence`), one
    /// without a proof only while there was none before.
    pub mapping_evidence: MappingEvidence,
    pub mapping_first_seen_ns: u64,
    pub mapping_last_seen_ns: u64,
    /// Transitions from mapped to absent-while-live observed across
    /// passes (unload/reload evidence).
    pub mapping_interruptions: u64,
    /// The latest probe of the library that was set when a scan first showed
    /// the mapping; 0 for none. A probe set later was set after the sight.
    pub(super) probes_at_sight_ns: Option<u64>,
    /// The mapping was seen before a loss after which the watch began again.
    pub(super) seen_before_new_watch: bool,
    pub entry_count: u64,
    /// The counters of the kernel whose calls are in this row.
    pub(super) counters: Vec<CounterInRow>,
    pub entry_saturated: bool,
    /// The call this caller was admitted on, before it is counted.
    pub(super) called_first_ns: Option<u64>,
    pub entry_first_seen_ns: Option<u64>,
    pub entry_last_seen_ns: Option<u64>,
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
    /// Puts the calls of one counter through `absolute` into the row: the
    /// `growth` that is known to be new, or without it all that the row does
    /// not have. Gives how many calls the row has more now.
    ///
    /// Every loaded BPF object counts all calls, so the first counts of two of
    /// them are two views and the higher one stands. Within one, each file has
    /// a counter of its own, and those add up.
    pub(super) fn count_calls(
        &mut self,
        counter: Option<CounterKey>,
        absolute: u64,
        growth: Option<u64>,
    ) -> u64 {
        let known = self.counters.iter().position(|had| had.counter == counter);
        let at = known.unwrap_or_else(|| {
            self.counters.push(CounterInRow {
                counter,
                through: 0,
                calls: 0,
            });
            self.counters.len() - 1
        });
        let had = &mut self.counters[at];
        let new = growth.unwrap_or(absolute.saturating_sub(had.through));
        had.through = had.through.max(absolute);
        had.calls = had.calls.saturating_add(new);
        let before = self.entry_count;
        let count = if growth.is_some() {
            before.saturating_add(new)
        } else {
            let view = |of: Option<CounterKey>| of.map(|counter| counter.image.domain());
            let same = self
                .counters
                .iter()
                .filter(|had| view(had.counter) == view(counter));
            let sum = same.fold(0u64, |sum, had| sum.saturating_add(had.calls));
            sum.max(before)
        };
        self.entry_saturated |= count == MAX_EDGE_ENTRY_COUNT;
        self.entry_count = count;
        count - before
    }

    /// A scan showed the mapping, and the probes set until then are known.
    pub(crate) fn has_probes_at_sight(&self) -> bool {
        self.probes_at_sight_ns.is_some()
    }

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
