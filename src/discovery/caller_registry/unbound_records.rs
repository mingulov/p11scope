//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// Module-level positive use from native witness rows that no caller edge
/// carries, with the count per reason code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnboundUse {
    /// Earliest first-association instant among the rows.
    pub first_ns: u64,
    pub rows: u64,
    /// Rows per reason code ([`UnboundReason::code`] or
    /// [`NO_MAPPING_EDGE`]).
    ///
    /// [`UnboundReason::code`]: crate::discovery::native_binding::UnboundReason::code
    pub reasons: BTreeMap<&'static str, u64>,
    /// Folded entry-count lower bound over the single-module rows: each
    /// staged row's held count at drop, saturating. Lower bound — a
    /// refresh read after the drop never merges — and exactly-once per
    /// staged decision, like `rows`. Shared-endpoint and unresolved rows
    /// fold nothing: their counts name no single module.
    pub entries: u64,
    /// Distinct unidentified caller images (slice 1): one entry per
    /// (domain, task cookie) that reached this module's committed
    /// single-module path, each with its historical host pid (Part
    /// C). Cookies never publish: only the count ([`Self::images`]),
    /// the saturation flag, and the host-pid list reach output.
    /// `no_mapping_edge` rows never insert (their caller is known).
    pub(crate) images: HashMap<DomainCookie, UnboundPid>,
    /// The per-module image set hit its bound: [`Self::images`] is a
    /// lower bound. Sticky.
    pub images_saturated: bool,
    /// Distinct images (with their host pids) the per-module bound
    /// turned away, saturating. Sticky.
    pub pids_dropped: u64,
}

impl UnboundUse {
    /// Distinct unidentified caller images on this module (a lower
    /// bound while [`Self::images_saturated`]).
    pub(crate) fn images(&self) -> u64 {
        u64::try_from(self.images.len()).unwrap_or(u64::MAX)
    }

    /// Every collected host pid, oldest first call first (Part C):
    /// one entry per image, never deduplicated, complete while
    /// [`Self::pids_dropped`] is zero.
    pub(crate) fn pids_sorted(&self) -> Vec<UnboundPid> {
        let mut pids: Vec<UnboundPid> = self.images.values().cloned().collect();
        pids.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        pids
    }
}

/// One unidentified caller image's historical host pid (Part C):
/// the kernel tgid (host/init-namespace numbering) of the row that
/// named the image, with the earliest row's first-association
/// instant. Historical only: never the process now holding that
/// number. The pid is a label, never a join key and never re-read
/// through `/proc` for identity — except the executable resolution,
/// which names the image from its EXEC-joined `(dev, ino)` (see
/// [`ExeResolution`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct UnboundPid {
    pub pid_host: u32,
    pub first_call_ns: u64,
    /// Folded entry-count lower bound over this image's rows on the
    /// owning scope (per module, or run-wide): each staged row's
    /// held count at drop, saturating.
    pub calls_at_least: u64,
    pub exe: UnboundExe,
}

/// Run-wide retained unidentified images: the newest images by
/// (`first_call_ns`, `pid_host`) stay per-cookie every publish;
/// older images fold into exact per-exe aggregates. Small enough to
/// flatten a soak within minutes, large enough that EXEC backfills
/// and loss flips — which land within a pass or two of staging —
/// virtually always hit retained entries.
pub(crate) const UNBOUND_RETAINED_MAX: usize = 512;
/// Distinct folded run-wide exe groups: past it further groups fold
/// into the counted overflow instead of naming new rows.
pub(crate) const UNBOUND_FOLD_GROUPS_MAX: usize = 1024;
/// Recently-folded run-wide cookies remembered with their fold key:
/// a re-witnessed cookie inside the window refreshes its bucket
/// exactly (calls accumulate, images unchanged) instead of counting
/// as a brand-new image, and a late EXEC inside the window still
/// backfills the per-module verdict. Past the window a re-witnessed
/// cookie is still never a new image — its calls join the counted
/// overflow — and a late EXEC keeps the honest unknown. Large
/// enough that the usual second-object touch (passes apart) hits;
/// small enough to stay a fixed bounded cost.
pub(crate) const UNBOUND_FOLD_RING_MAX: usize = 4096;
/// Oldest pids kept per folded group: the concise lines show five.
pub(super) const UNBOUND_FOLD_SAMPLE: usize = 5;

/// One folded run-wide exe group key: the concise render grouping,
/// owned. A resolved image with a path groups by path; anything
/// else groups by (resolution, dev, ino) — exactly the key
/// `render_unidentified_executables` groups by, so folded and
/// retained images merge exactly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum UnboundExeGroupKey {
    Path(String),
    Unknown(ExeResolution, scopekit_identity::KernelExeId),
}

impl UnboundExeGroupKey {
    /// The render grouping for one image's executable.
    pub(super) fn of(exe: &UnboundExe) -> Self {
        match (&exe.path, exe.resolution) {
            (Some(path), resolution) if resolution.is_resolved() => Self::Path(path.clone()),
            _ => Self::Unknown(exe.resolution, exe.id),
        }
    }
}

/// One folded run-wide image's aggregate slot: its domain (EXEC loss
/// flips are per-domain) plus its exe group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct UnboundFoldKey {
    pub(super) domain: NativeDomainId,
    pub(super) group: UnboundExeGroupKey,
}

/// Exact aggregate of run-wide images for one exe group: image and
/// call totals plus the oldest-first pid sample and richest
/// ambiguity list the concise lines render. Stored per
/// (domain, group); merged across domains for the presentation (the
/// concise lines never name domains).
#[derive(Debug, Clone)]
pub(crate) struct UnboundExeGroup {
    /// The grouping key (never recomputed from `exe`, so a loss flip
    /// that merges groups keeps the target key exactly).
    pub key: UnboundExeGroupKey,
    /// Representative executable: the first image's, so the label
    /// reads exactly like that image's row did.
    pub exe: UnboundExe,
    /// Exact folded image count.
    pub images: u64,
    /// Exact folded `calls_at_least` sum.
    pub calls: u64,
    /// Earliest first call (rank tiebreak, like the render).
    pub first_ns: u64,
    /// Oldest images first, at most [`UNBOUND_FOLD_SAMPLE`].
    pub sample: Vec<UnboundPid>,
    /// Richest identity-candidate list in the group, if any image is
    /// ambiguous.
    pub ambiguous: Option<Vec<String>>,
}

impl UnboundExeGroup {
    /// An empty group keyed by `key` with `exe` as its label source.
    pub(super) fn empty(key: UnboundExeGroupKey, exe: UnboundExe) -> Self {
        Self {
            key,
            exe,
            images: 0,
            calls: 0,
            first_ns: u64::MAX,
            sample: Vec::new(),
            ambiguous: None,
        }
    }

    /// Absorb one image: totals grow exactly, the sample keeps the
    /// oldest [`UNBOUND_FOLD_SAMPLE`] by (`first_call_ns`, `pid_host`),
    /// and the ambiguity keeps the richest candidate list — the
    /// lexicographically smallest on ties, so the marker is a
    /// content function, never hash order.
    pub(super) fn absorb(&mut self, pid: &UnboundPid) {
        self.images = self.images.saturating_add(1);
        self.calls = self.calls.saturating_add(pid.calls_at_least);
        self.first_ns = self.first_ns.min(pid.first_call_ns);
        Self::consider_candidates(&mut self.ambiguous, &pid.exe.identity_candidates);
        let at = self.sample.partition_point(|known| {
            (known.first_call_ns, known.pid_host) < (pid.first_call_ns, pid.pid_host)
        });
        if at < UNBOUND_FOLD_SAMPLE {
            self.sample.insert(at, pid.clone());
            self.sample.truncate(UNBOUND_FOLD_SAMPLE);
        }
    }

    /// Fold one candidate list into the kept ambiguity marker: a
    /// strictly richer list wins; on equal length the
    /// lexicographically smallest wins. Order-free: the same set of
    /// lists always resolves to the same marker.
    pub(super) fn consider_candidates(kept: &mut Option<Vec<String>>, candidates: &[String]) {
        if candidates.len() <= 1 {
            return;
        }
        let replace = match kept {
            None => true,
            Some(known) => {
                candidates.len() > known.len()
                    || (candidates.len() == known.len() && candidates < known.as_slice())
            }
        };
        if replace {
            *kept = Some(candidates.to_vec());
        }
    }

    /// Merge a same-group aggregate (cross-domain merge, loss flip):
    /// totals sum, samples merge oldest-first, ambiguity keeps the
    /// richest list (smallest on ties, like [`Self::absorb`]). The
    /// representative exe stays the target's.
    pub(super) fn merge(&mut self, other: &Self) {
        self.images = self.images.saturating_add(other.images);
        self.calls = self.calls.saturating_add(other.calls);
        self.first_ns = self.first_ns.min(other.first_ns);
        if let Some(candidates) = other.ambiguous.as_deref() {
            Self::consider_candidates(&mut self.ambiguous, candidates);
        }
        let mut merged = Vec::with_capacity(self.sample.len() + other.sample.len());
        let (mut left, mut right) = (self.sample.iter(), other.sample.iter());
        let (mut next_left, mut next_right) = (left.next(), right.next());
        while next_left.is_some() || next_right.is_some() {
            let take_left = match (next_left, next_right) {
                (Some(left), Some(right)) => {
                    (left.first_call_ns, left.pid_host) <= (right.first_call_ns, right.pid_host)
                }
                (Some(_), None) => true,
                _ => false,
            };
            if take_left {
                merged.push(next_left.expect("checked above").clone());
                next_left = left.next();
            } else {
                merged.push(next_right.expect("checked above").clone());
                next_right = right.next();
            }
        }
        merged.truncate(UNBOUND_FOLD_SAMPLE);
        self.sample = merged;
    }
}

/// Bounded merged run-wide exe summary for the presentation: every
/// collected image in exactly one group (at most
/// [`UNBOUND_FOLD_GROUPS_MAX`]), ranked busiest first, plus the
/// counted overflow past the group bound — and the global oldest
/// pids across all groups (taken before the bound drains quiet
/// groups, so the concise callers line names the true oldest).
#[derive(Debug, Clone)]
pub(crate) struct UnboundExeSummary {
    pub groups: Vec<UnboundExeGroup>,
    pub overflow_images: u64,
    pub overflow_calls: u64,
    /// Global oldest [`UNBOUND_FOLD_SAMPLE`] images across every
    /// merged group (oldest first), computed before the group-bound
    /// drain: drained groups still contribute their oldest pids.
    pub oldest: Vec<UnboundPid>,
}

/// Run-wide bound on distinct folded mechanism rows: the per-module
/// maps (each like one live edge's
/// [`MAX_EDGE_MECHANISMS`](crate::semantics_edge::MAX_EDGE_MECHANISMS))
/// share this budget, so vendor mechanism spam cannot grow the
/// departed aggregate without bound.
/// Past it a mechanism's calls and errors still fold exactly into
/// the overflow totals; only its named row is lost, and the
/// published overflow count says so.
pub(crate) const MAX_FOLDED_MECHANISMS_GLOBAL: usize = 4096;

/// One folded departed caller identity: the named fields the
/// `callers[]` row showed, frozen at the fold. Display-only hints
/// (launcher chain, app hint) and the metadata snapshot do not
/// survive: the row names the metadata status its snapshot carried.
/// Historical only, like [`UnboundPid`]: the pid never addresses the
/// process now holding that number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepartedIdentity {
    pub caller: CallerId,
    pub pid: u32,
    pub start_time: Option<u64>,
    pub incarnation: u32,
    pub exe: Option<ExeIdentity>,
    pub authority: ImageAuthority,
    pub lifecycle: CallerLifecycle,
    pub lifecycle_reason: Option<String>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub exec_observed: bool,
    pub metadata_status: Option<crate::caller_metadata::presentation::MetadataStatus>,
    /// Whether this caller had entries at the module when it was folded;
    /// the text names only such programs beside the folded entries.
    pub made_calls: bool,
}

/// One folded mechanism row: the same meaning as the edge row (calls
/// and errors summed, operation categories unioned, recency maxed,
/// function/return provenance unioned under the live per-edge bounds
/// with the truncated flag ORed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FoldedMech {
    pub calls: u64,
    pub errors: u64,
    pub ops: BTreeSet<&'static str>,
    pub last_seen_ns: u64,
    pub functions: BTreeSet<String>,
    pub returns: BTreeSet<u64>,
    pub truncated: bool,
}

/// Folded operation aggregates: the edge keys summed (unknown includes
/// the machines the fold settled), the evidence counters summed, and
/// the settlement itself accounted: every live machine, pending call,
/// detached async id and open session ends here, counted, with the
/// settled machines' category/state distribution preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FoldedOperations {
    pub calls: u64,
    pub started: u64,
    pub completed: u64,
    pub cancelled: u64,
    pub failed: u64,
    pub unknown: u64,
    pub orphans: u64,
    pub dropped: u64,
    pub last_seen_ns: u64,
    pub evidence: crate::semantics_edge::EdgeEvidence,
    pub settled_machines: u64,
    pub settled_pending: u64,
    pub settled_detached: u64,
    pub settled_open: u64,
    pub settled_active: BTreeMap<(String, &'static str), u64>,
    pub settled_active_overflow: u64,
}

/// Per-module exact aggregate of folded departed callers (mirrors
/// [`UnboundUse`]): every count summed, every function/rv breakdown
/// unioned, every folded caller named up to the shared identity
/// bounds. One caller's edges at several modules fold into each
/// module's row, so per-module caller counts may name one caller
/// twice; the `budgets.callers` counters count each caller once.
/// All sums saturate; all maps are bounded (per-module caps plus the
/// run-wide mechanism/identity budgets) with sticky saturation and
/// counted overflow, so churn reuses the same memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DepartedUse {
    /// Earliest fold instant among the rows.
    pub first_ns: u64,
    pub callers: u64,
    pub edges: u64,
    pub entries: u64,
    pub entries_saturated: u64,
    pub entries_observed: u64,
    pub entries_first_min_ns: Option<u64>,
    pub entries_last_max_ns: Option<u64>,
    pub entry_observation: BTreeMap<&'static str, u64>,
    pub coverage_counted: u64,
    pub coverage_witnessed: u64,
    pub coverage_watched_no_use: u64,
    pub coverage_lossy: u64,
    pub coverage_pid_exit: u64,
    pub coverage_unknown: BTreeMap<&'static str, u64>,
    pub coverage_since_min_ns: Option<u64>,
    /// The earliest and the latest reading that ended a folded row's count.
    pub coverage_until_min_ns: Option<u64>,
    pub coverage_until_max_ns: Option<u64>,
    pub coverage_first_min_ns: Option<u64>,
    /// The folded edges with calls missed before the watch, and the latest
    /// instant before which some were.
    pub coverage_early: u64,
    /// Of those, the programs that had the library before it was hooked.
    pub coverage_used_early: u64,
    /// Those of `coverage_maybe_early` that may be missing since the watch began.
    pub coverage_maybe_in_watch: u64,
    pub coverage_uncounted_before_max_ns: Option<u64>,
    /// The same for the folded edges where such calls may be missing.
    pub coverage_maybe_early: u64,
    pub coverage_maybe_uncounted_before_max_ns: Option<u64>,
    pub mapping_mapped: u64,
    pub mapping_ended: u64,
    pub mapping_uncertain: u64,
    pub mapping_deep_scan: u64,
    pub mapping_maps_match: u64,
    pub mapping_counted_call: u64,
    pub mapping_interruptions: u64,
    pub mapping_first_min_ns: Option<u64>,
    pub mapping_last_max_ns: Option<u64>,
    pub mapping_reasons: BTreeMap<String, u64>,
    pub mapping_reasons_overflow: u64,
    /// Per-label counts over every folded semantic row: each edge's
    /// live label plus each instance semantic row's live label, so
    /// labels and mechanisms fold from the same sources.
    pub semantic_labels: BTreeMap<&'static str, u64>,
    pub semantic_unknown_edges: u64,
    pub mechs: BTreeMap<u64, FoldedMech>,
    pub mechs_overflow: u64,
    pub mechs_overflow_calls: u64,
    pub mechs_overflow_errors: u64,
    pub operations: FoldedOperations,
    /// Some folded edge or instance held claims: exactly when the
    /// published operations render as an object rather than null.
    pub has_claims: bool,
    pub instances_folded: u64,
    pub instances_observed: u64,
    pub instances_uncertain: u64,
    pub instances_retired: u64,
    pub instances_settled_live: u64,
    pub instance_reasons: BTreeMap<&'static str, u64>,
    pub instance_null_reasons: u64,
    pub instance_first_min_ns: Option<u64>,
    pub instance_last_max_ns: Option<u64>,
    pub instance_api_returns: u64,
    pub instance_api_returns_saturated_rows: u64,
    pub instance_historical_only_returns: u64,
    pub instance_lossy_rows: u64,
    pub instance_loss_reasons: BTreeMap<&'static str, u64>,
    pub instance_semantic_unknown_edges: u64,
    pub identities: BTreeMap<CallerId, DepartedIdentity>,
    pub identities_saturated: bool,
    pub identities_dropped: u64,
    /// Folded instances' join keys (instance label to caller): key rows
    /// keep their provider and application after their instance row
    /// leaves `instances[]`. First rows named up to the folded-instance
    /// bounds; past them only the drop count survives.
    pub folded_instances: BTreeMap<RegistryInstanceId, CallerId>,
    pub folded_instances_saturated: bool,
    pub folded_instances_dropped: u64,
}

/// One folded edge's contribution, derived by the coordinator from
/// the live row exactly as the presentation derives it (presented
/// coverage, its observation, the semantic label): the registry
/// removes the row first, so the derivation cannot run after.
pub(crate) struct EdgeFoldFacts {
    pub coverage: UseCoverage,
    pub earlier_calls: Option<EarlierCalls>,
    pub observation: EntryObservation,
    pub semantic_label: &'static str,
}

/// What one folded edge carried: its entries and whether it held
/// semantic claims. The coordinator counts a folded caller as
/// with-calls when its folded entries are positive or any folded
/// row held claims.
pub(crate) struct EdgeFoldStats {
    pub entries: u64,
    pub had_claims: bool,
}

/// Add one to a distribution count, saturating.
pub(super) fn bump_count<K: Ord>(map: &mut BTreeMap<K, u64>, key: K) {
    let count = map.entry(key).or_insert(0);
    *count = count.saturating_add(1);
}

/// Fold an instant into a minimum bound.
pub(super) fn min_opt(bound: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *bound = Some(bound.map_or(value, |was| was.min(value)));
    }
}

/// Fold an instant into a maximum bound.
pub(super) fn max_opt(bound: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *bound = Some(bound.map_or(value, |was| was.max(value)));
    }
}

/// Run-wide departed-fold totals, summed over the per-module
/// aggregates for budgets and layer totals. Per-module caller
/// counts are NOT summed here (one caller's edges at several
/// modules fold into each): the coordinator counts each caller
/// once at the fold.
pub(crate) struct DepartedTotals {
    pub edges: u64,
    pub entries: u64,
    pub mech_overflow: u64,
    pub identities_dropped: u64,
    pub instances_folded: u64,
    pub has_claims: bool,
}
