//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system.rs

use super::*;

mod members;
pub(crate) use members::identity_takes_anchors;
#[cfg(test)]
pub(crate) use members::{
    build_identity_custody, census_over_cap, retain_member_gaps_while_unfinished,
};
pub(in crate::inspect_system) use members::{
    collect_members, collect_members_identity, count_manifest_reason, scan_member,
    scan_pinned_member,
};
#[cfg(test)]
pub(in crate::inspect_system) use members::{
    comparison_listing, member_not_scanned, member_pin_reason, retirement_scan_allows_absence,
};

/// `p11scope inspect --system` — enumerate, sweep, deep-scan, pin, lower
/// admission scan-only, render. Exit 0 when the loop ran (even with zero
/// objects); a fully-unreadable machine renders a partial catalog with
/// per-process reasons, and only a failed `/proc` listing is a hard error.
pub fn run(
    hints: &[PathBuf],
    excludes: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
) -> Result<i32> {
    run_with_writer(
        hints,
        excludes,
        hooks,
        json,
        max_scan_pids,
        &mut std::io::stdout().lock(),
    )
}

pub(super) fn run_with_writer(
    hints: &[PathBuf],
    excludes: &[PathBuf],
    hooks: &HookRegistry,
    json: bool,
    max_scan_pids: Option<usize>,
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    let wall_start = crate::clock::now();
    let mut catalog = collect(
        hints,
        excludes,
        hooks,
        max_scan_pids,
        AdmissionPolicy::detailed(),
        // Single pass: no earlier scans, pure rarity selection.
        &crate::discovery::scan_pass::MemberTiers::default(),
        // One-shot: the run never retries, so budget stops name the
        // terminal wait instead of a next tick or pass.
        true,
    )?;
    // The header's wall total: measured around the collection, so
    // `deep scans` never reads as the command's own time.
    catalog.wall_ms =
        Some(u64::try_from(crate::clock::elapsed(&wall_start).as_millis()).unwrap_or(u64::MAX));
    if stage_timings_requested() {
        eprintln!(
            "p11scope: stage timings: {}",
            catalog.stage_timings.ops_line()
        );
    }
    if json {
        let document = serde_json::to_string_pretty(&render_json(&catalog))?;
        writeln!(out, "{document}")?;
    } else {
        write!(out, "{}", render_text(&catalog))?;
    }
    Ok(0)
}

/// The scan stages' progress lines on stderr ("enumerating…",
/// "deep-scanning…"): verbose-only, so default and `--quiet` runs stay
/// silent. The interactive inventory dashboard turns them off while it
/// owns the terminal (C5.3): its own pass lines say the same, and one
/// line per scanned process would flood its bounded log tail.
pub(super) static PROGRESS_LINES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// Turns the scan progress lines on or off; returns the previous setting.
pub(crate) fn set_progress_lines(on: bool) -> bool {
    PROGRESS_LINES.swap(on, std::sync::atomic::Ordering::SeqCst)
}

/// Whether scan progress lines currently print: the `progress!`
/// gate (defined crate-wide in `lib.rs`), read through this instead
/// of reaching the dashboard-owned flag directly.
pub(crate) fn progress_lines_on() -> bool {
    PROGRESS_LINES.load(std::sync::atomic::Ordering::SeqCst)
}

/// `P11SCOPE_STAGE_TIMINGS=1` prints each pass's per-stage wall time to
/// stderr (the system-scale cost measurement); stdout never carries it.
pub(crate) fn stage_timings_requested() -> bool {
    crate::env_switches::is_one("P11SCOPE_STAGE_TIMINGS")
}

/// Selections past this size sample their per-PID deep-scan progress
/// ticks instead of printing one line per process: small scopes keep
/// every line, production scopes stay readable. The bound covers every
/// test selection (scan caps at most 128, and selection never exceeds
/// its cap), so the selected-pid proof keeps full detail.
pub(super) const DEEP_SCAN_FULL_DETAIL_MAX: usize = 128;

/// Whether the `index`-th tick of a `len`-process deep scan prints:
/// every tick for small selections; the first, the last, and every
/// sixteenth of the scan past [`DEEP_SCAN_FULL_DETAIL_MAX`], so a
/// large scan renders about seventeen ticks plus its completion line.
pub(super) fn deep_scan_progress_visible(index: usize, len: usize) -> bool {
    if len <= DEEP_SCAN_FULL_DETAIL_MAX {
        return true;
    }
    let position = index + 1;
    position == 1 || position == len || position.is_multiple_of(len.div_ceil(16))
}

/// The completion line for a sampled deep scan: `None` (no extra
/// line) while every tick prints.
pub(super) fn deep_scan_progress_summary(len: usize) -> Option<String> {
    if len <= DEEP_SCAN_FULL_DETAIL_MAX {
        return None;
    }
    Some(format!(
        "p11scope: deep-scanned {len} processes (progress sampled)"
    ))
}

/// One gap record with optional member attribution. Scope-level gaps
/// (enumeration, sweep, cap) carry no pid; member gaps carry theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PidGap {
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    /// True only for the deduped unreadable-member record: one public
    /// record however many members were unreadable (the engine's
    /// convention), with per-pid reasons in the process table instead.
    pub generic: bool,
    /// How often exactly this gap came; `split_gaps` keeps one record of it.
    pub repeats: u64,
}

impl PidGap {
    pub(super) fn scope(skipped: Skipped) -> Self {
        Self {
            pid: None,
            subject: skipped.subject,
            reason: skipped.reason,
            generic: false,
            repeats: 1,
        }
    }

    pub(super) fn member(pid: u32, skipped: Skipped) -> Self {
        Self {
            pid: Some(pid),
            subject: skipped.subject,
            reason: skipped.reason,
            generic: false,
            repeats: 1,
        }
    }

    pub(super) fn generic_member(pid: u32, skipped: Skipped) -> Self {
        Self {
            pid: Some(pid),
            subject: skipped.subject,
            reason: skipped.reason,
            generic: true,
            repeats: 1,
        }
    }
}

/// What one deep-scan attempt — or, past the cap, the maps attribution —
/// concluded about a scope member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MemberStatus {
    Scanned,
    MemoryUnavailable {
        reason: &'static str,
    },
    Unreadable {
        reason: String,
    },
    Exited,
    /// Past the deep-scan cap and attributed to pinned provider objects by
    /// exact maps identity (C1b): its mappings are confirmed, nothing in it
    /// was decoded, so its absences are never authoritative.
    MapsMatched,
    /// Past the deep-scan cap and not attributed; `loss` names why a
    /// process mapping a known provider object was not attributed to it.
    NotSelected {
        loss: Option<String>,
    },
}

impl MemberStatus {
    pub(crate) const fn label(&self) -> &'static str {
        match self {
            Self::Scanned => "scanned",
            Self::MemoryUnavailable { .. } => "memory_unavailable",
            Self::Unreadable { .. } => "unreadable",
            Self::Exited => "exited",
            Self::MapsMatched => "maps_matched",
            Self::NotSelected { .. } => "not_selected",
        }
    }

    pub(crate) fn reason(&self) -> Option<&str> {
        match self {
            Self::MemoryUnavailable { reason } => Some(reason),
            Self::Unreadable { reason } => Some(reason),
            Self::NotSelected { loss } => loss.as_deref(),
            Self::Scanned | Self::Exited | Self::MapsMatched => None,
        }
    }

    /// A scan ran far enough to inventory the member's mappings, with or
    /// without its memory: pid-inspect's `Scanned`/`Unavailable` line.
    pub(crate) const fn inventoried(&self) -> bool {
        matches!(self, Self::Scanned | Self::MemoryUnavailable { .. })
    }

    /// The member's mappings are evidence a caller can be registered on:
    /// a deep scan inventoried it, or C1b attributed it by maps identity.
    pub(crate) const fn attributable(&self) -> bool {
        self.inventoried() || matches!(self, Self::MapsMatched)
    }
}

/// One member's generation as collection saw it: the pin's start time and
/// the exe identity. The coordinator joins it against the caller
/// incarnation reconcile admits (both lanes), so a reused pid or a later
/// exec never inherits these mappings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MemberGeneration {
    pub start_time: Option<u64>,
    pub exe: Option<ExeIdentity>,
}

/// Private absence authority, minted by the scan producer and never serialized.
#[derive(Clone)]
pub(crate) struct CompleteMemberScan {
    pub(super) generation: MemberGeneration,
    pub(super) started_ns: u64,
    pub(super) finished_ns: u64,
}

impl CompleteMemberScan {
    pub(crate) fn generation(&self) -> &MemberGeneration {
        &self.generation
    }
    pub(crate) fn started_ns(&self) -> u64 {
        self.started_ns
    }
    pub(crate) fn finished_ns(&self) -> u64 {
        self.finished_ns
    }
    #[cfg(test)]
    pub(crate) fn scripted(
        generation: MemberGeneration,
        started_ns: u64,
        finished_ns: u64,
    ) -> Self {
        Self {
            generation,
            started_ns,
            finished_ns,
        }
    }
}

/// What one member's turn did about the capture budget: the typed
/// scheduling signal behind retry demotion. The collector derives it
/// from stop-latch transitions and the allowance baseline — never from
/// gap text, so a pathname carrying budget vocabulary cannot accrue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberWorkDisposition {
    /// No budget stop touched this turn.
    NoBudgetStop,
    /// A budget stop already latched at entry deferred the member
    /// before it did any of its own work.
    DeferredBeforeWork,
    /// A budget stop tripped while opening the view, before the
    /// member's own scan began.
    StoppedInViewPreparation,
    /// A budget stop latched during the member's own scan, read
    /// at the turn's end. `full_allowance` tells whether the turn began
    /// with the pass's standard allowance.
    StoppedDuringScan { full_allowance: bool },
}

/// Derive one member's budget-work disposition from its turn's budget
/// observations: the pass stop latch at entry, whether view preparation
/// opened the view, the latch at the turn's end, and whether the turn
/// began with the pass's standard allowance. Latch reasons match exactly
/// (see `is_capture_budget_stop_reason`); anything else latched is not a
/// budget stop for scheduling. A stop already latched at entry, or one
/// tripped in view preparation, is an inherited shortage — never evidence
/// of the member's own exhaustion.
pub(super) fn derive_member_work_disposition(
    stop_before: Option<&'static str>,
    view_opened: bool,
    stop_after: Option<&'static str>,
    full_allowance: bool,
) -> MemberWorkDisposition {
    use crate::discovery::scan::is_capture_budget_stop_reason;
    if stop_before.is_some_and(is_capture_budget_stop_reason) {
        // The pass stop was already latched at entry: the member did no
        // work of its own under an unstopped budget.
        return MemberWorkDisposition::DeferredBeforeWork;
    }
    if !view_opened {
        // The view never opened. A freshly latched budget stop tripped in
        // view preparation (a few units against a drained residual);
        // anything else is an ordinary non-budget refusal.
        if stop_after.is_some_and(is_capture_budget_stop_reason) {
            return MemberWorkDisposition::StoppedInViewPreparation;
        }
        return MemberWorkDisposition::NoBudgetStop;
    }
    if stop_after.is_some_and(is_capture_budget_stop_reason) {
        // The view opened and the scan began under an unstopped budget,
        // and the turn ends with the stop latched: the member's own scan
        // engaged it. Only a turn begun with the standard allowance is
        // evidence of the member's own exhaustion.
        return MemberWorkDisposition::StoppedDuringScan { full_allowance };
    }
    MemberWorkDisposition::NoBudgetStop
}

/// One scope member's deep-scan result: its status, what it mapped, and
/// the pins the scan earned. Empty unless a scan ran.
pub(super) struct MemberResult {
    pub(super) pid: u32,
    pub(super) view: ProcessViewId,
    pub(super) status: MemberStatus,
    pub(super) work_disposition: MemberWorkDisposition,
    /// Work units this member's own turn spent (after-minus-before
    /// consumption): fair-share ordering and hog accrual charge the
    /// spender, never an inherited shortage.
    pub(super) own_work: u64,
    pub(super) generation: Option<MemberGeneration>,
    pub(super) complete_scan: Option<CompleteMemberScan>,
    /// Completed presentation receipt, separate from physical/absence authority.
    pub(super) application: InspectApplicationResult,
    /// Scanner-owned presentation fact, never an absence receipt or render input.
    pub(super) mapping_scan_completed: bool,
    /// Whether the scan reached its `--module` hint loop. Kernel threads
    /// and refused-initial scans never do; their silence is not a match.
    pub(super) hints_examined: bool,
    pub(super) modules: Vec<ScannedModule>,
    /// Objects this member's own deep scan examined without finding a
    /// module (C1b "examined" keys; empty unless the scan completed).
    pub(super) examined: Vec<ExaminedObject>,
    pub(super) pins: PinnedObjects,
    pub(super) gaps: Vec<PidGap>,
    pub(super) scan_ms: u64,
}

/// The whole collection: every member's result plus the scope-level gaps.
/// The plan lowering and the catalog assembly read this, never `/proc`.
pub(super) struct Collection {
    pub(super) enumerated: Vec<u32>,
    pub(super) selected: Vec<u32>,
    pub(super) cap: usize,
    pub(super) cap_hit: bool,
    pub(super) members: Vec<MemberResult>,
    pub(super) scope_gaps: Vec<PidGap>,
    pub(super) proc_list_failed: bool,
    /// Phase-1 maps snapshots (over the cap only): the attribution input.
    pub(super) sweep: Vec<(u32, Vec<MapEntry>)>,
    /// Swept pids whose snapshot was unavailable (never "maps nothing").
    pub(super) sweep_unavailable: BTreeSet<u32>,
    /// The pass's work budget, carried from the sweep and the deep scans
    /// into the confirmation reads.
    pub(super) budget: CaptureWorkBudget,
    /// Per-swept-pid maps-snapshot digest: the next pass's skip priors.
    /// Empty for a one-shot run under the cap (nothing to compare).
    pub(super) digests: BTreeMap<u32, u64>,
    /// Per-swept-pid generation start-time, read beside the digest:
    /// every swept pid pairs a prior, not only read members. Pids
    /// whose start-time was unreadable are absent and never skip.
    pub(super) generations: BTreeMap<u32, u64>,
    /// Members this pass did not scan because their maps are the prior
    /// pass's: that pass's verdict about them stands.
    pub(super) unchanged: BTreeSet<u32>,
    /// The user's stop ended the scan before every process was looked at.
    pub(super) stopped: bool,
}

impl Collection {
    pub(super) fn scanned(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.status.inventoried())
            .count()
    }

    pub(super) fn unreadable(&self) -> usize {
        self.members
            .iter()
            .filter(|member| matches!(member.status, MemberStatus::Unreadable { .. }))
            .count()
    }
}

/// Prior-pass memory for the cross-pass deep-scan skip. `digests` maps
/// pid -> (generation start-time, sweep-snapshot digest) from the last
/// applied pass. A selected member whose snapshot digest and live
/// generation both match, and whose pid the pass cursor already saw
/// decoded, is confirmed, not deep-scanned: its mappings are
/// byte-identical to a pass that already decoded them, so a rescan
/// could only repeat the same findings. `mapper_groups` groups the
/// members that mapped a watch-feeding object last pass by prior
/// catalog object index (opaque per-pass ids, replaced wholesale);
/// one live stable member per group re-decodes as its representative,
/// so the group's pinned object is decoded every pass and the stable
/// peers skip into the confirm path as maps matches (confirmed
/// mappings, no flap) instead of uncertain gaps. New mappings, pid
/// reuse, and unreadable generations never skip; the rolling
/// backstop withholds one cohort per pass (never the whole map).
pub(crate) struct ScanPriors {
    /// Only processes whose prior scan finished: a new one, a failed or
    /// cut-short scan, or a provider with no table yet has no entry.
    pub(crate) digests: BTreeMap<u32, (Option<u64>, u64)>,
    pub(crate) mapper_groups: BTreeMap<usize, BTreeSet<u32>>,
    /// Processes among `digests` that map a provider or have a mapping
    /// edge: without a maps confirmation (under the cap) they are scanned.
    pub(crate) holders: BTreeSet<u32>,
}

impl ScanPriors {
    pub(crate) fn empty() -> Self {
        Self {
            digests: BTreeMap::new(),
            mapper_groups: BTreeMap::new(),
            holders: BTreeSet::new(),
        }
    }
}

/// FNV-1a over one maps snapshot: every entry's addresses, offset,
/// permissions, device, inode and rendered path, in snapshot order. The
/// digest is a same-run change detector only (never persisted, never
/// compared across runs); order sensitivity is conservative (a reorder
/// rescans).
pub(crate) fn digest_maps_snapshot(entries: &[MapEntry]) -> u64 {
    const OFFSET: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut hash = OFFSET;
    let mut mix = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(PRIME);
        }
    };
    mix(&(entries.len() as u64).to_le_bytes());
    for entry in entries {
        mix(&entry.start.to_le_bytes());
        mix(&entry.end.to_le_bytes());
        mix(&entry.file_offset.to_le_bytes());
        mix(&entry.permissions);
        mix(&entry.device.major.to_le_bytes());
        mix(&entry.device.minor.to_le_bytes());
        mix(&entry.inode.to_le_bytes());
        match &entry.raw_path {
            Some(path) => {
                mix(&(path.len() as u64).to_le_bytes());
                mix(path);
            }
            None => mix(b"\xff"),
        }
    }
    hash
}

/// The swept pids proven unchanged since the priors AND proven decoded
/// by an earlier pass: snapshot digest matches, the live generation
/// equals the recorded one, and the pid is in `scanned` (the pass
/// cursor's tiers-scanned set) — minus one representative per prior
/// watch-feeding object group (the smallest stable scanned pid in the
/// group re-decodes, so the object is pinned this pass and its stable
/// scanned peers confirm as maps matches). Unchanged alone never
/// skips: a member the priors never saw decoded (a pass-0 refusal, a
/// newcomer) scans on its own mismatch even when its maps are
/// byte-identical, so no later pass treats "unchanged" as "decoded".
/// Every other pid scans: representatives, never-scanned members,
/// changed maps, recycled pids, unreadable generations, and members
/// the prior pass never saw. `generation` reads the live start-time
/// (a miss or mismatch refuses the skip); it is read once per swept
/// pid. A group with no live stable scanned member contributes no
/// representative (its mappers exited, remapped, were never selected,
/// or were never scanned); those members scan on their own mismatch.
pub(crate) fn unchanged_skip_set(
    sweep: &[(u32, Vec<MapEntry>)],
    priors: &ScanPriors,
    generation: impl Fn(u32) -> Option<u64>,
    scanned: &BTreeSet<u32>,
) -> BTreeSet<u32> {
    if priors.digests.is_empty() {
        return BTreeSet::new();
    }
    let live: BTreeMap<u32, Option<u64>> = sweep
        .iter()
        .map(|(pid, _)| (*pid, generation(*pid)))
        .collect();
    let mut stable = BTreeSet::new();
    for (pid, entries) in sweep {
        if !scanned.contains(pid) {
            continue;
        }
        let Some((Some(start), digest)) = priors.digests.get(pid) else {
            continue;
        };
        if digest_maps_snapshot(entries) != *digest {
            continue;
        }
        if live.get(pid).copied().flatten() != Some(*start) {
            continue;
        }
        stable.insert(*pid);
    }
    let mut representatives = BTreeSet::new();
    for group in priors.mapper_groups.values() {
        if let Some(rep) = group.intersection(&stable).next() {
            representatives.insert(*rep);
        }
    }
    stable.difference(&representatives).copied().collect()
}

/// Pair one pass's sweep digests with the start-times read beside them:
/// every swept pid carries a next-pass prior, whether a deep scan,
/// a maps match, or no read reached it. A pid whose generation was
/// unreadable pairs with `None` and never skips.
pub(crate) fn pair_priors(
    digests: &BTreeMap<u32, u64>,
    generations: &BTreeMap<u32, u64>,
) -> BTreeMap<u32, (Option<u64>, u64)> {
    digests
        .iter()
        .map(|(pid, digest)| (*pid, (generations.get(pid).copied(), *digest)))
        .collect()
}

/// The render rule (A3, ruling JK-22a), pure over the collection counts
/// so the branches are unit-testable: enumerated processes are rendered
/// however unreadable they are — each unreadability is a named, countable
/// gap with its per-process reason, and the catalog reads partial. Only a
/// failed `/proc` listing (no data source at all) is a hard error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SystemOutcome {
    Render,
    HardError,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct OutcomeStats {
    pub(super) enumerated: usize,
    pub(super) proc_list_failed: bool,
}

pub(super) fn decide_system_outcome(stats: OutcomeStats) -> SystemOutcome {
    if stats.enumerated == 0 && stats.proc_list_failed {
        return SystemOutcome::HardError;
    }
    SystemOutcome::Render
}

pub(super) fn proc_list_system_error(collection: &Collection) -> anyhow::Error {
    let first = collection
        .scope_gaps
        .iter()
        .map(|gap| gap.reason.as_str())
        .find(|reason| reason.contains("no process was discovered"))
        .or_else(|| collection.scope_gaps.first().map(|gap| gap.reason.as_str()))
        .unwrap_or("unknown reason");
    anyhow::anyhow!("cannot inspect system: {first}")
}

/// Both samples use the same retained reader and enclose the full physical
/// scan plus provider pinning. Naming rejection cannot discard those results.
pub(super) fn scan_member_application_with<C: InspectImageReader>(
    context: &mut C,
    scan_and_pin: impl FnOnce(&mut C) -> MemberResult,
) -> MemberResult {
    let pending = begin_application(context);
    let mut member = scan_and_pin(context);
    member.application = if member.status.inventoried() && member.mapping_scan_completed {
        finish_application(pending, context)
    } else {
        InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined)
    };
    member
}

/// Collect the machine, lower scan-only admission under `policy`, assemble
/// the catalog. `inspect --system` lowers Detailed; the inventory command
/// lowers Inventory. The only `Err` is a failed `/proc` listing
/// (stdout stays empty); unreadable members render as gaps.
/// `one_shot` is true only for one-shot runs (no retry): budget stops
/// then name the terminal wait instead of a next tick or pass.
pub(crate) fn collect(
    hints: &[PathBuf],
    excludes: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    one_shot: bool,
) -> Result<Catalog> {
    let mut budget = CaptureWorkBudget::default();
    budget.set_excludes(excludes.to_vec());
    collect_with_budget(hints, hooks, max_scan_pids, policy, budget, tiers, one_shot)
}

pub(crate) fn collect_with_budget(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
    budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    one_shot: bool,
) -> Result<Catalog> {
    collect_with_count_manifests(
        hints,
        hooks,
        max_scan_pids,
        policy,
        budget,
        tiers,
        &[],
        0,
        0,
        &ScanPriors::empty(),
        one_shot,
    )
}

/// System collection with explicit count manifests. `prior_objects` /
/// `prior_bytes` are already-retained capture-level pins, charged against
/// the shared manifest+pre-arm budget (packet 6.13 round-3, finding 3).
/// `tiers` holds the pass cursor's projection: recorded tiers order
/// never-scanned groups first so multi-pass scans cannot starve a
/// newcomer, while single passes pass empty tiers for pure rarity
/// selection.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_with_count_manifests(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
    budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    manifests: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
    priors: &ScanPriors,
    one_shot: bool,
) -> Result<Catalog> {
    collect_identity(
        hints,
        hooks,
        max_scan_pids,
        policy,
        false,
        budget,
        tiers,
        manifests,
        prior_objects,
        prior_bytes,
        priors,
        one_shot,
    )
    .map(|(catalog, _)| catalog)
}

/// Dormant opt-in collection seam for the inventory identity backend. The
/// catalog and its admitted pins own no references into the custody sidecar.
#[allow(dead_code)]
pub(crate) fn collect_inventory_identity(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
) -> Result<(Catalog, ExaminedCustody)> {
    if !matches!(policy, AdmissionPolicy::Inventory(_)) {
        return Err(anyhow::anyhow!(
            "physical identity collection requires inventory policy"
        ));
    }
    let (catalog, custody) = collect_identity(
        hints,
        hooks,
        max_scan_pids,
        policy,
        true,
        CaptureWorkBudget::default(),
        &crate::discovery::scan_pass::MemberTiers::default(),
        &[],
        0,
        0,
        &ScanPriors::empty(),
        false,
    )?;
    Ok((catalog, custody.expect("opt-in collection owns custody")))
}

/// Pid collection with explicit count manifests. `prior_objects` /
/// `prior_bytes` are already-retained capture-level pins, charged against
/// the shared manifest+pre-arm budget (packet 6.13 round-3, finding 3).
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_pid_with_count_manifests(
    pid: u32,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    policy: AdmissionPolicy,
    mut budget: CaptureWorkBudget,
    manifests: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
) -> Result<Catalog> {
    // The shield launch instant (see collect_identity).
    let collection_start_ns = monotonic_ns();
    progress!("p11scope: deep-scanning pid {pid}...");
    let mut noise = DiscoveryNoiseAggregator::default();
    // One table for the run: the member pin and manifest objects
    // share the same cap.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    // Hold the count manifests' rows before the member scan below
    // can take them: without the reservation a full table would
    // starve the Trusted manifest pins.
    reserve_count_manifest_rows(&mut handles, manifests, &budget);
    // A single-member run: the turn begins with the run's standard
    // allowance by construction (the baseline is read at its entry).
    let allowance_baseline = budget.consumption_snapshot();
    let member = scan_member(
        pid,
        ProcessViewId::ALONE,
        hints,
        hooks,
        &mut budget,
        &mut noise,
        &mut handles,
        false,
        allowance_baseline,
    );
    noise.report();
    if !member.status.inventoried() {
        let detail = member
            .status
            .reason()
            .unwrap_or("the process could not be read");
        let fix = if detail.contains("Permission denied") || detail.contains("not permitted") {
            format!(
                "; its modules are unknown, not absent. {}",
                crate::caps::Rights::current().read_fix(
                    &crate::caps::current_binary(),
                    &format!("inventory --pid {pid}")
                )
            )
        } else {
            "; its modules are unknown, not absent".to_string()
        };
        return Err(anyhow::anyhow!("cannot inventory pid {pid}: {detail}{fix}"));
    }
    progress!("p11scope: lowering scan-only admission and rendering...");
    let mut collection = Collection {
        enumerated: vec![pid],
        selected: vec![pid],
        cap: 1,
        cap_hit: false,
        members: vec![member],
        scope_gaps: Vec::new(),
        proc_list_failed: false,
        sweep: Vec::new(),
        sweep_unavailable: BTreeSet::new(),
        budget,
        digests: BTreeMap::new(),
        generations: BTreeMap::new(),
        unchanged: BTreeSet::new(),
        stopped: false,
    };
    let mut bound = bind_collection(&mut collection);
    prepare_count_manifests(
        &mut collection,
        &mut bound,
        manifests,
        prior_objects,
        prior_bytes,
        &mut handles,
        false,
    );
    progress!("p11scope: collector {}", handles.diagnostic_line());
    let mut catalog = assemble(
        collection,
        bound,
        None,
        policy,
        collector_admission_scope(hints, true),
    );
    // A failed clock read stays unmeasured (None): no shield, old
    // absence behavior. Never a silent zero stamp.
    catalog.collection_start_ns = collection_start_ns;
    Ok(catalog)
}
