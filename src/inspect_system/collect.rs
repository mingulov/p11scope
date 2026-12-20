//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::*;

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
    let wall_start = std::time::Instant::now();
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
    catalog.wall_ms = Some(u64::try_from(wall_start.elapsed().as_millis()).unwrap_or(u64::MAX));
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
    std::env::var_os("P11SCOPE_STAGE_TIMINGS").is_some_and(|value| value == "1")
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
}

impl PidGap {
    pub(super) fn scope(skipped: Skipped) -> Self {
        Self {
            pid: None,
            subject: skipped.subject,
            reason: skipped.reason,
            generic: false,
        }
    }

    pub(super) fn member(pid: u32, skipped: Skipped) -> Self {
        Self {
            pid: Some(pid),
            subject: skipped.subject,
            reason: skipped.reason,
            generic: false,
        }
    }

    pub(super) fn generic_member(pid: u32, skipped: Skipped) -> Self {
        Self {
            pid: Some(pid),
            subject: skipped.subject,
            reason: skipped.reason,
            generic: true,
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
    /// Empty under the cap (no sweep ran).
    pub(super) digests: BTreeMap<u32, u64>,
    /// Per-swept-pid generation start-time, read beside the digest:
    /// every swept pid pairs a prior, not only read members. Pids
    /// whose start-time was unreadable are absent and never skip.
    pub(super) generations: BTreeMap<u32, u64>,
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
    pub(crate) digests: BTreeMap<u32, (Option<u64>, u64)>,
    pub(crate) mapper_groups: BTreeMap<usize, BTreeSet<u32>>,
}

impl ScanPriors {
    pub(crate) fn empty() -> Self {
        Self {
            digests: BTreeMap::new(),
            mapper_groups: BTreeMap::new(),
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

/// Enumerate the machine, sweep over the cap, deep-scan every selected
/// member fail-open, pin every view. Progress goes to stderr; stdout stays
/// empty until the final render, so `--json` stays parseable.
#[allow(clippy::too_many_arguments)]
pub(super) fn collect_members(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    timings: &mut StageTimings,
    budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    priors: &ScanPriors,
    table: &mut HandleTable,
    one_shot: bool,
) -> Collection {
    collect_members_identity(
        hints,
        hooks,
        max_scan_pids,
        timings,
        false,
        budget,
        false,
        tiers,
        priors,
        table,
        one_shot,
    )
    .0
}

/// Explicit userspace never attempts the kernel pass (`decide_pass_attempt`
/// returns `Userspace` without consulting proof), so its identity scan takes
/// no anchor custody: held anchors would only cost censuses, CPU and
/// descriptors while shrinking the confirm allowance, and nothing under
/// explicit userspace consumes them. Auto and kernel keep full custody.
pub(crate) fn identity_takes_anchors(selection: crate::cli::IdentityBackendSelection) -> bool {
    !matches!(selection, crate::cli::IdentityBackendSelection::Userspace)
}

/// Build the identity scan's custody: full anchor capacity when the pass may
/// attempt the kernel, zero capacity (offers refuse before any census and
/// their files close on refusal) under explicit userspace. A failed strict
/// census still starts a closed custody phase in both cases: the normal
/// userspace scan still runs, but no partial anchor population forms.
pub(crate) fn build_identity_custody(
    callers: BTreeMap<ObjectKey, usize>,
    take_anchors: bool,
) -> ExaminedCustody {
    let cap = if take_anchors { EXAMINED_ANCHOR_CAP } else { 0 };
    match SegmentPolicy::try_snapshot(0, 0) {
        Ok(policy) => ExaminedCustody::new(ReservationOwner::for_examined(policy, cap), callers),
        Err(reason) => {
            let mut failed = ExaminedCustody::new(
                ReservationOwner::for_examined(SegmentPolicy::from_headroom(0, 0, 0), 0),
                callers,
            );
            let _ = failed.reconcile_census(Err(reason));
            failed
        }
    }
}

/// The one census cap rule every collector applies (capture discovery
/// filters the same way through `user_process_pids` /
/// `cached_user_process_pids` before its own comparison): a scope is over
/// the deep-scan cap when its user processes outnumber the cap. Kernel
/// threads never count, they have no user address space and cannot call a
/// provider; they stay in the enumerated scope (the "N processes in scope"
/// total) and in the under-cap selection, so only the verdict changes.
/// Fail-closed like `user_process_pids`: an unreadable stat counts.
/// `proc_root` is `/proc` live, a fixture tree in tests.
pub(crate) fn census_over_cap(pids: &[u32], proc_root: &Path, cap: usize) -> bool {
    // Under the cap on the raw count, no stat read can change the verdict.
    pids.len() > cap && user_process_pids(pids, proc_root).len() > cap
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_members_identity(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    timings: &mut StageTimings,
    identity: bool,
    mut budget: CaptureWorkBudget,
    take_anchors: bool,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    priors: &ScanPriors,
    table: &mut HandleTable,
    one_shot: bool,
) -> (Collection, Option<ExaminedCustody>) {
    debug_assert!(!take_anchors || identity);
    progress!("p11scope: enumerating processes...");
    let scope = Scope::System;
    let (pids, unlisted) = scope_pids(&scope);
    // A confined observer (an AppArmor label without the observer profile)
    // reads almost nothing past here: sample once, warn once, and let the
    // named gap below carry the counts. Unconfined hosts skip the sampling.
    let access_block = crate::process_access::detect(&pids);
    if let Some(block) = &access_block {
        crate::process_access::warn_once(block);
    }
    let proc_list_failed = unlisted
        .iter()
        .any(|skip| skip.reason.contains("no process was discovered"));
    let mut scope_gaps: Vec<PidGap> = unlisted.into_iter().map(PidGap::scope).collect();
    let cap = max_scan_pids.unwrap_or(MAX_SCAN_PIDS);
    let mut noise = DiscoveryNoiseAggregator::default();

    // Phase 1+2, exactly like capture discovery: the sweep and the
    // rarity selection run only over the cap; under it selection orders
    // by the pass cursor tiers. Recorded tiers order never-scanned
    // groups first so multi-pass scans cannot starve a newcomer; single
    // passes pass empty tiers. Past the cap
    // the sweep is kept: C1b attributes the unselected pids from it
    // after the deep scans, and the capped-or-complete record is decided
    // then, from its counts.
    let mut sweep = Vec::new();
    let mut sweep_unavailable = BTreeSet::new();
    let cap_hit = census_over_cap(&pids, Path::new("/proc"), cap);
    let mut selected: Vec<u32> = if cap_hit {
        progress!(
            "p11scope: sweeping {} process maps (cap {cap})...",
            pids.len()
        );
        let sweep_start = monotonic_ns();
        let (swept, unavailable, skip) =
            sweep_process_maps(&pids, &mut budget).into_selection_with_unavailable();
        timings.span(StageKind::Scan, "sweep", sweep_start, monotonic_ns());
        if let Some(skip) = skip {
            scope_gaps.push(PidGap::scope(skip));
        }
        let select_start = monotonic_ns();
        // The stored sweep keeps every pid for maps attribution; only the
        // selection input drops the threads with no user memory.
        let selected = select_excluding_kernel_threads(
            &swept,
            &unavailable,
            Path::new("/proc"),
            cap,
            &mut budget,
            tiers,
        );
        timings.span(StageKind::Scan, "select", select_start, monotonic_ns());
        sweep = swept;
        sweep_unavailable = unavailable;
        selected
    } else {
        progress!(
            "p11scope: sweep skipped ({} processes fit the {cap} cap)",
            pids.len()
        );
        budget.charge(tiers.identity_checks);
        tiers.order_under_cap(&pids)
    };

    // Cross-pass deep-scan skip: selected members whose maps digest and
    // live generation both match the prior pass, and whose pid the pass
    // cursor already saw decoded, leave the deep-scan selection and flow
    // through the confirm path as unselected members (their mappings are
    // byte-identical to decoded ones). Members never scanned stay
    // selected and re-decode. Under the cap no sweep ran, so nothing
    // skips. Selection order is untouched: the filter only drops
    // proven-unchanged members from its output.
    let digests: BTreeMap<u32, u64> = sweep
        .iter()
        .map(|(pid, entries)| (*pid, digest_maps_snapshot(entries)))
        .collect();
    // Generation for every swept pid, read beside the digest: priors
    // cover members no deep scan or maps match reached, not only read
    // members. One stat read per pid; unreadable pids pair with `None`
    // and never skip.
    let generations: BTreeMap<u32, u64> = sweep
        .iter()
        .filter_map(|(pid, _)| {
            crate::process::process_start_time(*pid)
                .ok()
                .map(|start| (*pid, start))
        })
        .collect();
    let mut selected_set: BTreeSet<_> = selected.iter().copied().collect();
    if !priors.digests.is_empty() && !sweep.is_empty() {
        let candidates: Vec<(u32, Vec<MapEntry>)> = sweep
            .iter()
            .filter(|(pid, _)| selected_set.contains(pid))
            .map(|(pid, entries)| (*pid, entries.clone()))
            .collect();
        let scanned = tiers.scanned_equivalent();
        let skip = unchanged_skip_set(
            &candidates,
            priors,
            |pid| crate::process::process_start_time(pid).ok(),
            &scanned,
        );
        if !skip.is_empty() {
            progress!(
                "p11scope: skipping {} unchanged members (maps identical since the prior pass)...",
                skip.len()
            );
            selected.retain(|pid| !skip.contains(pid));
            selected_set.retain(|pid| !skip.contains(pid));
        }
    }

    let mut custody = identity.then(|| {
        let mut callers = BTreeMap::new();
        for (pid, entries) in &sweep {
            if selected_set.contains(pid) {
                continue;
            }
            let keys: BTreeSet<_> = entries
                .iter()
                .filter(|entry| is_caller_range(entry))
                .map(ObjectKey::of)
                .collect();
            for key in keys {
                *callers.entry(key).or_default() += 1;
            }
        }
        build_identity_custody(callers, take_anchors)
    });

    let mut members = Vec::with_capacity(selected.len());
    let deep_start = monotonic_ns();
    // The pass's standard allowance for this deep-scan loop: each member's
    // turn compares its entry consumption against this baseline, so only a
    // stop tripped with nothing preceding it counts as the member's own
    // exhaustion.
    let allowance_baseline = budget.consumption_snapshot();
    for (index, pid) in selected.iter().enumerate() {
        if deep_scan_progress_visible(index, selected.len()) {
            progress!(
                "p11scope: deep-scanning {}/{} (pid {pid})...",
                index + 1,
                selected.len()
            );
        }
        // Monotonic view ids in scan order, like capture discovery: one id
        // owns every result of its member.
        let Ok(view_index) = u32::try_from(index) else {
            break;
        };
        members.push(scan_member_identity(
            *pid,
            ProcessViewId(view_index),
            hints,
            hooks,
            &mut budget,
            &mut noise,
            custody.as_mut(),
            &mut *table,
            one_shot,
            allowance_baseline,
        ));
        // A scanned member is a completed bounded step for stall detection
        // (no-op unless an inventory collector installed the sink).
        budget.progress_bump();
    }
    if let Some(summary) = deep_scan_progress_summary(selected.len()) {
        progress!("{summary}");
    }
    timings.span(StageKind::Scan, "deep_scan", deep_start, monotonic_ns());
    if crate::discovery::scan::substage::enabled() {
        let [maps, open, guard, facts, snapshots, tables] =
            crate::discovery::scan::substage::take();
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: deep-scan sub-stages: maps {:.1}ms, open+key {:.1}ms, held+range {:.1}ms, facts {:.1}ms, snapshots {:.1}ms, tables {:.1}ms",
            maps as f64 / 1e6,
            open as f64 / 1e6,
            guard as f64 / 1e6,
            facts as f64 / 1e6,
            snapshots as f64 / 1e6,
            tables as f64 / 1e6,
        ));
    }
    noise.report();
    // The confinement gap carries the sample counts plus the exact
    // unreadable-selected count, so the denied processes are counted as
    // denied instead of reading as capped or sweep-unavailable.
    if let Some(block) = &access_block {
        let unreadable = members
            .iter()
            .filter(|member| matches!(member.status, MemberStatus::Unreadable { .. }))
            .count();
        scope_gaps.push(PidGap::scope(Skipped {
            subject: crate::process_access::CHECK_NAME.into(),
            reason: crate::process_access::gap_reason(block, Some(unreadable)),
        }));
    }
    (
        Collection {
            enumerated: pids,
            selected,
            cap,
            cap_hit,
            members,
            scope_gaps,
            proc_list_failed,
            sweep,
            sweep_unavailable,
            budget,
            digests,
            generations,
        },
        custody,
    )
}

/// Deep-scan one member and pin what it named, fail-open: an unreadable
/// member records its status and its gap, never fails the machine.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_member(
    pid: u32,
    view: ProcessViewId,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    table: &mut HandleTable,
    one_shot: bool,
    allowance_baseline: BudgetConsumption,
) -> MemberResult {
    scan_member_identity(
        pid,
        view,
        hints,
        hooks,
        budget,
        noise,
        None,
        table,
        one_shot,
        allowance_baseline,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_member_identity(
    pid: u32,
    view: ProcessViewId,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    custody: Option<&mut ExaminedCustody>,
    table: &mut HandleTable,
    one_shot: bool,
    allowance_baseline: BudgetConsumption,
) -> MemberResult {
    let started_ns = monotonic_ns();
    let budget_before = (budget.stopped_reason(), budget.refusal_counts());
    let consumption_before = budget.consumption_snapshot();
    // Whether this turn began with the pass's standard allowance: entry
    // consumption equal to the deep-scan loop-start baseline. Read before
    // the view opens; the disposition below compares it once.
    let full_allowance = consumption_before == allowance_baseline;
    let opened = ProcessView::open_with_budget(view, pid, budget);
    let view_handle = match opened {
        Ok(view_handle) => view_handle,
        Err(error) => {
            let mut member = member_not_scanned(
                pid,
                view,
                &format!("the process generation could not be pinned: {error}"),
                noise,
                Vec::new(),
            );
            member.work_disposition = derive_member_work_disposition(
                budget_before.0,
                false,
                budget.stopped_reason(),
                full_allowance,
            );
            let consumption_after = budget.consumption_snapshot();
            member.own_work = consumption_after
                .work_units
                .saturating_sub(consumption_before.work_units);
            return member;
        }
    };
    let mut reader = ProcessViewImageReader::new(&view_handle);
    let mut member = scan_member_application_with(&mut reader, |reader| {
        scan_pinned_member_identity(
            reader.view(),
            hints,
            hooks,
            budget,
            noise,
            started_ns,
            budget_before,
            custody,
            &mut *table,
            one_shot,
        )
    });
    member.work_disposition = derive_member_work_disposition(
        budget_before.0,
        true,
        budget.stopped_reason(),
        full_allowance,
    );
    let consumption_after = budget.consumption_snapshot();
    member.own_work = consumption_after
        .work_units
        .saturating_sub(consumption_before.work_units);
    member
}

/// The existing physical scan/absence authority remains independent of naming.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_pinned_member(
    view_handle: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    started_ns: Option<u64>,
    budget_before: (Option<&'static str>, (u64, u64)),
    table: &mut HandleTable,
    one_shot: bool,
) -> MemberResult {
    scan_pinned_member_identity(
        view_handle,
        hints,
        hooks,
        budget,
        noise,
        started_ns,
        budget_before,
        None,
        table,
        one_shot,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_pinned_member_identity(
    view_handle: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    started_ns: Option<u64>,
    budget_before: (Option<&'static str>, (u64, u64)),
    mut custody: Option<&mut ExaminedCustody>,
    table: &mut HandleTable,
    one_shot: bool,
) -> MemberResult {
    let scan = custody.as_mut().map(|held| held.begin_scan());
    let result = scan_pinned_member_inner(
        view_handle,
        hints,
        hooks,
        budget,
        noise,
        started_ns,
        budget_before,
        custody.as_deref_mut().zip(scan),
        table,
        one_shot,
    );
    if (!result.mapping_scan_completed
        || !result.status.inventoried()
        || result.complete_scan.is_none())
        && let Some((custody, scan)) = custody.zip(scan)
    {
        custody.discard_scan(scan);
    }
    result
}

/// The member-pin filing reason for this lane: one-shot runs never
/// retry, so their stops name the terminal wait instead of a next tick.
pub(super) fn member_pin_reason(one_shot: bool) -> DeferredReason {
    if one_shot {
        DeferredReason::Inspect
    } else {
        DeferredReason::Live
    }
}

/// The count-manifest filing reason for this lane: one-shot runs never
/// retry, so their stops name the terminal wait instead of a next pass.
pub(super) fn count_manifest_reason(one_shot: bool) -> DeferredReason {
    if one_shot {
        DeferredReason::CountManifestOneShot
    } else {
        DeferredReason::CountManifest
    }
}

/// Drop a member's raw pass-budget stops while it holds unfinished
/// decode cursors (pinning and post-scan phases republish the sticky
/// stop against a spent budget): the scan's in-progress gap names the
/// continuation. Members without unfinished cursors keep every gap
/// verbatim, so a stall stays loud. Stops match through the one
/// provenance owner ([`scan_stop_kind`], bound to this member's pid) the
/// scanner filter uses: the bare, scan-refusal and pin-time mount-table
/// shapes drop, while a diagnosis whose module path contains the stop
/// sentence keeps its row, command and attribution.
pub(crate) fn retain_member_gaps_while_unfinished(
    gaps: &mut Vec<PidGap>,
    budget: &CaptureWorkBudget,
    pid: u32,
    start_time: Option<u64>,
) {
    if budget.view_scan_progress(pid, start_time).is_some() {
        gaps.retain(|gap| scan_stop_kind(&gap.reason, Some(pid)).is_none());
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_pinned_member_inner(
    view_handle: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    noise: &mut DiscoveryNoiseAggregator,
    started_ns: Option<u64>,
    budget_before: (Option<&'static str>, (u64, u64)),
    custody: Option<(&mut ExaminedCustody, u64)>,
    table: &mut HandleTable,
    one_shot: bool,
) -> MemberResult {
    let pid = view_handle.pid();
    let view = view_handle.id();
    let mut gaps = Vec::new();
    // The generation this member's mappings belong to: the pin's start
    // time and the exe identity, read while the pin holds. The
    // coordinator joins both against the caller incarnation it admits.
    let generation = MemberGeneration {
        start_time: view_handle.start_time(),
        exe: read_exe_identity(pid),
    };
    // One generation from the first check to the last pin read, mirroring
    // pid-inspect: a member that changes mid-scan is re-read as whatever
    // it is now (usually gone), never half of each generation.
    if !view_handle.still_the_same() {
        return member_not_scanned(
            pid,
            view,
            "the process generation changed before inspect",
            noise,
            gaps,
        );
    }
    let request = ScanRequest { pid, hints, hooks };
    let scanned = match custody {
        Some((custody, scan)) => crate::discovery::scan::scan_process_view_held(
            &request,
            view_handle,
            budget,
            custody,
            scan,
        ),
        None => scan_process_view_examined(&request, view_handle, budget),
    };
    let (outcome, examined, hints_examined, _) = match scanned {
        Ok(scanned) => scanned,
        Err(error) => {
            return member_not_scanned(
                pid,
                view,
                &format!("the process could not be scanned: {error}"),
                noise,
                gaps,
            );
        }
    };
    if !view_handle.still_the_same() {
        return member_not_scanned(
            pid,
            view,
            "the process generation changed while inspect was scanning",
            noise,
            gaps,
        );
    }
    // The run's table bounds this member's pins like every other
    // member's: a full table stops the pin with the shared
    // budget-stop gap, which files below as this member's named gap.
    // One-shot runs file the one-shot reason: they never retry, so
    // the stop names the terminal wait instead of a next tick.
    let (pins, pin_skips) = match pin_scanned_view_objects_with_table(
        view_handle,
        outcome.modules(),
        budget,
        None,
        table,
        member_pin_reason(one_shot),
    ) {
        Ok(pinned) => pinned,
        Err(error) => {
            return member_not_scanned(
                pid,
                view,
                &format!("the process objects could not be pinned: {error}"),
                noise,
                gaps,
            );
        }
    };
    if !view_handle.still_the_same() {
        return member_not_scanned(
            pid,
            view,
            "the process generation changed while inspect was pinning",
            noise,
            gaps,
        );
    }
    let generation_current = generation.start_time.is_some()
        && generation.exe.is_some()
        && generation.exe == read_exe_identity(pid)
        && generation.start_time == view_handle.start_time()
        && view_handle.still_the_same();
    let finished_ns = monotonic_ns();
    let complete_scan = if generation_current
        && retirement_scan_allows_absence(
            hints,
            &outcome,
            &pin_skips,
            budget_before,
            (budget.stopped_reason(), budget.refusal_counts()),
        ) {
        started_ns
            .zip(finished_ns)
            .filter(|(pre, post)| *pre > 0 && post > pre)
            .map(|(started_ns, finished_ns)| CompleteMemberScan {
                generation: generation.clone(),
                started_ns,
                finished_ns,
            })
    } else {
        None
    };
    let scan_ms = match &outcome {
        ScanOutcome::Scanned { scan_ms, .. } => *scan_ms,
        ScanOutcome::Unavailable { .. } => 0,
    };
    for skip in outcome.skipped() {
        gaps.push(PidGap::member(pid, skip.clone()));
    }
    for skip in pin_skips {
        gaps.push(PidGap::member(pid, skip));
    }
    // Resume member state: while this member holds unfinished cursors,
    // drop its raw pass-budget stops (pinning and post-scan phases
    // republish the sticky stop against a spent budget): the scan's
    // in-progress gap names the continuation. Members without unfinished
    // cursors keep every gap verbatim, so a stall stays loud.
    retain_member_gaps_while_unfinished(&mut gaps, budget, pid, generation.start_time);
    let mapping_scan_completed = outcome.mapping_scan_completed();
    let (modules, status) = match outcome {
        ScanOutcome::Scanned { modules, .. } => (modules, MemberStatus::Scanned),
        ScanOutcome::Unavailable {
            reason, modules, ..
        } => (modules, MemberStatus::MemoryUnavailable { reason }),
    };
    MemberResult {
        mapping_scan_completed,
        application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        complete_scan,
        hints_examined,
        pid,
        view,
        status,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        generation: Some(generation),
        modules,
        examined,
        pins,
        gaps,
        scan_ms,
    }
}

/// Strict private omission vocabulary. Display completeness has a separate contract.
pub(super) fn retirement_scan_allows_absence(
    hints: &[PathBuf],
    outcome: &ScanOutcome,
    pin_skips: &[Skipped],
    before: (Option<&'static str>, (u64, u64)),
    after: (Option<&'static str>, (u64, u64)),
) -> bool {
    hints.is_empty()
        && matches!(outcome, ScanOutcome::Scanned { .. })
        && pin_skips.is_empty()
        && before.0.is_none()
        && after.0.is_none()
        && before.1 == after.1
        && outcome.skipped().iter().all(|skip| {
            // With no hints the scan emits the unhinted no-table reason for
            // the skipped path, action suffix included; anything else is a
            // real gap, never an allowed absence.
            skip.reason == crate::discovery::scan::no_table_found_reason(&skip.subject, false)
        })
}

/// A member no scan inventoried: provably-gone is the silent `exited`
/// status, anything else is `unreadable` with the shared deduped gap
/// record plus the per-pid detail in the process table.
pub(super) fn member_not_scanned(
    pid: u32,
    view: ProcessViewId,
    detail: &str,
    noise: &mut DiscoveryNoiseAggregator,
    mut gaps: Vec<PidGap>,
) -> MemberResult {
    // A zombie is an exited generation: silent like a reaped exit
    // instead of an unreadable-member gap.
    let gone = generation_dead(pid);
    let status = match unreadable_member_skip(pid, gone, detail, noise) {
        Some(skip) => {
            gaps.push(PidGap::generic_member(pid, skip));
            MemberStatus::Unreadable {
                reason: detail.to_string(),
            }
        }
        None => MemberStatus::Exited,
    };
    MemberResult {
        mapping_scan_completed: false,
        application: InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined),
        complete_scan: None,
        hints_examined: false,
        pid,
        view,
        status,
        work_disposition: MemberWorkDisposition::NoBudgetStop,
        own_work: 0,
        generation: None,
        modules: Vec::new(),
        examined: Vec::new(),
        pins: PinnedObjects::empty(),
        gaps,
        scan_ms: 0,
    }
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
        ProcessViewId(0),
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
            "; its modules are unknown, not absent. Processes owned by other users need \
             root: run `sudo p11scope inventory --pid {pid}`"
        } else {
            "; its modules are unknown, not absent"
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
