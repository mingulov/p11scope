//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

/// Capture-local opened object and file offset for every entry the scan decoded.
#[cfg(test)]
pub(in crate::discovery::engine) fn scanned_targets(
    modules: &[&ScannedModule],
    pinned: &PinnedObjects,
) -> Option<BTreeSet<(PinnedObjectId, u64)>> {
    scanned_targets_without(modules, pinned, &BTreeSet::new())
}
/// Scans one process and pins every object the scan named. The scan's own skips and
/// the pinning skips are printed rather than dropped: a module the observer could
/// see but not read is exactly the gap an operator needs to know about.
/// Test-only convenience: production callers use [`scan_and_pin_with`] so the
/// completeness flag survives (view-collapse fix1c needs it for shape coverage).
#[cfg(test)]
pub(in crate::discovery::engine) fn scan_and_pin(
    view: &ProcessView,
    hints: &[PathBuf],
    hooks: &HookRegistry,
    budget: &mut CaptureWorkBudget,
    counters: &mut DiscoveryCounters,
    broad_admit: bool,
    stage: &mut crate::timing::StageTimings,
) -> Result<(Vec<ScannedModule>, PinnedObjects)> {
    scan_and_pin_with(
        view,
        hints,
        hooks,
        budget,
        counters,
        broad_admit,
        stage,
        &mut TeardownDeferralBudget::new(),
        None,
        scan_process_view,
        None,
        Filing::Untracked,
    )
    .map(|(modules, pins, _)| (modules, pins))
}
/// Pin refusals that come from the target process's own namespace, root
/// or mappings: the parts an exiting process tears down.
pub(in crate::discovery::engine) const ENDING_PIN_REFUSAL_PREFIXES: [&str; 7] = [
    "cannot identify process mount namespace",
    "process mount namespace changed during discovery",
    "opening object within retained target root",
    "mapping identity unavailable",
    "the target mount table is unreadable",
    "cold member ",
    "cold process ",
];

/// Whether a skip from a scan of a group already ending at scan start is
/// that ending rather than a gap: only a per-process acquisition refusal
/// (a refused memory scan, or a pin refused on the process's namespace,
/// root or mappings). A pin wait is the handle budget's control signal,
/// a capture-wide budget stop is the capture's own limit, and every other
/// skip (an unnormalizable path, a file-level identity refusal) does not
/// depend on the process being alive, so all of those stay.
pub(in crate::discovery::engine) fn skip_is_ending_refusal(skip: &Skipped) -> bool {
    if skip.subject == crate::discovery::identity::PIN_WAIT_SUBJECT
        || crate::discovery::scan::names_capture_budget_stop(&skip.reason)
    {
        return false;
    }
    skip.reason.starts_with("memory scan refused: ")
        || skip.reason.contains("(map_files fallback: ")
        || ENDING_PIN_REFUSAL_PREFIXES
            .iter()
            .any(|prefix| skip.reason.starts_with(prefix))
}
/// Generation/exit wordings a memory scan files when its target group
/// exits between two checks of the scan bracket: the `run_while_same`
/// generation errors (`process.rs`) at the initial maps acquisition, the
/// mem-open gate and the final maps re-read, and the original-exit
/// findings of proc-directory acquisition and warm filesystem
/// identification (`process.rs`, `view_filesystem.rs`). Each reaches the
/// engine wrapped once in its `memory scan refused` bracket refusal (the
/// mem-open gate double-wraps). Deliberately absent: the reuse crossing
/// (`proc acquisition crossed a process generation change` proves a live
/// new generation holds the pid), mapping changes, empty or malformed
/// snapshots, and every budget stop — none of those is an exit finding,
/// so they stay loud whatever the pin proves.
pub(in crate::discovery::engine) const MID_SCAN_EXIT_RACE_DETAILS: [&str; 7] = [
    "process generation changed before target access",
    "process generation changed during target access",
    "original process exited before proc acquisition",
    "original process exited during proc acquisition",
    "original process exited while proc identity was read",
    "original process exited while its filesystem was identified",
    "original process exited during cold filesystem proof",
];

/// Whether a scan skip is a mid-scan exit race: a `memory scan refused`
/// refusal whose detail names the target group's exit between two scan
/// checks. Candidates only — the silence proof decides.
pub(in crate::discovery::engine) fn skip_is_mid_scan_exit_refusal(skip: &Skipped) -> bool {
    skip.reason.starts_with("memory scan refused: ")
        && MID_SCAN_EXIT_RACE_DETAILS
            .iter()
            .any(|detail| skip.reason.contains(detail))
}
/// Whether the view's original thread group provably exited during its
/// scan: the shared whole-group proof
/// ([`process::whole_group_proven_exited`]), evaluated lazily and once
/// after the scan. A reused pid, an exec, live members, an unresolved
/// member walk, an exhausted proof budget, a transient check failure and
/// an unprovable pin all read false and stay loud. Empty `/proc` maps
/// never prove an exit here: a zombie leader shows empty maps while its
/// members are alive.
pub(in crate::discovery::engine) fn mid_scan_exit_proven(
    view: &ProcessView,
    until_ns: Option<u64>,
) -> bool {
    process::whole_group_proven_exited(view, until_ns)
}
/// A teardown in flight: the leader is `PF_EXITING`-not-zombie, so the
/// census is unproven now but will prove once the page teardown lands.
/// Holds the scan's refusals and its mem-`gone` latch across one bounded
/// wait (lightweight exit polling, then the shared whole-group proof
/// once), so a large child killed mid-scan files no loud gap. Returns
/// whether the re-proof proves the exit; live groups never enter (their
/// leader carries no `PF_EXITING`) and stay loud without waiting.
///
/// The wait charges the pass's shared [`TeardownDeferralBudget`] (at most
/// its remaining allowance; exhausted means no wait, loud as before) and
/// breaks early on the operator stop flag or a capture-budget stop.
/// Pidfd pins wait via one timed `wait_ready` (immediate wake); fallback
/// pins keep the stat poll.
pub(in crate::discovery::engine) fn teardown_wait_and_reprove(
    view: &ProcessView,
    teardown: &mut TeardownDeferralBudget,
    budget: &CaptureWorkBudget,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> bool {
    use std::time::Duration;
    // The page-teardown window scales with touched memory (~160 ms at
    // 1 GiB, ~520 ms at 4 GiB on 7.0.0-43): the pass's shared 1 s budget
    // covers ordinary sizes with margin. When spent, skip the wait and run
    // the proof once unproven — loud as before.
    let allowed = teardown.remaining();
    if allowed.is_zero() {
        return process::whole_group_proven_exited(view, budget.effective_deadline_ns());
    }
    // A stop already set, or a budget already stopped, before the wait:
    // skip it (the excuse will be false anyway, so the wait would only
    // delay a loud record that is already decided).
    if cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
        || budget.stopped_reason().is_some()
    {
        return process::whole_group_proven_exited(view, budget.effective_deadline_ns());
    }
    let start = crate::clock::now();
    let deadline = start + allowed;
    let pid = view.pid();
    let cancelled = || {
        cancel.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
            || budget.stopped_reason().is_some()
    };
    // Pidfd pins: one timed wait per slice (immediate wake on exit), so no
    // 10 ms sleep-poll churn. Fallback pins (no pidfd): the stat poll.
    if view.retained_pin().pidfd().is_ok() {
        loop {
            if view.original_exited() == Ok(true)
                || crate::process::process_is_zombie(pid)
                || crate::process::process_proven_exited(pid)
                || cancelled()
            {
                break;
            }
            let now = crate::clock::now();
            if now >= deadline {
                break;
            }
            let slice = (deadline - now).min(Duration::from_millis(50));
            match view.retained_pin().wait_ready(Some(slice)) {
                Ok(true) => break,
                Ok(false) => continue,
                // A poll error (other than the pidfd itself vanishing, which
                // the exit checks above already cover) ends the wait: run the
                // proof once rather than spinning on a refusing kernel.
                Err(_) => break,
            }
        }
    } else {
        // A passed deadline needs no verdict of its own: the proof below
        // reads the group's state either way.
        crate::process::child::poll_until(deadline, Duration::from_millis(10), || {
            (view.original_exited() == Ok(true)
                || crate::process::process_is_zombie(pid)
                || crate::process::process_proven_exited(pid)
                || cancelled())
            .then_some(())
        });
    }
    teardown.consume(crate::clock::elapsed(&start));
    process::whole_group_proven_exited(view, budget.effective_deadline_ns())
}
/// One scan plus its pins plus its shape proof: the modules, the pins,
/// the completeness verdict, the negative examined-file evidence, and
/// the provider `.so`-set of the scan's own initial maps.
pub(in crate::discovery::engine) type ScanProofResult = (
    Vec<ScannedModule>,
    PinnedObjects,
    bool,
    Vec<ExaminedObject>,
    BTreeSet<ObjectKey>,
);

/// Records one scan or pin skip as a counted gap of this scan.
pub(in crate::discovery::engine) fn record_scan_skip(
    counters: &mut DiscoveryCounters,
    skipped: Skipped,
) {
    counters.noise.note_skip(&skipped.subject, &skipped.reason);
    attribution::note(&skipped);
    counters.object_skips.push(skipped);
}
/// One pid's exact provider `.so`-set: the shape key selection groups
/// by and shape coverage matches against. Shared by the sweep-time
/// grouping above and the scan-time examination check below, so both
/// speak the same key space (never decoded provider modules alone).
pub(in crate::discovery::engine) fn shape_key(entries: &[MapEntry]) -> BTreeSet<ObjectKey> {
    entries
        .iter()
        .filter(|entry| is_provider_mapping(entry))
        .map(ObjectKey::of)
        .collect()
}
/// True when `{proc_root}/<pid>/maps` reads zero bytes: no user
/// mappings. Fail-closed (false) on any open or read error.
pub(in crate::discovery::engine) fn maps_is_empty(proc_root: &Path, pid: u32) -> bool {
    let mut file = match std::fs::File::open(proc_root.join(pid.to_string()).join("maps")) {
        Ok(file) => file,
        Err(_) => return false,
    };
    let mut byte = [0u8; 1];
    matches!(std::io::Read::read(&mut file, &mut byte), Ok(0))
}
