//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

/// Deep-scan selection with kernel threads excluded first: threads with
/// no user address space never consume cap slots. Every excluded pid is
/// counted on the pass budget's kernel-thread note, and the rest select
/// by provider rarity — tiered by the pass cursor's tiers when any member
/// was recorded (groups holding never-scanned pids first, then
/// all-scanned groups), pure rarity for empty tiers. The three selection
/// call sites (capture, system inspect, cgroup inventory) share this; the
/// exclusion predicate above stays separately pinned.
pub(crate) fn select_excluding_kernel_threads(
    sweep: &SweepSnapshots,
    named: &[PathBuf],
    unavailable: &BTreeSet<u32>,
    proc_root: &Path,
    cap: usize,
    budget: &mut CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    let excluded = kernel_thread_exclusions(sweep, unavailable, proc_root);
    select_excluding_given(sweep, named, &excluded, cap, budget, tiers)
}

/// The selection half of [`select_excluding_kernel_threads`] over an
/// already-classified exclusion set: each excluded pid is counted on the
/// budget's kernel-thread note, the rest select by rarity (tiered when
/// the cursor recorded any member).
pub(crate) fn select_excluding_given(
    sweep: &SweepSnapshots,
    named: &[PathBuf],
    excluded: &BTreeSet<u32>,
    cap: usize,
    budget: &mut CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
) -> Vec<u32> {
    if tiers.identity_checks != 0 {
        budget.charge(tiers.identity_checks);
    }
    for _ in excluded {
        budget.note_kernel_thread_absence();
    }
    let eligible: SweepSnapshots = sweep
        .iter()
        .filter(|(pid, _)| !excluded.contains(pid))
        .cloned()
        .collect();
    let known = KnownFiles {
        named,
        seen: budget.overlay_answers().files_seen(),
    };
    if tiers.examined.is_empty()
        && tiers.retry.is_empty()
        && tiers.demoted.is_empty()
        && tiers.turned.is_empty()
    {
        select_scan_candidates(&eligible, &known, cap, ScanPreference::LowestPid)
    } else {
        select_scan_candidates(&eligible, &known, cap, ScanPreference::Tiers(tiers))
    }
}

/// Categorical over-cap diagnostic: the actual selected count out of the
/// enumerated count, the cap, and the selection method. Selection is
/// provider-rarity order, not a pid prefix, so the message must never say
/// "first N". Never names pids or paths. Refresh passes only new candidates
/// (known views excluded); it must not claim successful scans.
/// Capture discovery's published over-cap record. `inspect --system` and
/// `inventory --system` publish their own (C1b): past the cap they
/// attribute unselected processes by exact maps identity, so their record
/// says what remained unexamined instead.
pub(crate) fn scan_cap_deferral(
    total: usize,
    selected: usize,
    cap: usize,
    live: bool,
) -> skip_dedup::DeferralReason {
    skip_dedup::DeferralReason::ScanCap {
        total,
        selected,
        limit: cap,
        form: if live {
            skip_dedup::ScanCapForm::Live
        } else {
            skip_dedup::ScanCapForm::Initial
        },
    }
}
