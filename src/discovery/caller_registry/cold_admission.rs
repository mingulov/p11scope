//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// A cold-minted survivor: the retained member plus the minter Arc that
/// keeps its borrow alive. The minter clones the admission pin's own
/// Arc — never a fresh numeric-PID reopen — so the original custody
/// stays authoritative across the handoff.
pub(crate) struct ColdMint {
    pub member: RetainedGroupMember,
    pub minter: Arc<PidPin>,
}

/// Why a cold mint refused: the group has no live survivor (the
/// ordinary gone path), the survivors are ambiguous (a NAMED refusal —
/// never a pick), or the proof raced and stayed unproven (fail closed
/// like a gone process, like the sweep mint's silent custody refusal).
#[derive(Debug)]
pub(crate) enum ColdRefusal {
    Dead,
    Ambiguous(String),
    Raced,
}

/// The private reservation owner for one cold mint: exactly the member
/// envelope (two retained slots — the member directory plus the dup'd
/// original pidfd — and one transient unit), mirroring the sweep
/// confirm's member owner. Private to the mint, invisible to any
/// shared census; its leases return when the mint drops.
pub(crate) fn cold_member_owner() -> ReservationOwner {
    ReservationOwner::new(SegmentPolicy {
        headroom: 7,
        workers: 1,
        retained: 2,
        max_ranges: 0,
    })
}

/// The local-syscall grace for a cold mint: a handful of nonblocking
/// reads, capped by the work budget's own deadline when it has one.
/// Mirrors the sweep confirm's mint deadline; expiry fails closed.
pub(super) fn cold_mint_deadline(work: &CaptureWorkBudget) -> Instant {
    const GRACE: Duration = Duration::from_secs(1);
    let grace = crate::clock::now() + GRACE;
    let capped = work.effective_deadline_ns().and_then(|limit| {
        let clock = crate::attach::monotonic_ns()?;
        let left = limit.checked_sub(clock)?;
        crate::clock::now().checked_add(Duration::from_nanos(left))
    });
    capped.map(|deadline| deadline.min(grace)).unwrap_or(grace)
}

/// Live non-leader task IDs of `tgid`, sorted. `ColdRefusal::Dead`
/// when the listing itself fails (the group is gone or unreadable).
pub(super) fn live_survivor_tids(tgid: u32) -> Result<Vec<u32>, ColdRefusal> {
    let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{tgid}/task"))
        .map_err(|_| ColdRefusal::Dead)?
        .map(|entry| {
            entry
                .map_err(|_| ColdRefusal::Dead)?
                .file_name()
                .to_string_lossy()
                .parse::<u32>()
                .map_err(|_| ColdRefusal::Dead)
        })
        .collect::<Result<_, _>>()?;
    tids.retain(|tid| *tid != tgid);
    tids.sort();
    Ok(tids)
}

/// Mint the lone survivor of an already-zombie leader from the held
/// original: the TGID's own task listing selects exactly one non-leader
/// candidate, then the retained-member proof (tgkill liveness, group
/// anchor, birth brackets) admits it, then a post-mint task re-list
/// refuses by the ambiguity name when the live set grew or changed,
/// and the original pidfd re-proves the group alive before the mint
/// lands (a group dead under a passing re-list refuses raced).
/// No numeric-PID reopen anywhere: the listings and the mint all
/// derive from `original`, whose pidfd stays non-ready while threads
/// live. A bare TID never selects here — its own task listing holds no
/// non-leader entry — and no parentage is consulted.
pub(crate) fn cold_admit_member(
    original: &Arc<PidPin>,
    work: &mut CaptureWorkBudget,
) -> Result<ColdMint, ColdRefusal> {
    cold_admit_member_with_relist(original, work, &mut |tgid| live_survivor_tids(tgid))
}

/// `cold_admit_member` with the post-mint task re-list injected:
/// production passes the live listing; tests script the second
/// listing so a survivor appearing between the two lists is
/// deterministic, never timing.
pub(crate) fn cold_admit_member_with_relist(
    original: &Arc<PidPin>,
    work: &mut CaptureWorkBudget,
    relist: &mut impl FnMut(u32) -> Result<Vec<u32>, ColdRefusal>,
) -> Result<ColdMint, ColdRefusal> {
    let tgid = original.pid();
    work.spend(1).map_err(|_| ColdRefusal::Raced)?;
    let mut lone = None;
    let mut extra = false;
    let entries = std::fs::read_dir(format!("/proc/{tgid}/task")).map_err(|_| ColdRefusal::Dead)?;
    for entry in entries {
        let tid: u32 = entry
            .map_err(|_| ColdRefusal::Dead)?
            .file_name()
            .to_string_lossy()
            .parse()
            .map_err(|_| ColdRefusal::Dead)?;
        if tid == tgid {
            continue;
        }
        if lone.is_some() {
            extra = true;
            break;
        }
        lone = Some(tid);
    }
    if extra {
        return Err(ColdRefusal::Ambiguous(format!(
            "thread group {tgid} has more than one live survivor (ambiguous; refusing to pick one)"
        )));
    }
    let Some(tid) = lone else {
        return Err(ColdRefusal::Dead);
    };
    let owner = cold_member_owner();
    let deadline = cold_mint_deadline(work);
    let member = match RetainedGroupMember::acquire(original, tid, &owner, work, deadline) {
        Ok(member) => member,
        // A raced or refused proof carries no admission signal: fail
        // closed to the ordinary gone refusal.
        Err(_) => return Err(ColdRefusal::Raced),
    };
    // Post-mint re-list: the exactly-one decision above trusted one
    // `read_dir` pass, but getdents skips entries under concurrent
    // modification, so a survivor born (or missed) during the first
    // listing would admit a two-survivor group. Refuse by the existing
    // ambiguity name when the live set grew or changed; an empty
    // re-list is an ordinary dead group, and an unreadable one is a
    // raced proof (the mint just proved a survivor). The refused
    // member drops here, releasing its mint slot with the refusal.
    work.spend(1).map_err(|_| ColdRefusal::Raced)?;
    let mut fresh = relist(tgid).map_err(|_| ColdRefusal::Raced)?;
    fresh.sort();
    if fresh.is_empty() {
        return Err(ColdRefusal::Dead);
    }
    if fresh != [tid] {
        return Err(ColdRefusal::Ambiguous(format!(
            "thread group {tgid} has more than one live survivor (ambiguous; refusing to pick one)"
        )));
    }
    // The re-list passed, but the listing may be stale: an original
    // whose pidfd no longer reports the group alive means the group
    // died under the listing, so refuse raced instead of admitting a
    // dead group. pidfd readiness never flips back, so this closes the
    // gap; the refused member drops here with its mint slot.
    if !original.still_the_same() {
        return Err(ColdRefusal::Raced);
    }
    Ok(ColdMint {
        member,
        minter: Arc::clone(original),
    })
}

/// What one `reconcile` concluded about a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallerEvent {
    Admitted {
        id: CallerId,
    },
    Exited {
        id: CallerId,
        reason: String,
    },
    /// The old incarnation ended; no successor was authorized.
    Retired {
        id: CallerId,
        reason: String,
    },
    ExecRetired {
        old: CallerId,
        new: CallerId,
    },
    Reused {
        old: CallerId,
        new: CallerId,
    },
    AdmitFailed {
        pid: u32,
        reason: String,
        /// `Some` exactly when admission refused on the caller budget.
        budget: Option<BudgetRefusal>,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum SuccessorAdmission {
    Unrestricted,
    ScopedDenied,
}

/// Lifecycle reason for a natively proven exec retirement: the later image
/// of the same task was witnessed (its exec sequence advanced under its
/// task cookie, or its leader task changed under the held pidfd).
pub(super) const NATIVE_EXEC_REASON: &str = "a later image of the same task was witnessed natively (its exec \
     sequence advanced under its task cookie, or its leader task changed under the held pidfd)";

/// Moves original custody and its accounting together through every handoff.
/// The OS pin embeds the same peer for bare H0/history Arc holders. Drop the
/// pin first, then its peer; neither source identity nor charge is retagged.
pub(crate) struct SharedCallerPin<Pin> {
    pub(super) pin: Arc<Pin>,
    pub(super) charge: Arc<CustodyCharge>,
}
