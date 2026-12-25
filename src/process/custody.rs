//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What the app adds to a process pin: its memory charge, and the views' exit questions.

use super::*;

pub(crate) fn raise_nofile() -> io::Result<usize> {
    scopekit_hostenv::fd::raise_nofile()
}

/// Accounting only. The same peer follows all strong process custody and every
/// paired weak view; it cannot establish process or semantic authority.
pub(crate) struct CustodyCharge {
    pub(super) _storage: ResourceLease,
}

impl CustodyCharge {
    pub(super) fn arc_bytes<T>() -> Option<usize> {
        // Pinned alloc::sync::ArcInner is repr(C, align(2)), two atomic usize
        // counters then data. Match its header.extend(data).pad_to_align().
        std::alloc::Layout::new::<[std::sync::atomic::AtomicUsize; 2]>()
            .extend(std::alloc::Layout::new::<T>())
            .ok()
            .map(|(layout, _)| layout.pad_to_align().size())
    }

    pub(crate) fn requested_bytes<Pin>(inline_bytes: usize) -> Option<usize> {
        Self::arc_bytes::<Pin>()?
            .checked_add(Self::arc_bytes::<Self>()?)?
            .checked_add(2 * OWNED_ALLOCATION_PADDING)?
            .checked_add(inline_bytes)
    }

    pub(crate) fn reserve<Pin>(
        reserve: &SemanticResourceReserver,
        inline_bytes: usize,
    ) -> Result<Arc<Self>, SemanticResourceRefusal> {
        let bytes = Self::requested_bytes::<Pin>(inline_bytes).unwrap_or(usize::MAX);
        // No Arc allocation precedes this reservation.
        let storage = reserve.reserve(bytes)?;
        Ok(Arc::new(Self { _storage: storage }))
    }
}

/// Custody of a pin that a test holds, over a charge from a test pool.
#[cfg(test)]
pub(crate) fn weak_custody_for_test(pin: &Arc<PidPin>) -> WeakProcessCustody {
    let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
    let charge = CustodyCharge::reserve::<PidPin>(&pool.reserver(), 0)
        .expect("the test pool charges one custody");
    WeakProcessCustody::over(pin, charge)
}

/// Whether the view's whole original thread group provably exited:
/// the proof behind the zero-byte exit wording and the errno'd
/// mem-open silent path. It holds when the retained pidfd reports the
/// group gone, when the leader and every member are past user mode
/// ([`PidPin::final_exit_in_progress`]: held member task directories
/// with birth and `Tgid` re-validation, failing closed on a
/// listed-but-gone member, closed by a thread census — a zombie leader
/// whose unreleased thread count is exactly accounted for by proven
/// members, so a non-leader `exec` that hands the leader's pid and start
/// time to a live thread cannot pass), or when `kill` answers `ESRCH`
/// ([`process_proven_exited`], hidepid-proof). Pidfd authority only for
/// the pin arm: a start-time fallback pin's mismatch means the pid was
/// reused by a live process, which is NOT an exit. A fallback pin with
/// an unreadable task set, an exhausted proof budget, or a zombie
/// leader with live members is unproven, never exited.
///
/// Requires a TGID view: [`PidPin::open`] refuses non-leader TIDs, so
/// the kill arm never proves a thread gone while its group lives.
///
/// Two documented exceptions keep their own proof: the cold-churn
/// mem arm (a zombie-aware leader read, not a whole-group proof) and
/// the engine's `generation_dead` silence for unreadable members
/// (owned by MT-EXIT-SCAN; this helper governs the mid-scan exit
/// decision, that path owns its per-class accounting). Silent paths
/// must use this proof or a documented exception, never an empty maps
/// re-read alone: a zombie-leader group shows empty TGID maps while
/// alive, and a leader running `exit_mm` empties its TGID maps while
/// members keep the mm — either would drop gaps for a live group.
pub(crate) fn whole_group_proven_exited(view: &ProcessView, until_ns: Option<u64>) -> bool {
    // Pidfd authority only: without it a mismatch is pid reuse.
    if view.retained_pin().pidfd().is_ok() && view.original_exited() == Ok(true) {
        return true;
    }
    // Leader and every member past user mode. Pidfd only inside: a
    // fallback pin never qualifies, and an exhausted budget is false.
    if view.final_exit_in_progress(until_ns) {
        return true;
    }
    process_proven_exited(view.pid())
}

/// Whether the view's leader is inside its own teardown: the same
/// generation (birth match), not yet a zombie or dead, but already in
/// `do_exit` (`PF_EXITING`). Such a group proves nothing yet — the census
/// needs the zombie — but it is not live either: it will prove within its
/// page-teardown window (~160 ms at 1 GiB), so the engine holds its
/// refusals and re-proves once after a bounded wait instead of filing
/// loud gaps. A live leader (no `PF_EXITING`), a zombie or dead leader, a
/// reused pid, an unreadable stat and a fallback pin without a retained
/// birth all read false and stay on the immediate loud path.
pub(crate) fn leader_exiting_not_zombie(view: &ProcessView) -> bool {
    let Some(retained) = view.start_time() else {
        return false;
    };
    let Ok(stat) = read_proc_stat(view.pid()) else {
        return false;
    };
    let Ok(stat) = TaskStat::parse(stat.as_bytes()) else {
        return false;
    };
    stat.start_time() == retained && !stat.dead() && stat.exiting()
}
