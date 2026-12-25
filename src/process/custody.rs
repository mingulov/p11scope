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

impl ProcessView {
    /// [`PidPin::life_within`] with a budget of its own: whether the program
    /// has ended or can never run its own code again. Two answers rest on it:
    /// that a read failed because the program ended, and that a refusal
    /// during a scan needs no row.
    ///
    /// Such a silence needs this proof or a documented exception, never an
    /// empty maps listing alone: a group whose main thread has finished shows
    /// empty maps while others run, and so does a main thread that is leaving
    /// (`exit_mm`) while others keep the memory. A start time that differs is
    /// no proof here either: the program that has the number now runs, and the
    /// refusal can be about it.
    ///
    /// Two exceptions keep their own proof: the memory of a program whose main
    /// thread has finished (`mem_open_exited`), and the silence of the engine
    /// for a process it could not read ([`runs_no_more`]).
    pub(crate) fn life_within(&self, until_ns: Option<u64>) -> Life {
        self.retained_pin().life_within_asking_first(
            &mut leader_exit::LeaderExitReadBudget::for_final_exit_proof(until_ns),
        )
    }

    /// Whether the main thread is on its way out and has not finished: such a
    /// program proves nothing yet, but will within the time that freeing its
    /// memory takes (about 160 ms for 1 GiB). So its refusals are held and it
    /// is asked once more after a short wait. A pin without a start time, an
    /// unreadable record and another program read false.
    pub(crate) fn main_thread_is_leaving(&self) -> bool {
        matches!(
            look(self.pid()),
            Look::Held(stat) if self.start_time() == Some(stat.start_time())
                && !stat.dead()
                && stat.exiting()
        )
    }
}
