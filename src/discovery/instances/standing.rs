//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs
//!
//! Whether the router may still join calls at all: the fault era it is in,
//! the failures that end its authority, and the keys a hook gap discredited.

use super::*;

owned_state! {
    /// The router's authority, whole and per key.
    pub(crate) struct RouterStanding {
        faulted_keys: usize,
        authority_failed: bool,
        image_failed: bool,
        /// Original publication fence; checked advance or permanent refusal.
        fence: u64,
        fault: u64,
        sticky: u64,
        /// Last audited hook-program `recursion_misses` total. Any change
        /// the capture loop has not covered with a fault raise latches
        /// `miss_latched`.
        misses: u64,
        /// A miss arrived without a fault raise: no joins and no
        /// observations until the fault generation moves. Clearing alone
        /// would be unsound (a skipped relevant bump leaves stale epochs
        /// under changed ranges, which a fresh scan would accept as a new
        /// incarnation), so the latch holds until a kernel fault raise
        /// re-coheres the era.
        miss_latched: bool,
        /// The next fault move was raised for a hook-program miss.
        miss_era_pending: bool,
        faulted: BTreeSet<(ImageKey, u32)>,
        /// A coverage-fault tombstone was evicted under capacity pressure.
        /// The router can no longer name the discredited key, so every
        /// unknown key (no retained observation) is refused with
        /// `CoverageFault`: fail closed. Capture-sticky: set once, never
        /// cleared (a fault-era advance clears observations, not the fault
        /// registry). Retained keys keep continuity; only unknown keys pay
        /// the availability cost, until a fault-era change clears all
        /// observations, after which every key is unknown and every
        /// observation and route is refused until the router is recreated.
        /// That total refusal is conservative and sound (the forgotten
        /// tombstones could be any of the cleared keys), and it is the
        /// documented price of bounding the fault registry.
        faulted_overflowed: bool,
    }
}

/// What one audit of the fault, sticky and miss cells found.
pub(super) enum Audited {
    /// Authority was already gone.
    AlreadyExhausted,
    /// Authority ends now: the fault cell went back or past its range.
    Exhausted,
    /// The router stands; `sticky` is true when the sticky cell rose now.
    Standing { sticky: bool, moved: EraMove },
}

pub(super) enum EraMove {
    None,
    /// A new fault era; `for_miss` when it was raised for a hook miss.
    Fault {
        for_miss: bool,
    },
    /// A hook miss no fault raise covers.
    UncoveredMiss,
    /// A new fault era, but the fence cannot name it.
    FenceSpent,
}

impl RouterStanding {
    pub(super) fn new(faulted_keys: usize) -> Self {
        Self {
            faulted_keys,
            authority_failed: false,
            image_failed: false,
            fence: 0,
            fault: 0,
            sticky: 0,
            misses: 0,
            miss_latched: false,
            miss_era_pending: false,
            faulted: BTreeSet::new(),
            faulted_overflowed: false,
        }
    }

    pub(super) fn fence(&self) -> u64 {
        self.fence
    }

    /// Why no call can join any more, whatever its own stamp says.
    pub(super) fn refusal(&self) -> Option<UnknownReason> {
        if self.authority_failed {
            Some(UnknownReason::AuthorityExhausted)
        } else if self.image_failed {
            Some(UnknownReason::CoverageFault)
        } else if self.sticky != 0 {
            Some(UnknownReason::Sticky)
        } else {
            None
        }
    }

    /// Whether evidence stamped with this fault generation is of the
    /// current era. The miss latch is consulted here, not plumbed per call:
    /// stamps carry no miss count, so a miss increase between a call's
    /// entry and its routing can only surface as a latched era.
    pub(super) fn in_era(&self, fault: u64) -> bool {
        fault == self.fault && !self.miss_latched
    }

    /// As [`Self::in_era`], for the truncated generation a call carries.
    pub(super) fn stamp_in_era(&self, fault: u32) -> bool {
        fault == self.fault as u32 && !self.miss_latched
    }

    /// Whether a scan sealed at `fence` in the `fault` era is usable now.
    pub(super) fn accepts_scan(&self, fence: u64, fault: u64) -> bool {
        self.refusal().is_none() && fence == self.fence && self.in_era(fault)
    }

    pub(super) fn is_discredited(&self, key: &(ImageKey, u32)) -> bool {
        self.faulted.contains(key)
    }

    /// Whether an unknown key may be a discredited one nobody can name.
    pub(super) fn forgot_a_discredited_key(&self) -> bool {
        self.faulted_overflowed
    }

    /// A hook gap was proven for this key: never join it again. Returns how
    /// many older tombstones made room.
    pub(super) fn discredit(&mut self, key: (ImageKey, u32)) -> u64 {
        let evicted = evict_for_insert(&mut self.faulted, &key, self.faulted_keys);
        self.faulted.insert(key);
        self.faulted_overflowed |= evicted.is_some();
        evicted.map_or(0, |(_, count)| count)
    }

    /// The next fault move is raised for a hook-program miss.
    pub(super) fn miss_era_raised(&mut self) {
        self.miss_era_pending = true;
    }

    pub(super) fn image_coverage_failed(&mut self) {
        self.image_failed = true;
    }

    pub(super) fn authority_exhausted(&mut self) {
        self.authority_failed = true;
    }

    /// The sticky cell rose during a scan; no other cell was read.
    pub(super) fn audit_sticky(&mut self, sticky: u64) -> Audited {
        self.audit(self.fault, sticky, self.misses)
    }

    pub(super) fn audit(&mut self, fault: u64, sticky: u64, misses: u64) -> Audited {
        if self.authority_failed {
            return Audited::AlreadyExhausted;
        }
        if fault > u64::from(u32::MAX) || fault < self.fault {
            self.authority_failed = true;
            return Audited::Exhausted;
        }
        let sticky_rose = sticky != 0 && self.sticky == 0;
        self.sticky |= sticky;
        let misses_moved = misses != self.misses;
        self.misses = misses;
        let for_miss = std::mem::take(&mut self.miss_era_pending);
        let moved = if fault != self.fault {
            match self.fence.checked_add(1) {
                Some(fence) => {
                    self.fault = fault;
                    self.fence = fence;
                    self.miss_latched = false;
                    EraMove::Fault { for_miss }
                }
                None => {
                    self.authority_failed = true;
                    EraMove::FenceSpent
                }
            }
        } else if misses_moved {
            // Legacy scalar backstop only: production uses complete
            // same-object Session health, and permanently fails on any
            // required hook miss.
            self.miss_latched = true;
            EraMove::UncoveredMiss
        } else {
            EraMove::None
        };
        Audited::Standing {
            sticky: sticky_rose,
            moved,
        }
    }

    /// (image failed, discredited keys, a discredited key was forgotten).
    #[cfg(test)]
    pub(super) fn coverage_state(&self) -> (bool, usize, bool) {
        (
            self.image_failed,
            self.faulted.len(),
            self.faulted_overflowed,
        )
    }
}

impl fmt::Debug for RouterStanding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RouterStanding")
            .field("faulted_keys", &self.faulted.len())
            .field("faulted_overflowed", &self.faulted_overflowed)
            .field("sticky", &self.sticky)
            .field("misses", &self.misses)
            .field("miss_latched", &self.miss_latched)
            .finish_non_exhaustive()
    }
}
