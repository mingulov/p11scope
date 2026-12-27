//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/native_retirement.rs

use super::*;

/// External clones retain only two empty allocation identities. The original
/// Session cursor, not this ticket, owns every selector/lease/native receipt.
#[derive(Clone)]
pub(crate) struct CollectedRetirementTicket {
    pub(super) owner: Arc<()>,
    pub(super) cursor: Arc<()>,
}

pub(crate) struct RetirementProgress {
    pub(crate) used: usize,
    pub(crate) state: CollectedRetirementState,
    // Available from first valid take, including post-take Preparing. It is
    // cancellation identity, not evidence of preparation or native closure.
    pub(crate) ticket: Option<CollectedRetirementTicket>,
}

pub(crate) enum CollectedRetirementState {
    Yielded,
    Preparing,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "held: kept alive until this is dropped")
    )]
    Prepared(CollectedRetirementTicket),
    Transferring,
    Pending,
    Closed(RetainedRetirementInput),
    RefusedUntouched(RetainedRetirementInput),
    RefusedRetained,
}

/// Entry refusal shared by every collected-deferral caller: a deferral
/// parks original removals until the Session's terminal detach, which is
/// only sound once the stop is requested and no native body is admitted.
pub(in crate::attach) const DEFER_ENTRY_REFUSAL: &str =
    "collected group deferral requires a requested stop with proven quiescence";

/// Receipt for removed members of partially covered shared-Multi groups.
/// Their logical retirement proceeds; their physical close waits for the
/// Session's terminal detach. The receipt is intentionally not `Clone`:
/// the recorded slots leave through exactly one terminal submission.
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "held: kept alive until this is dropped")
)]
pub(crate) struct CollectedGroupDeferral {
    pub(super) owner: Arc<()>,
    pub(super) q: usize,
    pub(super) registrations: Vec<RegistrationId>,
}

impl CollectedGroupDeferral {
    #[cfg(test)]
    pub(in crate::attach) fn owner(&self) -> &Arc<()> {
        &self.owner
    }

    #[cfg(test)]
    pub(in crate::attach) fn q(&self) -> usize {
        self.q
    }

    #[cfg(test)]
    pub(in crate::attach) fn registrations(&self) -> &[RegistrationId] {
        &self.registrations
    }
}

/// One deferral credit classifies at most one removed member. `Split`
/// carries the whole input onward and the deferral receipt for the
/// partial members; `NoPartial` returns the caller input untouched.
pub(crate) enum DeferralProgress {
    Yielded,
    Scanning,
    Split {
        whole: RetainedRetirementInput,
        deferred: CollectedGroupDeferral,
    },
    NoPartial(RetainedRetirementInput),
}

impl std::fmt::Debug for DeferralProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Yielded => f.write_str("Yielded"),
            Self::Scanning => f.write_str("Scanning"),
            Self::Split { whole, deferred } => f
                .debug_struct("Split")
                .field("whole", &whole.removed.len())
                .field("deferred", deferred)
                .finish(),
            Self::NoPartial(input) => f
                .debug_tuple("NoPartial")
                .field(&input.removed.len())
                .finish(),
        }
    }
}

/// Incremental deferral scan over one caller input. The removed-index set
/// and the per-member marks are Session-side working memory bounded by
/// the input. The receipt takes no separate reservation: the split caps
/// its registrations at two per removed slot and verifies the input
/// lease covers the receipt, refusing foreign or undercharged payment.
pub(super) struct CollectedDeferScan {
    pub(super) input: NonZeroU64,
    pub(super) q: usize,
    pub(super) fence: RegistryFence,
    pub(super) removed: BTreeSet<u32>,
    pub(super) marks: Vec<bool>,
    pub(super) index: usize,
    pub(super) len: usize,
}

/// A removed member is partial when any link holding it also holds a slot
/// outside the removal. Members with no link stay whole: the prepare step
/// keeps its own errors for unlinkable removals.
pub(super) fn defer_member_is_partial(
    links: &[RegisteredLink],
    removed: &BTreeSet<u32>,
    member: u32,
) -> bool {
    links.iter().any(|link| {
        link.slots().contains(&member) && link.slots().iter().any(|slot| !removed.contains(slot))
    })
}

impl RetirementProgress {
    pub(in crate::attach) fn yielded() -> Self {
        Self {
            used: 0,
            state: CollectedRetirementState::Yielded,
            ticket: None,
        }
    }
    pub(super) fn preparing() -> Self {
        Self {
            used: 1,
            state: CollectedRetirementState::Preparing,
            ticket: None,
        }
    }
}
