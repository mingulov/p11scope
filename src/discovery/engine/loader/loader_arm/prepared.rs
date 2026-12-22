//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

/// Baseline identity for one omission window: the last proven full
/// opened identity observed for the window's file before the omission.
/// The rejoin must equal it exactly, like-for-like
/// ([`PinnedTimingKey`]: maps key, held-fd identity, content digest),
/// so a same-device/same-inode file with changed bytes never settles.
#[derive(Debug, Clone)]
pub(in crate::discovery::engine) enum OmissionBaseline {
    /// No baseline was observable at filing (the file was never pinned
    /// before the omission): sameness is unprovable, so the skip stands
    /// permanently. Never settles, by design.
    Unprovable,
    /// One file to re-observe: a module's (S1/S2/S3-module via the
    /// module registry, S4 via the committed pins) or an orphan slot's
    /// own (S5 via the committed slot pin).
    Identity(PinnedTimingKey),
    /// A pin-bearing slot dropped with its module (hg F2 subtype): the
    /// slot's live pin at filing plus the publisher module's baseline.
    /// Both files prove separately; module healing alone never settles
    /// the slot-object skip.
    DroppedSlot {
        slot: PinnedTimingKey,
        module: PinnedTimingKey,
    },
}
/// One Engine-minted exec rearm: a single refresh request's matched owner
/// whose rescan re-accepted the same static targets, lowered into the
/// existing detach/replace transaction because PID-bound links may be dead
/// while still recorded as attached. Global scopes carry no forced slots;
/// their marker settles with the accepted context/ordinary-delta refresh.
/// Minted only inside `Engine` from one selected request plus actual
/// custody/scope/target preparation; consumed
/// by the candidate path. No public scalar constructor, `Clone`, `Default`,
/// serialized form, or authority booleans.
pub(in crate::discovery::engine) struct PreparedExecRearm {
    pub(in crate::discovery::engine) view: ProcessViewId,
    pub(in crate::discovery::engine) serial: u64,
    pub(in crate::discovery::engine) slots: Vec<plan::Slot>,
    pub(in crate::discovery::engine) preservation: Option<crate::attach::PreservationReceipt>,
    pub(in crate::discovery::engine) completed: Option<crate::attach::CompletedRearmReceipt>,
}

pub(in crate::discovery::engine) struct PreparedPreservation {
    pub(in crate::discovery::engine) view: ProcessViewId,
    pub(in crate::discovery::engine) serial: u64,
    pub(in crate::discovery::engine) receipt: crate::attach::PreservationReceipt,
}

pub(in crate::discovery::engine) struct PreparedCompletedRearm {
    pub(in crate::discovery::engine) view: ProcessViewId,
    pub(in crate::discovery::engine) serial: u64,
    pub(in crate::discovery::engine) receipt: crate::attach::CompletedRearmReceipt,
}
/// Transient baseline for one loader transaction, never a second retained
/// history cache. Only stationary accepted publication may seed/carry a plan.
pub(in crate::discovery::engine) struct LoaderPlanProof {
    pub(in crate::discovery::engine) revision: u64,
    pub(in crate::discovery::engine) published_plan: plan::AttachPlan,
    pub(in crate::discovery::engine) discovery: render::DiscoveryEvidence,
}
/// One pre-release attachment, activated by the owned executable's post-exec
/// identity check. Clean, ordered lifecycle transport identifies its first
/// EXEC; PID/executable identity alone never authorizes skipping a refresh.
#[derive(Clone, Copy)]
pub(in crate::discovery::engine) struct OwnedInitialExec {
    pub(in crate::discovery::engine) view: ProcessViewId,
    pub(in crate::discovery::engine) context: LoaderContextId,
    pub(in crate::discovery::engine) revalidated: bool,
}

pub(in crate::discovery::engine) struct ScanView<'a> {
    pub(in crate::discovery::engine) modules: Vec<&'a ScannedModule>,
    pub(in crate::discovery::engine) agrees: bool,
}
