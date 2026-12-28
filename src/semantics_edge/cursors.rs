//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::resources::ResourceLease;
use super::work::EndOfAll;
use super::{CallOrigin, EffectOrigin, EndState, OpenSession, PendingRoute, SemanticCall};

/// Resumable budgeted invalidation cursor: drains active machines
/// one per leaf, then pending/detached payloads and open bindings.
/// Held by the disposal across credits; the edge maps themselves
/// retain the remaining entries (pop reduces, no snapshot).
pub(super) struct EdgeInvalidationCursor {
    pub(super) phase: EdgeInvalidationPhase,
    pub(super) origin: EffectOrigin,
    pub(super) why: EndOfAll,
    pub(super) changed: bool,
}

impl EdgeInvalidationCursor {
    pub(super) fn new(why: EndOfAll, origin: EffectOrigin) -> Self {
        Self {
            phase: EdgeInvalidationPhase::Active,
            origin,
            why,
            changed: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EdgeInvalidationPhase {
    Active,
    Pending,
    Detached,
    Open,
    Done,
}

/// What follows the end of one session: a count (free) or the row of the new
/// session (1 leaf).
#[derive(Debug, Clone, Copy)]
pub(super) enum SessionPost {
    /// CLOSE_SESSION OK: count unmatched_closes when no open existed.
    Close,
    /// SESSION_CLOSED/HANDLE_INVALID reconcile: count
    /// state_reconciliations when anything retired.
    Reconcile,
    /// OPEN_SESSION OK reuse: insert the new open with
    /// headroom counting (dropped when full).
    Open { opened: OpenSession },
}

/// The sessions and operations that one call ends, when it does not end all
/// ([`EndOfAll`]).
#[derive(Debug, Clone)]
pub(super) enum EdgeRetireScope {
    /// One session: forget its open, end its machines as `end_unknown`
    /// (false=Cancelled), drop its pendings, float its async ids,
    /// then apply `post`. Covers CLOSE_SESSION OK (`Close`),
    /// SESSION_CLOSED/HANDLE_INVALID (`Reconcile`), OPEN_SESSION
    /// handle reuse (`Open`, Unknown).
    Session {
        session: u64,
        end_unknown: bool,
        post: SessionPost,
    },
    /// One session's machines only (no open/pending/async): covers
    /// SET_OPERATION_STATE OK (counts operation_state_imports after).
    SessionMachines { session: u64, end_unknown: bool },
    /// Sessions on one slot: end owned machines as Cancelled, drop
    /// owned pendings, float owned async, forget owned opens. When
    /// `close_all` also ends unproven sessions (active/pending with
    /// no open) as Unknown (CLOSE_ALL_SESSIONS OK); otherwise owned
    /// only (LOGIN/LOGOUT OK/PIN_LOCKED). Sessions opened at or after
    /// `reach` are not meant.
    Slot {
        slot: u64,
        close_all: bool,
        reach: u64,
    },
    /// Sessions on every slot that were opened before `reach`, with their
    /// machines, pendings and async ids: the end of the run before returns
    /// only now, after the next start. Of a session whose `C_OpenSession` was
    /// not seen nobody knows which run it belongs to, so it stays. The async
    /// ids go: a later run may give out the same ones.
    EarlierRun { reach: u64 },
    /// Selected machines/pendings/async on one session by cancel
    /// flags (SESSION_CANCEL OK / OPERATION_CANCEL_FAILED ambiguity
    /// when `ambiguous`).
    Selected {
        session: u64,
        flags: u64,
        ambiguous: bool,
    },
}

impl EdgeRetireScope {
    /// Whether the scope is found by the rows of the open sessions.
    pub(super) fn reads_open(&self) -> bool {
        matches!(self, Self::Slot { .. } | Self::EarlierRun { .. })
    }

    /// Whether such a scope covers the session with this row.
    pub(super) fn covers(&self, open: &OpenSession) -> bool {
        match self {
            Self::Slot { slot, reach, .. } => open.slot == *slot && open.opened.began < *reach,
            Self::EarlierRun { reach } => open.opened.began < *reach,
            _ => false,
        }
    }
}

/// Resumable budgeted retire cursor for one staged head's subset
/// scope: scans active/pending/detached/open incrementally with
/// `done_upto` positions (no snapshot allocation), one leaf per
/// visited entry (plus one per emitted terminal for matching
/// machines, via `try_charge_n(2)` atomically so visit+terminal never
/// split across credits). Association releases for emitted terminals
/// queue in the caller's assoc queue (same shared budget). Preserves
/// terminal reasons (Cancelled for owned/selected, Unknown for
/// unproven) and effect order (map order per phase).
pub(super) struct EdgeRetireCursor {
    pub(super) scope: EdgeRetireScope,
    pub(super) origin: EffectOrigin,
    pub(super) phase: EdgeRetirePhase,
    pub(super) active_done_upto: Option<(u64, u16)>,
    pub(super) pending_done_upto: Option<(u64, u32)>,
    pub(super) detached_done_upto: Option<(u64, u32, crate::semantics_objects::AsyncValue)>,
    pub(super) open_done_upto: Option<u64>,
    /// Slot CLOSE_ALL second Active pass (unproven Unknown after owned
    /// Cancelled): false during
    /// the owned pass, true during the unproven pass.
    pub(super) slot_unproven_pass: bool,
    /// Whether any state retired (open/machine/pending/async): drives
    /// reconcile/auth post counts. Set as phases drain.
    pub(super) changed: bool,
    /// Whether the session's open existed before the forget (Session
    /// Close/Reconcile posts): set during the Open forget.
    pub(super) session_had_open: Option<bool>,
    /// Pending OPEN insert after the forget (Session
    /// Open post): set after forget completes, cleared after insert.
    pub(super) open_insert_pending: Option<(u64, OpenSession)>,
    /// Retained active visit (charged next lookup + decision): held
    /// across yields so a refused terminal charge never re-reads.
    pub(super) pending_active: Option<ActiveVisit>,
    /// Retained pending visit: key + decision (`None` while the
    /// decision read is still owed).
    pub(super) pending_pending: Option<((u64, u32), Option<bool>)>,
    /// Retained detached visit (charged next lookup + staged value /
    /// open decision).
    pub(super) pending_detached: Option<DetachedVisit>,
    /// Retained slot-open visit (session + its row): held across
    /// yields so a refused removal charge never re-reads or skips
    /// the unbind.
    pub(super) pending_open: Option<(u64, OpenSession)>,
}

impl EdgeRetireCursor {
    pub(super) fn new(scope: EdgeRetireScope, origin: EffectOrigin) -> Self {
        Self {
            scope,
            origin,
            phase: EdgeRetirePhase::Active,
            active_done_upto: None,
            pending_done_upto: None,
            detached_done_upto: None,
            open_done_upto: None,
            slot_unproven_pass: false,
            changed: false,
            session_had_open: None,
            open_insert_pending: None,
            pending_active: None,
            pending_pending: None,
            pending_detached: None,
            pending_open: None,
        }
    }
}

/// One scanned active machine with its end/skip decision (`None`
/// while a Slot decision read is still owed).
#[derive(Debug, Clone, Copy)]
pub(super) struct ActiveVisit {
    pub(super) next: (u64, u16),
    pub(super) decision: Option<RetireActiveDecision>,
}

/// One scanned detached id with its staged decision.
#[derive(Debug, Clone, Copy)]
pub(super) struct DetachedVisit {
    pub(super) next: (u64, u32, crate::semantics_objects::AsyncValue),
    pub(super) stage: DetachedVisitStage,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum DetachedVisitStage {
    /// Value unread: charge, read, resolve or retain the owner.
    NeedValue,
    /// Owned id under a Slot scope: charge, read the owner's open.
    NeedOpen { owner: u64 },
    /// Resolved: float, drop, or keep.
    Ready { action: RetireDetachedAction },
}

/// Preliminary detached decision from a retained value read.
pub(super) enum DetachedPreliminaryAction {
    Done(RetireDetachedAction),
    NeedOpen { owner: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EdgeRetirePhase {
    Active,
    Pending,
    Detached,
    Open,
    Done,
}

/// Resumable budgeted pending admission for one PENDING call:
/// routes, captures the origin, inserts, then evicts oldest-first past
/// [`MAX_EDGE_PENDING`] — every map lookup charged before it reads
/// through the shared gate, one leaf per visit, with the charged
/// visit and the eviction best retained across yields.
pub(super) struct PendingAdmissionCursor {
    /// The call, until it is inserted. Eviction terminals name the evicted
    /// call, never this one, so its origin is not kept.
    pub(super) call: SemanticCall,
    pub(super) phase: PendingAdmissionPhase,
    /// Retained routing (charged lookup).
    pub(super) route: Option<PendingRoute>,
    /// Retained origin bits captured so far.
    pub(super) capture: Vec<(u16, Option<u64>)>,
    /// Pending-scan position (BTree key order) and remaining count
    /// (snapshotted at insert: nothing mutates the maps mid-scan, so
    /// no terminal lookup is needed).
    pub(super) scan_pending_upto: Option<(u64, u32)>,
    pub(super) scan_pending_left: usize,
    /// Detached-scan position and remaining count.
    pub(super) scan_detached_upto: Option<(u64, u32, crate::semantics_objects::AsyncValue)>,
    pub(super) scan_detached_left: usize,
    /// Best (oldest) record so far. Pending wins ties.
    pub(super) best: Option<PendingAdmissionBest>,
    /// Retained evicted record for the Unknown-end walk.
    pub(super) evicted: Option<EvictedRecord>,
    /// Evicted-origin bits ended so far.
    pub(super) evict_done: usize,
    /// Retained liveness decision (session, bit) whose visit +
    /// terminal still needs its atomic 2-unit credit: set when the
    /// liveness read succeeds but the terminal charge refuses, so the
    /// resume never re-reads the charged visit.
    pub(super) evict_end_pending: Option<(u64, u16)>,
}

impl PendingAdmissionCursor {
    pub(super) fn new(call: SemanticCall) -> Self {
        Self {
            call,
            phase: PendingAdmissionPhase::Route,
            route: None,
            capture: Vec::new(),
            scan_pending_upto: None,
            scan_pending_left: 0,
            scan_detached_upto: None,
            scan_detached_left: 0,
            best: None,
            evicted: None,
            evict_done: 0,
            evict_end_pending: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingAdmissionPhase {
    Route,
    Capture,
    Insert,
    EvictScan,
    EvictEnd,
    Done,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum PendingAdmissionBest {
    Pending {
        key: (u64, u32),
        sequence: u64,
    },
    Detached {
        key: (u64, u32, crate::semantics_objects::AsyncValue),
        sequence: u64,
    },
}

impl PendingAdmissionBest {
    pub(super) fn sequence(self) -> u64 {
        match self {
            Self::Pending { sequence, .. } | Self::Detached { sequence, .. } => sequence,
        }
    }
}

pub(super) struct EvictedRecord {
    pub(super) session: u64,
    pub(super) origin: CallOrigin,
    pub(super) effect_origin: EffectOrigin,
    pub(super) resource: Option<ResourceLease>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetireActiveDecision {
    Skip,
    End(EndState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RetireDetachedAction {
    Keep,
    Float,
    Drop,
}
