//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_edge.rs

use super::*;

/// Resumable budgeted invalidation cursor: drains active machines
/// one per leaf, then pending/detached payloads and open bindings.
/// Held by the disposal across credits; the edge maps themselves
/// retain the remaining entries (pop reduces, no snapshot).
pub(crate) struct EdgeInvalidationCursor {
    pub(super) phase: EdgeInvalidationPhase,
    pub(super) origin: EffectOrigin,
    pub(super) end: EndState,
    pub(super) count_reconciliations: bool,
    pub(super) changed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EdgeInvalidationPhase {
    Active,
    Pending,
    Detached,
    Open,
    Done,
}

/// Budgeted retire scope for one staged lifecycle call during
/// disposal (All retires use [`EdgeInvalidationCursor`] with
/// `end_unknown=false`; these cover the subset scopes). Mirrors the
/// synchronous `retire_session` / `end_session_machines` /
/// `clear_selected` / CLOSE_ALL / LOGIN conditions; the peek
/// [`EdgeSemantics::would_retire_scope`] shares the pure condition
/// helpers so the two cannot drift.
/// Post-retire action for one session scope (mirrors the
/// synchronous arms' evidence counts and open inserts; counts are
/// O(1) integer increments, free; the OPEN insert charges 1 leaf).
#[derive(Debug, Clone, Copy)]
pub(crate) enum SessionPost {
    /// CLOSE_SESSION OK: count unmatched_closes when no open existed.
    Close,
    /// SESSION_CLOSED/HANDLE_INVALID reconcile: count
    /// state_reconciliations when anything retired.
    Reconcile,
    /// OPEN_SESSION OK reuse: insert the new open with
    /// headroom counting (dropped when full).
    Open { opened: OpenSession },
}

#[derive(Debug, Clone)]
pub(crate) enum EdgeRetireScope {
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
    /// machines, pendings and async ids: a late end of the run before.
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
pub(crate) struct EdgeRetireCursor {
    pub(super) scope: EdgeRetireScope,
    pub(super) origin: EffectOrigin,
    pub(super) phase: EdgeRetirePhase,
    pub(super) active_done_upto: Option<(u64, u16)>,
    pub(super) pending_done_upto: Option<(u64, u32)>,
    pub(super) detached_done_upto: Option<(u64, u32, crate::semantics_objects::AsyncValue)>,
    pub(super) open_done_upto: Option<u64>,
    /// Slot CLOSE_ALL second Active pass (unproven Unknown after owned
    /// Cancelled, matching synchronous grouped order): false during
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
    /// Whether Selected unknown-flags counting ran (first poll).
    pub(super) selected_counted: bool,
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

/// Resumable budgeted pending admission for one staged PENDING head:
/// routes, captures the origin, inserts, then evicts oldest-first past
/// [`MAX_EDGE_PENDING`] — every map lookup charged before it reads
/// through the shared gate, one leaf per visit, with the charged
/// visit and the eviction best retained across yields. Matches
/// synchronous queueing + oldest eviction exactly (same inserts, same
/// evicted record, same Unknown terminals, same counts and evidence).
pub(crate) struct PendingAdmissionCursor {
    /// Retained head facts (the head stays staged until the admission
    /// commits, so the cursor clones what it needs up front).
    /// Eviction terminals name the evicted call (like sync), never
    /// this head, so no head origin is retained.
    pub(super) call: SemanticCall,
    pub(super) phase: PendingAdmissionPhase,
    /// Retained routing (charged lookup).
    pub(super) route: Option<PendingRoute>,
    /// Operation bits to capture, in `operation_bits` order.
    pub(super) bits: Vec<u16>,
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
    /// Best (oldest) record so far. Pending wins ties (matches the
    /// synchronous comparison).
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

/// Pure peek result for one staged head (see
/// [`EdgeSemantics::would_retire_scope`]).
#[derive(Debug, Clone)]
pub(crate) enum RetirePeek {
    /// Zero-leaf observe (downgrade-gate failure, unsealed/COUNT_ONLY):
    /// caller pops for 1 unit and runs observe synchronously with no
    /// pre-charge (0 reads). Lifecycle guard misses are Bounded
    /// (their synchronous observe may read); PENDING queues are
    /// Pending (their admission + eviction scan is budgeted).
    NoOp,
    /// Budgeted pending admission + oldest-first eviction (caller uses
    /// [`Self::start_pending_admission`] and pops without a second
    /// observe once the cursor completes).
    Pending,
    /// Bounded observe (Init/Update/Direct/Async, 2-machine
    /// OPERATION_NOT_INITIALIZED, lifecycle guard miss):
    /// caller reserve-checks HEAD_WORST and runs atomically.
    Bounded,
    /// Whole-scope retire (caller uses budgeted invalidation):
    /// `count_reconciliations` mirrors sync (true for
    /// CRYPTOKI_NOT_INITIALIZED reconcile, false for FINALIZE and
    /// loss finalization).
    All { count_reconciliations: bool },
    /// Subset retire (caller uses budgeted retire cursor).
    Subset(EdgeRetireScope),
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
