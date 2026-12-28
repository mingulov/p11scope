//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Per-edge semantic reducer (S1): mechanism/operation context.
//!
//! One [`EdgeSemantics`] per inventory edge turns that edge's completed
//! API calls — from the EXISTING trusted-slot mechanism path, no new
//! capture — into mechanism labels, operation categories, last
//! activity, and evidence provenance. Raw session handles live only in
//! the in-memory maps below; the published projection
//! ([`EdgeProjection`]) carries per-edge aggregates only, never a
//! handle.
//!
//! No divergent computation: descriptors resolve through
//! [`kinds::descriptor`](crate::kinds::descriptor) (the same function
//! the plan path uses), operation categories through
//! [`semantics::operation_name`](crate::semantics::operation_name) /
//! [`semantics::direct_name`](crate::semantics::direct_name), cancel
//! flags through
//! [`semantics::cancel_operation_mask`](crate::semantics::cancel_operation_mask),
//! and every transition/lifecycle rule below mirrors the capture-wide
//! reducer (`semantics::State`) — including its conservative corners
//! (cancel-on-`OPERATION_CANCEL_FAILED`, login clearing the slot's
//! operations, pending surviving close). Where S1 deliberately differs
//! (per-edge bounds refuse instead of capture-wide admit, async ids
//! need no cross-process tombstone inside one edge), the code says so.
//!
//! Keying: state is per edge — (caller incarnation, module instance)
//! — and, inside the edge, per raw session handle plus operation bit.
//! An `Init` on session A plus an `Update` on session B never joins;
//! identical numeric handles on different edges, or on successive
//! incarnations of one pid, live in different maps and cannot merge.
//! Fork-inherited sessions read as unknown-origin on the child's edge
//! (no cross-edge copying — that is S2 scope), never as invented
//! operations.
//!
//! Deliberate differences from the capture-wide reducer (fix round
//! 1): (F2) async records bind to their ORIGINATING operation
//! lifetime — the capture-wide `complete_pending` replays against
//! current bindings, so a completion can finish an unrelated
//! replacement operation; here a completion whose affected bits no
//! longer hold the queue-time machine generation orphans instead of
//! joining. (F5) a trusted OK `*Init` with an unreadable mechanism
//! still starts its operation (mechanism unknown) under A1, where the
//! capture-wide reducer drops the binding.

use crate::keymeta::{CompletionEvidence, LengthOutcome};
use crate::semantics::{cancel_operation_mask, direct_cancel_flag};
use crate::semantics_objects::journal::LeafBudget;
use p11scope_ebpf_common::{
    FUNCTION_NONE, SESSION_NONE, SlotSemantics, USER_TYPE_NONE, capture, direct, lifecycle,
    semantic_flags, transition,
};
use pkcs11_types::CkRv;
use std::collections::{BTreeMap, BTreeSet};

#[path = "semantics_edge/resources.rs"]
pub(crate) mod resources;
use resources::{ResourceLease, ScratchLease, SemanticResourcePool, SemanticResourceRefusal};

mod accounting;
mod async_ops;
mod cursors;
mod earlier_run;
mod invalidation;
mod lifecycle_ops;
mod machines;
mod observe;
mod pending_admission;
mod retire;
mod work;
pub(crate) use cursors::*;
pub(crate) use work::*;

struct PreparedResourceTransition {
    reservation: ResourceLease,
    _scratch: ScratchLease,
}

/// Per-edge bounds. New keys past a bound are REFUSED (counted in
/// [`EdgeProjection::dropped`] and the registry's `semantic_refused`),
/// never evicting retained facts — the inventory rule that refusal
/// never erases retained evidence. Pending/detached async records are
/// the one exception: like the capture-wide reducer they evict oldest
/// past the bound, counted in `async_evictions`.
pub(crate) const MAX_EDGE_SESSIONS: usize = 1024;
pub(crate) const MAX_EDGE_MECHANISMS: usize = 256;
// One active op machine per occupant plus headroom: the room's
// 4,096 begins plus held associations exceed 4,096 occupants
// (raised 2,048 to 8,192 with MAX_UNSETTLED_STAGED, keeping the
// 2x ratio).
pub(crate) const MAX_EDGE_ACTIVE_OPS: usize = 8192;
pub(crate) const MAX_EDGE_PENDING: usize = 256;
pub(crate) const MAX_EDGE_PROVENANCE_FUNCTIONS: usize = 64;
pub(crate) const MAX_EDGE_PROVENANCE_RETURNS: usize = 32;

/// One completed API call's semantic facts, as the feed boundary
/// observed them. Every field below already exists in the trusted
/// capture path (`Event` + the producing slot's effective semantics);
/// the boundary copies, never invents.
#[derive(Clone)]
pub(crate) struct SemanticCall {
    /// Verbatim function name — provenance and the
    /// [`kinds::descriptor`](crate::kinds::descriptor) lookup key.
    pub function: String,
    /// Verbatim return code.
    pub rv: u64,
    /// Raw session handle (`SESSION_NONE` when the call names none).
    /// Internal only: never serialized.
    pub session: u64,
    /// Verbatim mechanism id (meaningful per `capture` bits).
    pub mechanism: u64,
    /// Mechanism + output capture bits (`capture::*` vocabulary).
    pub capture: u32,
    /// PKCS#11 slot id (async-id namespace dimension).
    pub slot_id: u64,
    /// Async target function id (`FUNCTION_NONE` when none).
    pub target_function: u32,
    /// Async id value (for `C_AsyncGetID` / `C_AsyncJoin`).
    pub async_value: u64,
    /// `C_SessionCancel` flags (0 otherwise).
    pub flags: u64,
    /// Login user type (`USER_TYPE_NONE` when none): a context-specific
    /// login must not clear the slot's operations.
    pub user_type: u32,
    /// The producing module is semantically authoritative.
    pub authorized: bool,
    /// The producing descriptor is unambiguous (not aliased/ambiguous).
    pub unambiguous: bool,
    /// The effective slot semantics were forced `COUNT_ONLY`.
    pub count_only: bool,
    /// The call attributes to exactly one module instance. The
    /// registry clears this on same-file double-loaded edges (F7b),
    /// where two instances share every file identity and no call can
    /// name its instance.
    pub attributable: bool,
    /// Observation time (the edge's clock, nanoseconds): the return.
    pub ts_ns: u64,
    /// How long the call lasted.
    pub duration_ns: u64,
}

impl std::fmt::Debug for SemanticCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SemanticCall(<private facts>)")
    }
}

impl Default for SemanticCall {
    fn default() -> Self {
        Self {
            function: String::new(),
            rv: CkRv::OK.0,
            session: SESSION_NONE,
            mechanism: 0,
            capture: capture::MECHANISM_NONE | capture::OUTPUT_NONE,
            slot_id: 0,
            target_function: FUNCTION_NONE,
            async_value: 0,
            flags: 0,
            user_type: USER_TYPE_NONE,
            authorized: true,
            unambiguous: true,
            count_only: false,
            attributable: true,
            ts_ns: 0,
            duration_ns: 0,
        }
    }
}

impl SemanticCall {
    /// The mechanism capture on this call (`capture::MECHANISM_*`).
    fn mechanism_capture(&self) -> u32 {
        self.capture & capture::MECHANISM_MASK
    }

    /// The session that this `C_OpenSession` opened.
    fn opened_session(&self) -> OpenSession {
        OpenSession {
            slot: self.slot_id,
            opened: crate::library_run::Opened {
                began: self.began_ns(),
                returned: self.ts_ns,
            },
        }
    }

    fn began_ns(&self) -> u64 {
        self.ts_ns.saturating_sub(self.duration_ns)
    }
}

/// One tracked operation's live state: initialized by an `*Init` OK,
/// in progress once an `*Update`/`*Final`/multipart call advanced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum OpState {
    Initialized,
    InProgress,
}

impl OpState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Initialized => "initialized",
            Self::InProgress => "in_progress",
        }
    }
}

#[derive(Debug, Clone)]
struct OpMachine {
    /// The bound mechanism id, or `None` when a trusted OK `*Init`
    /// carried no usable mechanism (F5): the operation is tracked —
    /// category and initialized state are established by the OK
    /// return — but no mechanism is ever attributed or named.
    mechanism: Option<u64>,
    state: OpState,
    /// Edge-wide unique lifetime id from [`EdgeSemantics::machine_seq`]:
    /// no two machines — live or dead — share one, so an async
    /// record's captured generation identifies its originating
    /// machine exactly, across sessions (F2). Checked allocation:
    /// exhaustion refuses the new identity instead of wrapping.
    generation: u64,
    /// At most one fixed key receipt for the `Init` that started
    /// this machine (H9): bound positionally at replay, fixed for
    /// the machine's life, `None` for S1Only or unassociated starts.
    key: Option<KeyReceipt>,
    /// Per-operation corroboration slot (keymeta §5.4): the latest
    /// retained `BUFFER_TOO_SMALL` length on this machine. Query
    /// values never land here (dropped on arrival); failures and
    /// cancellation clear it with the machine.
    corroboration: Option<u64>,
}

/// Reducer-local checked operation identity: the reducer is per exact
/// instance/era, so this ordinal identifies the operation within that
/// incarnation. Minted only by checked allocation at the start/direct
/// mutation sites; never wraps, never recycles, never a raw handle or
/// an output key identity (H9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OperationId(u64);

impl OperationId {
    #[cfg(test)]
    pub(crate) fn ordinal_for_test(self) -> u64 {
        self.0
    }

    #[cfg(test)]
    pub(crate) fn from_ordinal_for_test(value: u64) -> Self {
        Self(value)
    }
}

/// How one tracked operation ended, as reported on
/// [`OperationEffect::Ended`]: the public projection of the private
/// end states below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperationOutcome {
    Completed,
    Cancelled,
    Failed,
    Unknown,
}

/// Identity of the source call one [`OperationEffect`] belongs to. The
/// registry supplies the consumed call's origin to
/// [`EdgeSemantics::observe_with_effects`]; async completions carry
/// their ORIGINAL call's identity (never the receiver's). Presence of
/// an origin is not object authority — only a positional key receipt
/// can bind a key (H9). Redacted `Debug`: raw session handles never
/// render.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EffectOrigin {
    pub function: String,
    pub session: u64,
    pub ts_ns: u64,
}

impl std::fmt::Debug for EffectOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EffectOrigin(<private facts>)")
    }
}

/// The role one positional key receipt plays in its call (H9): the
/// input's meaning, never an inferred label. Assigned by
/// (descriptor action, function, input ordinal); anything outside
/// the classified vocabulary is [`KeyRole::Other`] with explicit
/// evidence, never a guessed role.
// Guarded (N1): values flow through the Joint receipt pipeline once
// installed receipts + an H8 driver exist; unreachable while feeds
// stay S1Only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRole {
    /// A single-input operation key (`*Init`, `C_DigestKey`).
    OperationKey,
    /// `C_WrapKey` input 0: the key that wraps.
    WrappingKey,
    /// `C_WrapKey` input 1: the key being wrapped.
    WrappedKey,
    /// `C_DeriveKey` input 0: the base key.
    BaseKey,
    /// `C_UnwrapKey` input 0: the unwrapping key.
    UnwrappingKey,
    /// `C_EncapsulateKey` input 0: the encapsulation key.
    EncapsulationKey,
    /// `C_DecapsulateKey` input 0: the decapsulation key.
    DecapsulationKey,
    /// Outside the classified vocabulary: counted, never guessed.
    Other,
}

/// One positional key receipt (H9): the model's qualified exact
/// observation for one call input, bound positionally at replay —
/// never callback position, never an inferred label. The key is the
/// opaque exact observation (never a raw handle); metadata is a
/// presence snapshot (never values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyReceipt {
    /// The qualified exact key observation.
    pub key: crate::semantics_objects::ObjectId,
    /// Catalog id of the referencing call.
    pub function: u32,
    /// Input ordinal within the call (minted at the qualified join).
    pub input: u8,
    /// The input's role.
    pub role: KeyRole,
    /// H0 ordinal of the referencing call.
    pub position: u64,
    /// Metadata presence known by (not after) the transition.
    pub metadata: crate::semantics_objects::KeyMetadataFlags,
    /// Established-only combined label snapshot (sizes/curve, never
    /// key material): `None` when unestablished at use.
    pub label: Option<crate::semantics_objects::KeyLabel>,
    /// Established key-type code snapshot (keymeta §4.5 left side):
    /// `Some` when the key type is established non-conflicting at
    /// use, even without a combined label.
    pub key_type: Option<u16>,
    /// Whether the viewed attribution was valid at use (H9 §72: a
    /// label needs valid attribution plus non-conflicting fields).
    pub attribution_valid: bool,
    /// The viewed object's origin is first-observed (its creation
    /// or lookup predates the observed window; late attach).
    pub first_observed: bool,
    /// Set when retirement ends this association before the S1
    /// terminal (H9 §66 `key_join_lost`); never backfilled.
    pub lost: bool,
}

impl From<&SemanticCall> for EffectOrigin {
    fn from(call: &SemanticCall) -> Self {
        Self {
            function: call.function.clone(),
            session: call.session,
            ts_ns: call.ts_ns,
        }
    }
}

impl EffectOrigin {
    /// Allocation-free placeholder (`String::new` never allocates):
    /// consumed only where `S::WANTS_EFFECTS` is false — never read
    /// there, since every emit site is gated — so plain observation
    /// builds no origins.
    fn placeholder() -> Self {
        Self {
            function: String::new(),
            session: SESSION_NONE,
            ts_ns: 0,
        }
    }
}

/// One typed operation transition, emitted at the exact reducer
/// mutation site that changed the counters — never reconstructed from
/// aggregates (H9). `Started` fires at machine start (replacement
/// emits the old `Ended` first); `Ended` at every end site including
/// replacement, retirement, eviction and loss; `DirectCompleted` is
/// the one atomic effect of a successful direct call (start and
/// completion together — a failed direct call emits nothing).
/// `Started` carries the machine's fixed key receipt (`None` for
/// S1Only or unassociated starts); `DirectCompleted` carries the
/// call's positional receipts (at most two); `Ended` joins by id.
/// `internal` names a same-thread nested re-entrant call (seal
/// evidence, fixed at the call that starts the machine or the
/// direct); the reducer routes its receipt-less terminal to the
/// `same_thread_nested` unknown row instead of `unbound`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OperationEffect {
    Started {
        id: OperationId,
        category: &'static str,
        mechanism: Option<u64>,
        key_receipt: Option<KeyReceipt>,
        origin: EffectOrigin,
        internal: bool,
    },
    Ended {
        id: OperationId,
        category: &'static str,
        outcome: OperationOutcome,
        origin: EffectOrigin,
        /// Terminal length evidence for this completion (keymeta §9):
        /// `Some` only on `Completed` terminals of evidence calls.
        length: Option<crate::keymeta::LengthOutcome>,
        /// Retained corroboration from an earlier `BUFFER_TOO_SMALL`
        /// on this operation (§5.4): the reducer compares it against
        /// the terminal and counts mismatches, never conflicts.
        corroboration: Option<u64>,
    },
    DirectCompleted {
        id: OperationId,
        category: &'static str,
        mechanism: Option<u64>,
        key_receipts: Vec<KeyReceipt>,
        origin: EffectOrigin,
        /// Terminal length evidence for this direct call (keymeta
        /// §9): `Some` on evidence calls (directs emit only on OK).
        length: Option<crate::keymeta::LengthOutcome>,
        /// Exact-one fresh result view for result-creating directs
        /// (the unwrap U1 park, §5.4); `None` unless the seal proved
        /// exactly one created view for this call.
        fresh_view: Option<u64>,
        internal: bool,
    },
}

/// Receiver for [`OperationEffect`]s. [`EdgeSemantics::observe`]
/// reduces with [`NoSink`] (zero-cost: every emit site is gated on
/// [`OperationSink::WANTS_EFFECTS` and monomorphized away — plain
/// observation allocates nothing for effects);
/// [`EdgeSemantics::observe_with_effects`] drives a live sink with the
/// same single pass — never a second reducer run.
pub(crate) trait OperationSink {
    /// Whether effects are consumed. `false` eliminates every emit
    /// site at compile time, including its origin construction.
    const WANTS_EFFECTS: bool = true;
    fn emit(&mut self, effect: OperationEffect);
}

/// The effect-free sink: plain observation.
pub(crate) struct NoSink;

impl OperationSink for NoSink {
    const WANTS_EFFECTS: bool = false;
    fn emit(&mut self, _effect: OperationEffect) {}
}

impl OperationSink for Vec<OperationEffect> {
    fn emit(&mut self, effect: OperationEffect) {
        self.push(effect);
    }
}

/// An async record's bind to its originating operation lifetime (F2):
/// one (operation bit, queue-time machine generation) pair per
/// affected bit. A `None` generation means no machine was live at
/// queue time — so a machine found at completion is a REPLACEMENT
/// (mismatch), never a match. Empty for calls with no operation bits
/// (direct, lifecycle-only): nothing to bind, completions apply.
#[derive(Debug, Clone, Default)]
struct CallOrigin {
    bits: Vec<(u16, Option<u64>)>,
}

/// A `CKR_PENDING` call awaiting its `C_AsyncComplete`: the pending
/// call's facts, its originating operation lifetime (F2), plus a
/// sequence for oldest-first eviction.
#[derive(Debug)]
struct PendingCall {
    call: SemanticCall,
    origin: CallOrigin,
    sequence: u64,
    // Payload fields precede the move-only owner: refund after destruction.
    resource: Option<ResourceLease>,
}

/// An issued async id: which session holds it (`None` floats —
/// joinable, a live state, not a dead one) plus the detached call
/// itself and its queue-time operation lifetime (F2, carried over
/// from the pending record — never re-snapshotted, so a completion
/// cannot adopt a machine created after the call was queued).
#[derive(Debug)]
struct AsyncId {
    owner: Option<u64>,
    call: SemanticCall,
    origin: CallOrigin,
    sequence: u64,
    resource: Option<ResourceLease>,
}

/// First-wins PENDING routing (§3.5): preflight reserves exactly the
/// `Fresh` insertion charge; execution orphans the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingRoute {
    /// Unknown function or a session-less OPEN_SESSION: orphans,
    /// grows nothing.
    Unroutable,
    /// A live (session, target) already holds custody: first wins
    /// with counted ambiguity, grows nothing.
    Duplicate,
    /// A new fact will queue.
    Fresh {
        function: u32,
        descriptor: SlotSemantics,
        charge: usize,
    },
}

/// Exactly-one completion eligibility (§3.3): preflight reserves the
/// unique record's replay growth only; execution consumes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompleteEligible {
    /// No record: orphans, grows nothing.
    Zero,
    /// Two or more records: ambiguous, orphans with evidence and
    /// consumes none, grows nothing.
    Many,
    /// The unique pending (session, target) record.
    Pending((u64, u32)),
    /// The unique detached (slot, target, value) record.
    Detached((u64, u32, crate::semantics_objects::AsyncValue)),
}

/// One mechanism id's per-edge aggregates. The id stays verbatim
/// (`u64` — vendor ids survive unchanged); the name resolves at
/// render from the registered table.
#[derive(Debug, Clone, Default)]
pub(crate) struct EdgeMechStat {
    /// API calls attributed to this mechanism (`Init` + operational
    /// calls observed against an active binding).
    pub calls: u64,
    /// Attributed calls with `rv != OK` (`PENDING` excluded: its
    /// outcome is still unknown).
    pub errors: u64,
    /// Operation categories this id was seen initializing, from the
    /// `*Init` function names via the shared category tables.
    pub ops: BTreeSet<&'static str>,
    /// Last attributed call's timestamp.
    pub last_seen_ns: u64,
    /// Functions that established claims on this mechanism.
    pub functions: BTreeSet<String>,
    /// Return codes observed on attributed calls.
    pub returns: BTreeSet<u64>,
    /// True when a provenance set hit its bound and stopped growing.
    pub truncated: bool,
}

/// Small ambiguity evidence, mirroring the capture-wide
/// `SemanticEvidence` names where the semantics match.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct EdgeEvidence {
    pub state_reconciliations: u64,
    pub session_cancel_ambiguities: u64,
    pub session_cancel_unknown_flags: u64,
    pub operation_state_imports: u64,
    pub auth_state_ambiguities: u64,
    pub semantic_capture_failures: u64,
    pub async_duplicates: u64,
    pub async_evictions: u64,
    pub unmatched_closes: u64,
}

impl EdgeEvidence {
    /// Every counter with its name in the JSON and its short name in the
    /// dashboard, in the order the text views list them.
    pub(crate) fn counters(&self) -> [(&'static str, &'static str, u64); 9] {
        [
            (
                "state_reconciliations",
                "reconc",
                self.state_reconciliations,
            ),
            (
                "session_cancel_ambiguities",
                "cancel_amb",
                self.session_cancel_ambiguities,
            ),
            (
                "session_cancel_unknown_flags",
                "cancel_flags",
                self.session_cancel_unknown_flags,
            ),
            (
                "operation_state_imports",
                "op_imports",
                self.operation_state_imports,
            ),
            (
                "auth_state_ambiguities",
                "auth_amb",
                self.auth_state_ambiguities,
            ),
            (
                "semantic_capture_failures",
                "cap_fail",
                self.semantic_capture_failures,
            ),
            ("async_duplicates", "async_dup", self.async_duplicates),
            ("async_evictions", "async_evict", self.async_evictions),
            ("unmatched_closes", "unmatch_close", self.unmatched_closes),
        ]
    }
}

/// A session whose `C_OpenSession` was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OpenSession {
    /// PKCS#11 slot id.
    slot: u64,
    /// In nanoseconds: an older call with this number means an earlier session.
    opened: crate::library_run::Opened,
}

/// The per-edge semantic reducer. Not `Clone`: edges own theirs.
#[derive(Default)]
pub(crate) struct EdgeSemantics {
    /// Open sessions by raw handle. Raw handles are internal keys only
    /// (S2 owns session identity).
    open: BTreeMap<u64, OpenSession>,
    /// Live operation machines: (raw session handle, operation bit).
    active: BTreeMap<(u64, u16), OpMachine>,
    mechs: BTreeMap<u64, EdgeMechStat>,
    /// `(session, function id)` of the pending call → the call.
    pending: BTreeMap<(u64, u32), PendingCall>,
    /// `(slot, function id, async value)` → the issued id. No
    /// cross-process tombstone: the edge holds one caller incarnation
    /// and one module instance, so a second independent claimant
    /// cannot exist inside this map (successive incarnations live on
    /// different edges).
    detached: BTreeMap<(u64, u32, crate::semantics_objects::AsyncValue), AsyncId>,
    sequence: u64,
    /// Next operation-machine generation (F2/H9): every machine and
    /// every direct operation takes a fresh value via checked
    /// allocation, so generations identify lifetimes edge-wide and
    /// never wrap or recycle.
    machine_seq: u64,
    /// Authorized calls with effective semantic content (every `*Init`,
    /// operational, direct, lifecycle, cancel, and async call that
    /// passed the downgrade gates — NOT a synonym for operations).
    calls: u64,
    /// Operations started (`*Init` OK bindings plus completed-direct
    /// calls, which start and finish in one call).
    started: u64,
    completed: u64,
    cancelled: u64,
    failed: u64,
    /// Ended-unknown: loss-invalidated, retired, or reconciled-away.
    unknown: u64,
    /// Calls/completions the reducer could not attribute to a tracked
    /// operation (unknown-origin evidence — never invented joins).
    orphans: u64,
    /// New keys refused past the per-edge bounds.
    dropped: u64,
    last_seen_ns: u64,
    /// Tells a call of this run of the library from one of a run before.
    run: crate::library_run::LibraryRun,
    evidence: EdgeEvidence,
    /// Downgrade memory for the unknown-reason derivation: counts of
    /// calls that carried no usable semantic content, by cause.
    unauthorized_calls: u64,
    ambiguous_calls: u64,
    count_only_calls: u64,
    unattributable_calls: u64,
    /// Same-file double-load detection latch (F7c): set when scan
    /// evidence proves this edge's object loaded twice, cleared when
    /// a later mapping note shows one load again. While set, the
    /// label reads unknown even though the historical counters
    /// stand — no retained claim can name its instance. Unlike the
    /// downgrade memory above (which never clears), this mirrors
    /// the CURRENT detection verdict.
    double_load_detected: bool,
    /// Any fully-authorized call with effective semantic content.
    seen_claim_capable: bool,
    resource_transition: Option<PreparedResourceTransition>,
    // Drop order is declaration order. Keep the base/history owner after
    // every container, so a different reducer cannot spend an early refund.
    resource_owner: Option<ResourceLease>,
    /// Test-only unified budgeted-read counter: every edge-map lookup
    /// on a budgeted path (retire scan visits, decision lookups, peek
    /// classifications, pending admission/eviction visits). Incremented
    /// at the actual read site so per-poll `reads <= spent` assertions
    /// observe real reads, never the debit. Unbudgeted (live S1) paths
    /// bump it too; tests reset around the measured region.
    #[cfg(test)]
    test_edge_reads: std::cell::Cell<usize>,
}

impl Drop for EdgeSemantics {
    fn drop(&mut self) {
        // Pop owned async facts only after BTreeMap has finished removal and
        // rebalancing. BTreeMap::clear drops values while destroying nodes;
        // a value-local lease must not refund against that unfinished drop.
        self.invalidate();
        self.mechs.clear();
    }
}

impl std::fmt::Debug for EdgeSemantics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EdgeSemantics")
            .field("open_bindings", &self.open.len())
            .field("active_machines", &self.active.len())
            .field("pending_calls", &self.pending.len())
            .field("detached_calls", &self.detached.len())
            .field("mechanisms", &self.mechs.len())
            .field("calls", &self.calls)
            .field("started", &self.started)
            .field("completed", &self.completed)
            .field("unknown", &self.unknown)
            .finish_non_exhaustive()
    }
}

/// Counts of owned S1 state. B-tree nodes have no public capacity accessor;
/// their actual allocation costs are measured by the isolated host probe.
/// These counts contain no handles, function names, or return-code values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct S1Occupancy {
    pub open_bindings: usize,
    pub active_machines: usize,
    pub pending_calls: usize,
    pub detached_calls: usize,
    pub mechanisms: usize,
    pub operation_categories: usize,
    pub provenance_functions: usize,
    pub provenance_function_bytes: usize,
    pub provenance_function_capacity_bytes: usize,
    pub provenance_returns: usize,
    pub async_function_bytes: usize,
    pub async_function_capacity_bytes: usize,
    pub origin_vectors: usize,
    pub origin_elements: usize,
    pub origin_capacity_elements: usize,
}

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
#[path = "semantics_edge/resource_tests.rs"]
pub(crate) mod resource_tests;

#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
#[path = "semantics_edge/budget_tests.rs"]
mod budget_tests;

/// Published per-edge semantic labels. `observed` iff the edge holds
/// at least one mechanism or operation claim AND no double-load
/// detection stands; otherwise the reason no claim exists — or the
/// reason retained claims cannot name their instance (B3/F7c:
/// unsupported, ambiguous, or unattributable semantics render
/// `unknown`, never invented).
pub(crate) const SEMANTIC_OBSERVED: &str = "observed";
pub(crate) const SEMANTIC_UNKNOWN_UNAUTHORIZED: &str = "unknown (unauthoritative module)";
pub(crate) const SEMANTIC_UNKNOWN_AMBIGUOUS: &str = "unknown (ambiguous descriptor)";
pub(crate) const SEMANTIC_UNKNOWN_COUNT_ONLY: &str = "unknown (count-only slot)";
pub(crate) const SEMANTIC_UNKNOWN_NO_EVIDENCE: &str = "unknown (no operation evidence)";
pub(crate) const SEMANTIC_UNKNOWN_DOUBLE_LOAD: &str = "unknown (same-file double-load)";
/// The edge has no summary of its own, but its instances below it do.
pub(crate) const SEMANTIC_WITHHELD_WITH_CLAIMED_CHILDREN: &str =
    "unknown (per-edge summary withheld; see semantic children)";

/// Every label an edge's `semantics` field can carry. Whoever writes a
/// new one adds it here; `inventory diff` reads this list.
pub(crate) const EDGE_SEMANTIC_LABELS: &[&str] = &[
    SEMANTIC_OBSERVED,
    crate::discovery::caller_registry::SEMANTIC_UNKNOWN,
    SEMANTIC_UNKNOWN_UNAUTHORIZED,
    SEMANTIC_UNKNOWN_AMBIGUOUS,
    SEMANTIC_UNKNOWN_COUNT_ONLY,
    SEMANTIC_UNKNOWN_NO_EVIDENCE,
    SEMANTIC_UNKNOWN_DOUBLE_LOAD,
    SEMANTIC_WITHHELD_WITH_CLAIMED_CHILDREN,
];

/// How one tracked operation ended, under the name the machine uses.
/// Completed ⟺ ended by an `OK` return; cancelled ⟺ ended by
/// cancel/replacement/scope end; failed ⟺ ended by an error return; unknown ⟺
/// invalidated by loss, retirement, or a contradicted model — never silently
/// completed, never silently dropped.
use self::OperationOutcome as EndState;

/// Published projection: aggregates only. No accessor returns a raw
/// session handle, a pending call, or an async id value.
impl EdgeSemantics {
    /// Whether the edge holds any mechanism or operation claim.
    pub(crate) fn has_claims(&self) -> bool {
        !self.mechs.is_empty() || self.started > 0
    }

    /// The edge's semantic label: `observed`, or the reason no claim
    /// exists — or the reason retained claims are unattributable.
    /// Total: a materialized edge either holds claims, has seen an
    /// authorized content call, or has counted a downgrade. The
    /// double-load latch dominates history (F7c): from detection
    /// on, the label reads unknown even though the historical
    /// counters stand — no retained claim can name its instance.
    pub(crate) fn label(&self) -> &'static str {
        if self.double_load_detected {
            return SEMANTIC_UNKNOWN_DOUBLE_LOAD;
        }
        if self.has_claims() {
            return SEMANTIC_OBSERVED;
        }
        // The edge-level attribution failure names the label before
        // any call-level cause (mirrors the gate order above).
        if self.unattributable_calls > 0 {
            return SEMANTIC_UNKNOWN_DOUBLE_LOAD;
        }
        if self.seen_claim_capable {
            return SEMANTIC_UNKNOWN_NO_EVIDENCE;
        }
        if self.unauthorized_calls > 0 {
            return SEMANTIC_UNKNOWN_UNAUTHORIZED;
        }
        if self.ambiguous_calls > 0 {
            return SEMANTIC_UNKNOWN_AMBIGUOUS;
        }
        SEMANTIC_UNKNOWN_COUNT_ONLY
    }

    /// Any operation machine live right now (initialized or
    /// in-progress): the dashboard's genuine operation state (B4) and
    /// one leg of the "right now" trichotomy (B3).
    pub(crate) fn has_live_operations(&self) -> bool {
        !self.active.is_empty()
    }

    pub(crate) fn mechanisms(&self) -> &BTreeMap<u64, EdgeMechStat> {
        &self.mechs
    }

    /// Live machines aggregated by (category, state) with counts,
    /// sorted. Raw sessions never leave the map.
    pub(crate) fn active_summary(&self) -> Vec<(String, OpState, u64)> {
        let mut summary: BTreeMap<(String, OpState), u64> = BTreeMap::new();
        for ((_, bit), machine) in &self.active {
            let category = crate::semantics::operation_name(*bit)
                .map(str::to_string)
                .unwrap_or_else(|| format!("operation#{bit}"));
            *summary.entry((category, machine.state)).or_default() += 1;
        }
        summary
            .into_iter()
            .map(|((category, state), count)| (category, state, count))
            .collect()
    }

    pub(crate) fn calls(&self) -> u64 {
        self.calls
    }
    pub(crate) fn started(&self) -> u64 {
        self.started
    }
    pub(crate) fn completed(&self) -> u64 {
        self.completed
    }
    pub(crate) fn cancelled(&self) -> u64 {
        self.cancelled
    }
    pub(crate) fn failed(&self) -> u64 {
        self.failed
    }
    pub(crate) fn unknown(&self) -> u64 {
        self.unknown
    }
    pub(crate) fn orphans(&self) -> u64 {
        self.orphans
    }
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped
    }
    pub(crate) fn last_seen_ns(&self) -> u64 {
        self.last_seen_ns
    }
    pub(crate) fn evidence(&self) -> EdgeEvidence {
        self.evidence
    }
}

/// `CKR_*` name for a return code, via the `pkcs11-types` display
/// vocabulary (`"CKR_OK (0x00000000)"` → `"CKR_OK"`). `None` for
/// unregistered codes — verbatim only, never guessed.
pub(crate) fn rv_name(rv: u64) -> Option<String> {
    let rendered = format!("{}", CkRv(rv));
    let name = rendered.split(" (").next().unwrap_or("CKR_UNKNOWN");
    (name != "CKR_UNKNOWN").then(|| name.to_string())
}

/// What every text view shows for a return code: its name, else the
/// number, so that two codes without a name stay two different texts.
pub(crate) fn rv_label(rv: u64) -> String {
    rv_name(rv).unwrap_or_else(|| format!("0x{rv:x}"))
}

#[cfg(test)]
mod tests;
