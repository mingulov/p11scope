//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

// ---------------------------------------------------------------------------
// Frozen effect-neutral S1 vocabulary
// ---------------------------------------------------------------------------

/// The exact finite effect-neutral S1 operation vocabulary, in plan order.
/// Neutral calls participate in BEGIN/END, overlap, loss and replay ordering
/// and carry existing S1 facts; they mint no object references, results or
/// new selector-read authority. Existing object descriptors retain precedence
/// for key-bearing Init, DigestKey and direct object calls; async controls,
/// token initialization, KEM and authenticated-wrap neighbors do not become
/// neutral by analogy. A later catalog addition requires an explicit
/// classification amendment here, never a prefix match.
pub(crate) const NEUTRAL_S1_FUNCTIONS: [&str; 41] = [
    "C_DigestInit",
    "C_Encrypt",
    "C_Decrypt",
    "C_Digest",
    "C_Sign",
    "C_SignRecover",
    "C_Verify",
    "C_VerifyRecover",
    "C_EncryptUpdate",
    "C_DecryptUpdate",
    "C_DigestUpdate",
    "C_SignUpdate",
    "C_VerifyUpdate",
    "C_EncryptFinal",
    "C_DecryptFinal",
    "C_DigestFinal",
    "C_SignFinal",
    "C_VerifyFinal",
    "C_DigestEncryptUpdate",
    "C_DecryptDigestUpdate",
    "C_SignEncryptUpdate",
    "C_DecryptVerifyUpdate",
    "C_EncryptMessage",
    "C_EncryptMessageBegin",
    "C_EncryptMessageNext",
    "C_DecryptMessage",
    "C_DecryptMessageBegin",
    "C_DecryptMessageNext",
    "C_SignMessage",
    "C_SignMessageBegin",
    "C_SignMessageNext",
    "C_VerifyMessage",
    "C_VerifyMessageBegin",
    "C_VerifyMessageNext",
    "C_MessageEncryptFinal",
    "C_MessageDecryptFinal",
    "C_MessageSignFinal",
    "C_MessageVerifyFinal",
    "C_VerifySignature",
    "C_VerifySignatureUpdate",
    "C_VerifySignatureFinal",
];

/// Whether a canonical function ordinal names an effect-neutral S1
/// operation: exact catalog-name membership, never a prefix or operation
/// bit. Unknown ordinals are not neutral.
pub(crate) fn is_neutral_function(function: u32) -> bool {
    let Some(name) = pkcs11_module::function_name(usize::try_from(function).unwrap_or(usize::MAX))
    else {
        return false;
    };
    NEUTRAL_S1_FUNCTIONS.contains(&name)
}

/// Pure-read object calls whose abandonment disposes per-call:
/// C_GetAttributeValue (attribute query), C_GetObjectSize (size
/// query) and C_WrapKey (two-key read emitting bytes). Each reads
/// bindings without creating, destroying, converting, rebinding,
/// establishing or feeding session operation state. Exact
/// catalog-name membership, never action-derived: sibling Access
/// calls (key-bearing Inits, DigestKey) and OperationImport
/// (SetOperationState) mutate operation state and keep dooming.
pub(crate) const DISPOSABLE_ABANDONMENT_READS: [&str; 3] =
    ["C_GetAttributeValue", "C_GetObjectSize", "C_WrapKey"];

/// Whether one abandoned call disposes per-call with its own
/// outcome_lost gap instead of dooming its key: effect-neutral S1
/// operations plus the pure-read object calls above. An abandoned
/// call never reached its END, so a pure read holds only its BEGIN
/// snapshot (no resolved joins, no references, no established
/// metadata -- those happen at END); it affects neither object
/// state nor session operation state, so its removal hides no
/// genuine interference and needs no void or retire. Every other
/// function keeps whole-key doom (fail closed). Unknown ordinals
/// never dispose.
pub(crate) fn abandonment_disposes_per_call(function: u32) -> bool {
    if is_neutral_function(function) {
        return true;
    }
    let Some(name) = pkcs11_module::function_name(usize::try_from(function).unwrap_or(usize::MAX))
    else {
        return false;
    };
    DISPOSABLE_ABANDONMENT_READS.contains(&name)
}

/// Whether one unclaimable original may be disposed with its observed
/// call instead of holding the key's next seal. Disposal is safe only
/// when the call cannot change a later call's resolution: effect-neutral
/// S1 operations, key uses (`Access`, `OperationImport`) and
/// `GetAttributes` read a binding without creating, destroying,
/// converting or rebinding it. Every other modeled function — creation,
/// destruction, lookup, attribute writes, KEM, initialization and
/// session/login lifecycle — keeps the named `ClaimUnmatched` fallback,
/// because the retained original still owns the identity its later calls
/// may resolve through.
///
/// The function alone is not enough: the original's own return-code
/// class must also prove no effect is left behind. `Ok`, `Partial`
/// (`GetAttributes`) and plain `Failed` qualify. `InvalidHandle` and
/// `SessionInvalid` may have cleared or closed what a later call reuses,
/// and `Pending`/`Ambiguous` could still change state, so all four keep
/// the retained original. The class comes from the model's single
/// `state::return_class` mapping, never a local copy of the return-code
/// rules.
pub(super) fn disposes_unclaimable_original(function: u32) -> bool {
    if is_neutral_function(function) {
        return true;
    }
    let Some(name) = pkcs11_module::function_name(usize::try_from(function).unwrap_or(usize::MAX))
    else {
        return false;
    };
    matches!(
        crate::kinds::object_descriptor(name).map(|descriptor| descriptor.action),
        Some(
            p11scope_ebpf_common::object_policy::ObjectAction::Access
                | p11scope_ebpf_common::object_policy::ObjectAction::OperationImport
                | p11scope_ebpf_common::object_policy::ObjectAction::GetAttributes
        )
    )
}

// ---------------------------------------------------------------------------
// Frozen endpoint classification: the closure's per-function table
// ---------------------------------------------------------------------------

/// What the journal owes one catalog function: full BEGIN/END tracking,
/// negative-only uncertainty, or provably nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndpointClass {
    /// The model accepts this function (object, lifecycle or neutral):
    /// the journal tracks its BEGIN/END for proof or ordering.
    ModeledAffecting,
    /// Affecting but unmodeled: never tracked for proof. An invocation
    /// arrives only as the NO_END invalidation signal and withholds
    /// proof as negative uncertainty.
    NegativeOnlyAffecting,
    /// Proved to touch nothing the proof relies on. Neither tracked for
    /// proof nor counted as affecting; ordinary observations still sight
    /// the image for birth chains.
    ProvedIrrelevant,
}

/// Affecting but unmodeled: never journaled, represented only as
/// negative uncertainty. C_InitToken wipes token objects and sessions;
/// authenticated-wrap calls create and use objects through unwired
/// protocols; async controls defer effects to unmodeled completions.
/// (C_Initialize left this list under owner P4: it is modeled as
/// `lifecycle::CRYPTOKI_INITIALIZE`; KEM left it when packet 6.07c
/// modeled it; C_InitToken stays.) The rest must survive
/// descriptor-shape edits, so all six are listed explicitly rather
/// than derived.
pub(crate) const NEGATIVE_ONLY_FUNCTIONS: [&str; 6] = [
    "C_InitToken",
    "C_WrapKeyAuthenticated",
    "C_UnwrapKeyAuthenticated",
    "C_AsyncComplete",
    "C_AsyncGetID",
    "C_AsyncJoin",
];

/// Proved irrelevant: calls that change nothing object proof relies
/// on (observed handles, return values, join validity, ordering,
/// session liveness, init era, token presence). Info/interface reads
/// observe without mutating and touch token/slot presence only as
/// observed facts; PIN changes touch only authorization; session-info
/// and operation-state reads observe without mutating; RNG calls touch
/// only RNG state; legacy cancel/status touch only untracked
/// operation/parallel state; slot-event wait and validation-flag reads
/// observe without mutating. Every entry is explicit: no function is
/// irrelevant by omission, and the default below stays conservative for
/// future additions. Classification reads no call arguments.
pub(crate) const PROVED_IRRELEVANT_FUNCTIONS: [&str; 19] = [
    "C_GetInfo",
    "C_GetFunctionList",
    "C_GetSlotList",
    "C_GetSlotInfo",
    "C_GetTokenInfo",
    "C_GetMechanismList",
    "C_GetMechanismInfo",
    "C_InitPIN",
    "C_SetPIN",
    "C_GetSessionInfo",
    "C_GetOperationState",
    "C_GenerateRandom",
    "C_SeedRandom",
    "C_GetFunctionStatus",
    "C_CancelFunction",
    "C_WaitForSlotEvent",
    "C_GetInterfaceList",
    "C_GetInterface",
    "C_GetSessionValidationFlags",
];

/// Classify one canonical function ordinal for the closure: modeled iff
/// the object model accepts it; proved irrelevant iff explicitly listed;
/// negative-only otherwise. Unlisted named functions default to
/// negative-only, never irrelevant by omission: a future catalog
/// addition, or a function the model stops accepting, conservatively
/// invalidates rather than vanishing.
/// Unknown ordinals and names outside the published inventory are
/// unclassified (`None`): the closure refuses them, never defaults
/// them. A catalog addition requires an explicit classification
/// amendment: the frozen census test fails on any unlisted name.
pub(crate) fn endpoint_class(function: u32) -> Option<EndpointClass> {
    if super::state::is_modeled_function(function) {
        return Some(EndpointClass::ModeledAffecting);
    }
    let name = pkcs11_module::function_name(usize::try_from(function).ok()?)?;
    if NEGATIVE_ONLY_FUNCTIONS.contains(&name) {
        return Some(EndpointClass::NegativeOnlyAffecting);
    }
    if PROVED_IRRELEVANT_FUNCTIONS.contains(&name) {
        return Some(EndpointClass::ProvedIrrelevant);
    }
    // Unlisted named functions default to negative-only, never
    // irrelevant by omission.
    Some(EndpointClass::NegativeOnlyAffecting)
}

/// Whether one canonical function ordinal carries new object proof:
/// creations and generations mint result handles, Find returns found
/// handles, and attribute reads establish metadata — each observed
/// post-fence call of these re-proves objects. Uses, destroys,
/// mutations, scalar KEM results and non-catalog lifecycle carry no
/// object proof and never end a quarantine on their own.
pub(super) fn call_establishes_object_proof(function: u32) -> bool {
    use p11scope_ebpf_common::object_policy::ObjectAction;
    p11scope_ebpf_common::object_policy::object_descriptor(function).is_some_and(|descriptor| {
        matches!(
            descriptor.action,
            ObjectAction::Create
                | ObjectAction::Copy
                | ObjectAction::Generate
                | ObjectAction::GeneratePair
                | ObjectAction::Derive
                | ObjectAction::Unwrap
                | ObjectAction::Find
                | ObjectAction::GetAttributes
        )
    })
}

// ---------------------------------------------------------------------------
// Finite ABANDON reason-to-disposition matrix
// ---------------------------------------------------------------------------

/// What one ABANDON reason permits. A wire reason alone never certifies a
/// bounded terminal witness: even the candidate below still requires
/// independent evidence of an upper cut after which the invocation cannot
/// affect provider state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AbandonDisposition {
    /// Observer custody was lost with unknown continuing effects: the
    /// affected exact incarnation's object proof is irreversibly refused
    /// before bounded resources are disposed. Never a `LostOutcome`.
    UnboundedInvalidation,
    /// The only reason that may accompany a bounded terminal witness: an
    /// observed completed synchronous provider return whose result is
    /// unavailable. Still requires the independent return evidence; without
    /// it the call invalidates like every other reason.
    BoundedWitnessCandidate,
}

/// The frozen reason-to-disposition matrix over the nine finite wire codes.
/// Unknown codes have no disposition.
pub(crate) fn abandon_disposition(reason: u32) -> Option<AbandonDisposition> {
    use AbandonDisposition::{BoundedWitnessCandidate, UnboundedInvalidation};
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_ABI_REFUSED, JOURNAL_REASON_ENTRY_COLLISION, JOURNAL_REASON_EXEC_EXIT,
        JOURNAL_REASON_IDENTITY_REFUSED, JOURNAL_REASON_INSERT_FAILED,
        JOURNAL_REASON_PARTIAL_TRANSACTION, JOURNAL_REASON_SCOPE_LOST, JOURNAL_REASON_STOP_CLEANUP,
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
    };
    match reason {
        JOURNAL_REASON_ENTRY_COLLISION
        | JOURNAL_REASON_INSERT_FAILED
        | JOURNAL_REASON_SCOPE_LOST
        | JOURNAL_REASON_ABI_REFUSED
        | JOURNAL_REASON_IDENTITY_REFUSED
        | JOURNAL_REASON_EXEC_EXIT
        | JOURNAL_REASON_STOP_CLEANUP
        | JOURNAL_REASON_PARTIAL_TRANSACTION => Some(UnboundedInvalidation),
        JOURNAL_REASON_SYNC_RETURN_RESULT_LOST => Some(BoundedWitnessCandidate),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Ingest records and dispositions
// ---------------------------------------------------------------------------

/// One journal record with its Session-owned consumption ordinal. Built
/// only by collection over the retained drain, in delivery order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditedJournalRecord {
    pub(super) ordinal: ConsumptionOrdinal,
    pub(super) record: JournalRecord,
}

impl AuditedJournalRecord {
    /// Collection-only constructor: the ingest assigns the ordinal.
    pub(super) fn collected(ordinal: ConsumptionOrdinal, record: JournalRecord) -> Self {
        Self { ordinal, record }
    }
}

/// What one ingested record did. Every contradiction taints before
/// disposing; nothing silently skips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalDisposition {
    /// A BEGIN reserved one open entry (or recorded a capacity refusal).
    BeginAdmitted,
    /// A capacity refusal was recorded for a later bound or seal refusal.
    BeginRefusedCapacity,
    /// An END matched its open key and staged its terminal.
    EndStaged,
    /// An ABANDON matched its open key and staged its disposition.
    AbandonStaged,
    /// A negative-only invocation arrived as the frozen valid NO_END
    /// signal: the possibly affected image is tainted and its staged
    /// entries disposed without proof. A legal signal, not a
    /// contradiction — but proof for the image ends here.
    NegativeOnlyInvalidated,
    /// An ordinary CALL corroborated an open key's synchronous return.
    ReturnObserved,
    /// An ordinary record carried no journal meaning; its ordinal still
    /// counts toward frontier completeness.
    OrdinaryCounted,
    /// The record contradicted retained journal truth: the affected image
    /// or key is tainted and the entry disposed without proof.
    Contradiction(JournalContradiction),
    /// Ingest after stop, or for a tainted/refused image: refused outright.
    Refused,
}

/// Finite ingest contradiction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalContradiction {
    DuplicateBegin,
    TerminalBeforeBegin,
    DuplicateTerminal,
    SequenceRegression,
    NoEndCompleted,
    EndBeginMismatch,
    CallAndEnd,
    AmbiguousReturn,
    FloorExhausted,
    RefusedOverflow,
    /// A BEGIN named a function outside the journaled set (unclassified
    /// or proved irrelevant), or a negative-only invocation promised an
    /// END against the frozen NO_END entry rule: the frozen endpoint
    /// table is contradicted and the image is tainted.
    UnclosedEndpoint,
}

impl JournalContradiction {
    /// Frozen snake_case name for diagnostics. Never the `Debug`
    /// spelling: renaming a variant must not change output.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DuplicateBegin => "duplicate_begin",
            Self::TerminalBeforeBegin => "terminal_before_begin",
            Self::DuplicateTerminal => "duplicate_terminal",
            Self::SequenceRegression => "sequence_regression",
            Self::NoEndCompleted => "no_end_completed",
            Self::EndBeginMismatch => "end_begin_mismatch",
            Self::CallAndEnd => "call_and_end",
            Self::AmbiguousReturn => "ambiguous_return",
            Self::FloorExhausted => "floor_exhausted",
            Self::RefusedOverflow => "refused_overflow",
            Self::UnclosedEndpoint => "unclosed_endpoint",
        }
    }
}

/// Diagnostic-only Joint void counters (Task 0 plus the scope-round
/// split): the run-global event counts, without the per-key gauges.
/// Copying this snapshot touches no key state, so retirement adopts
/// it without the full diagnosis scan. Counts only; instrumentation
/// only, never authority.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JointVoidCounts {
    /// Breaks recorded through dispose_without_ingest (non-contiguous
    /// cut or failed collection on the dispose path).
    pub(crate) break_dispose: u64,
    /// Breaks recorded through RawJointQuantum::ingest (non-contiguous
    /// stream on the ingest path).
    pub(crate) break_ingest: u64,
    /// Seals voided through reject_audit (H3 loss, fault change,
    /// malformed or discarded records): the fence moved and staged
    /// custody dropped without any stream break.
    pub(crate) void_audit: u64,
    /// Linked-lane re-syncs that fenced a void (resolve_birth_cut): the
    /// total the per-side break counts should match, one per void.
    pub(crate) void_resync: u64,
    /// Seal endings refused at the void-fence check (receipt cut below
    /// the fence is the refusing cause).
    pub(crate) seal_below_fence: u64,
    /// Audit voids by sub-cause (scope round): the `void_audit` total
    /// split by the gap that voided. The two `fault_changed` buckets
    /// split further by site (chain check vs seal-time re-read); the
    /// eight buckets sum to `void_audit`.
    pub(crate) audit_fault_changed_chain: u64,
    pub(crate) audit_fault_changed_reread: u64,
    pub(crate) audit_h3_loss: u64,
    pub(crate) audit_discarded: u64,
    pub(crate) audit_malformed: u64,
    pub(crate) audit_counter_unprovable: u64,
    pub(crate) audit_fault_unreadable: u64,
    pub(crate) audit_resource_unavailable: u64,
    /// Absorbed post-collection faults by site (chain check vs seal-time
    /// re-read): counted and named beside the void buckets, outside the
    /// eight-bucket sum (absorbs void nothing).
    pub(crate) audit_fault_absorbed_chain: u64,
    pub(crate) audit_fault_absorbed_reread: u64,
    /// Voids that ended at least one Joint feed (scope round): counted
    /// once per void no matter how many feeds it ended.
    pub(crate) voids_ended_joint_feed: u64,
}

/// Diagnostic-only Joint re-entry counters: the run-global re-entry
/// events. Counts only; instrumentation only, never authority.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JointReentryCounts {
    /// New keys bound past void-fenced live registered siblings.
    pub(crate) sibling_binds: u64,
    /// Fresh incarnations minted for dead fenced bindings.
    pub(crate) incarnations: u64,
    /// Fenced taint quarantines lifted for fresh births.
    pub(crate) taint_lifts: u64,
    /// Quarantines ended on new object proof: mints the death rule
    /// alone would refuse (a capable-grounded doom, a permanent
    /// taint) or could not reach past an image taint.
    pub(crate) quarantine_ends: u64,
    /// Successors minted on uses quorum (no establishing proof):
    /// uses-only bindings whose keys all died.
    pub(crate) uses_quorums: u64,
}

/// Diagnostic-only Joint void telemetry (Task 0): where stream breaks
/// were recorded (dispose vs ingest arm), how many seals voided through
/// a failed audit, how many seal endings refused at the void-fence
/// check, and the current per-key gauges (total, refused, tainted,
/// pending). Counts only; no identities, paths or payloads. Disclosed
/// on stderr when verbose text is requested, never a contract and never
/// part of reports. Instrumentation only: it changes no Joint decision,
/// seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JointVoidDiagnosis {
    /// Breaks recorded through dispose_without_ingest (non-contiguous
    /// cut or failed collection on the dispose path).
    pub(crate) break_dispose: u64,
    /// Breaks recorded through RawJointQuantum::ingest (non-contiguous
    /// stream on the ingest path).
    pub(crate) break_ingest: u64,
    /// Seals voided through reject_audit (H3 loss, fault change,
    /// malformed or discarded records): the fence moved and staged
    /// custody dropped without any stream break.
    pub(crate) void_audit: u64,
    /// Linked-lane re-syncs that fenced a void (resolve_birth_cut): the
    /// total the per-side break counts should match, one per void.
    pub(crate) void_resync: u64,
    /// Seal endings refused at the void-fence check (receipt cut below
    /// the fence is the refusing cause).
    pub(crate) seal_below_fence: u64,
    /// Audit voids by sub-cause (scope round): the `void_audit` total
    /// split by the gap that voided; the eight buckets sum to
    /// `void_audit`.
    pub(crate) audit_fault_changed_chain: u64,
    pub(crate) audit_fault_changed_reread: u64,
    pub(crate) audit_h3_loss: u64,
    pub(crate) audit_discarded: u64,
    pub(crate) audit_malformed: u64,
    pub(crate) audit_counter_unprovable: u64,
    pub(crate) audit_fault_unreadable: u64,
    pub(crate) audit_resource_unavailable: u64,
    /// Absorbed post-collection faults by site (chain check vs seal-time
    /// re-read): counted and named beside the void buckets, outside the
    /// eight-bucket sum (absorbs void nothing).
    pub(crate) audit_fault_absorbed_chain: u64,
    pub(crate) audit_fault_absorbed_reread: u64,
    /// Voids that ended at least one Joint feed (scope round): counted
    /// once per void no matter how many feeds it ended.
    pub(crate) voids_ended_joint_feed: u64,
    /// Keys currently retained.
    pub(crate) keys_total: u64,
    /// Keys with the refused flag set.
    pub(crate) keys_refused: u64,
    /// Keys that cannot birth for taint: per-key flag set or image
    /// refused future proof (individually tainted, or untracked past
    /// saturation).
    pub(crate) keys_tainted: u64,
    /// Keys with no pinned bootstrap cut (never sealed in this
    /// era/window, including every key after a staged clear).
    pub(crate) keys_pending: u64,
}

/// The seven `reject_audit` void gaps, in disclosure order: each void
/// discloses one counted `joint_void_<label>_history_loss` scope gap.
/// Parallel to the coordinator's per-gap disclosure baseline.
pub(crate) const AUDIT_VOID_GAPS: [JournalGap; 7] = [
    JournalGap::FaultChanged,
    JournalGap::H3Loss,
    JournalGap::Discarded,
    JournalGap::Malformed,
    JournalGap::CounterUnprovable,
    JournalGap::FaultUnreadable,
    JournalGap::ResourceUnavailable,
];

/// The model's bootstrap floor: strictly above the birth, the last
/// sealed frontier, the void fence and every recorded or pending loss
/// bound. The maximum of strict successors is the strict successor of
/// the maximum, so one checked increment derives the whole floor.
pub(super) fn derive_model_floors(
    birth_cut: u64,
    sealed_through: u64,
    void_fence: u64,
    bounded_upper: Option<u64>,
    pending_bounds: &[u64],
) -> Result<u64, JournalGap> {
    let mut bound = birth_cut.max(sealed_through).max(void_fence);
    if let Some(upper) = bounded_upper {
        bound = bound.max(upper);
    }
    for at in pending_bounds {
        bound = bound.max(*at);
    }
    bound.checked_add(1).ok_or(JournalGap::CutExhausted)
}

// ---------------------------------------------------------------------------
// The adapter: ingest, terminal matching and sealed conversion
// ---------------------------------------------------------------------------

/// Native call identity: the physical-task lifetime ticket plus the
/// per-thread affecting-entry sequence. Never a pid_tgid, handle or cut.
pub(in crate::semantics_objects) type JournalNativeKey = (u64, u64);

/// One staged open call: its BEGIN facts plus at most one terminal. Model
/// tickets are minted at seal, not at ingest: ingest stages wire truth,
/// the seal converts it after the audit passes.
#[derive(Debug, Clone, Copy)]
pub(super) struct OpenEntry {
    pub(super) begin_ordinal: u64,
    pub(super) image: (u64, u64),
    pub(super) function: u32,
    pub(super) begin: ValidatedJournalBegin,
    pub(super) call_key: Option<CallKey>,
    pub(super) end: Option<StagedEnd>,
    pub(super) abandon: Option<StagedAbandon>,
    pub(super) corroborated_return: Option<u64>,
    /// Whether a return already observed for this invocation (the
    /// corroborating ordinary CALL, or the admitted claim at conversion,
    /// where the claim leaves the store) carried negative authority:
    /// evidence an abandonment's per-call disposal must not erase (see
    /// [`JournalAdapter::abandonment_disposes_here`]). A flag, so the
    /// retained entry keeps its charged layout.
    pub(super) negative_return: bool,
    pub(super) converted_ticket: Option<CallToken>,
    pub(super) converted_for: Option<JournalDomainKey>,
    pub(super) end_converted: bool,
    /// Resource-only lineage from this exact retained native invocation.
    pub(super) raw_resource: Option<ledger::ExistingReservation>,
    /// The actual END's H0 allocation survives while that original remains
    /// in H8, including a real refresh-stash handoff into a later quantum.
    pub(super) collected_origin: Option<joint_driver::CollectedCallOrigin>,
    /// Exact admitted S1Only subject retained before registry staging. The
    /// original END/origin/reservation above remain the only physical owner;
    /// this association permits a later bulk negative, never conversion.
    pub(super) s1only_subject: Option<JournalDomainKey>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StagedEnd {
    pub(super) ordinal: u64,
    pub(super) end: ValidatedJournalEnd,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct StagedAbandon {
    pub(super) ordinal: u64,
    pub(super) abandon: ValidatedJournalAbandon,
}

/// One consumed but unrepresentable BEGIN (reservation full): its cut and
/// identity are retained for a later lost-outcome bound or seal refusal.
/// Never silently dropped below its bound.
#[derive(Debug, Clone, Copy)]
pub(super) struct RefusedBegin {
    pub(super) cut: u64,
    pub(super) image: (u64, u64),
    pub(super) pid_tgid: u64,
    pub(super) function: u32,
    pub(super) slot: u32,
    pub(super) session: u64,
    pub(super) mechanism: u64,
    pub(super) slot_id: u64,
    pub(super) user_type: u32,
    pub(super) capture: u32,
    pub(super) flags: u64,
    pub(super) entry_ns: u64,
    /// Entry session status and layout: they decide which return
    /// rewrites a later CALL or claim may legitimately carry.
    pub(super) session_status: u8,
    pub(super) layout: u8,
    pub(super) corroborated_return: Option<u64>,
}

impl RefusedBegin {
    pub(super) fn of_begin(cut: u64, begin: &ValidatedJournalBegin, image: (u64, u64)) -> Self {
        Self {
            cut,
            image,
            pid_tgid: begin.pid_tgid(),
            function: begin.descriptor() - 1,
            slot: begin.slot(),
            session: begin.session_word(),
            mechanism: begin.entry_mechanism(),
            slot_id: begin.slot_id(),
            user_type: begin.user_type(),
            capture: begin.capture(),
            flags: begin.call_flags(),
            entry_ns: begin.entry_ns(),
            session_status: begin.session_status(),
            layout: begin.layout(),
            corroborated_return: None,
        }
    }

    pub(super) fn identity(&self) -> CallIdentity {
        CallIdentity {
            image: self.image,
            function: self.function,
            pid_tgid: self.pid_tgid,
            entry_ns: self.entry_ns,
            slot: self.slot,
            slot_id: self.slot_id,
            flags: self.flags,
            user_type: self.user_type,
        }
    }

    pub(super) fn shape(&self) -> StagedShape {
        StagedShape {
            identity: self.identity(),
            entry: EntryWords {
                descriptor: self.function + 1,
                session: self.session,
                session_status: self.session_status,
                mechanism: self.mechanism,
                capture: self.capture,
                layout: self.layout,
            },
            end: None,
        }
    }
}

/// Everything one consumed ring record can be to the journal: a validated
/// journal form or an ordinary decoded record (which still consumes one
/// ordinal toward frontier completeness).
#[derive(Clone, Copy)]
pub(crate) enum JournalIngestItem {
    Journal(JournalRecord),
    Ordinary(crate::events::DecodedEventRecord),
}

impl std::fmt::Debug for JournalIngestItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Journal(record) => match record {
                JournalRecord::Begin(_) => "JournalIngestItem::Begin(<private>)",
                JournalRecord::End(_) => "JournalIngestItem::End(<private>)",
                JournalRecord::Abandon(_) => "JournalIngestItem::Abandon(<private>)",
            },
            Self::Ordinary(_) => "JournalIngestItem::Ordinary(<private>)",
        })
    }
}

/// The sealed journal consumer. One adapter serves one Session's retained
/// drain: domain identity is implicit in that ownership, never a supplied
/// integer. Ingest is wire truth only; model input happens at seal, after
/// the audit passes, so an audit failure voids staged proof before any
/// model input exists to corrupt.
/// A watchdog re-arm's scoped break (stuck session only): the next
/// Idle collect voids exactly these journal domains/images (plus any
/// seal-barring unbound staging) instead of the whole stream. The
/// stream position stays intact, so unlike a stream break this
/// invalidates nothing and raises no global void cut: healthy
/// sessions keep staged proof and re-prove above their own (unmoved)
/// fences.
#[derive(Debug, Default)]
pub(crate) struct ScopedWatchdogBreak {
    /// Stuck journal domain keys (fence + wipe + preserve scope).
    pub(in crate::semantics_objects) domains: Vec<JournalDomainKey>,
    /// Stuck images (open/refused wipe scope).
    pub(in crate::semantics_objects) images: Vec<(u64, u64)>,
}

/// Units of active recovery work per atomic slice (INV-2 stride):
/// classification, preservation, fence and wipe advance at most this
/// many entries/keys per slice, charging the machine budget, so one
/// Idle tick never scans the whole census synchronously.
pub(crate) const SCOPED_RECOVERY_SLICE: usize = 64;

/// Image evidence of an END payload (reconstructed identically for both
/// forms), for taint localization before any key matches.
pub(super) fn end_image(end: &ValidatedJournalEnd) -> (u64, u64) {
    let base = end.payload_base();
    (base.event.image.task_cookie, base.event.image.exec_id)
}

/// One staged BEGIN's entry-invariant identity, read from wire scalars.
pub(super) fn identity_of_begin(begin: &ValidatedJournalBegin) -> CallIdentity {
    CallIdentity {
        image: (begin.image_cookie(), begin.image_exec()),
        function: begin.descriptor() - 1,
        pid_tgid: begin.pid_tgid(),
        entry_ns: begin.entry_ns(),
        slot: begin.slot(),
        slot_id: begin.slot_id(),
        flags: begin.call_flags(),
        user_type: begin.user_type(),
    }
}

/// One staged open entry's attribution shape: the BEGIN's identity and
/// entry words, plus its staged END's returned words.
pub(super) fn shape_of_entry(entry: &OpenEntry) -> StagedShape {
    StagedShape {
        identity: identity_of_begin(&entry.begin),
        entry: EntryWords::of_begin(&entry.begin),
        end: entry
            .end
            .map(|end| ReturnedWords::of_event(&end.end.payload_base().event)),
    }
}

/// Whether a return value is still pending (provider-deferred): never a
/// completed synchronous return, never a terminal witness.
pub(super) fn is_pending_rv(rv: u64) -> bool {
    pkcs11_types::CkRv(rv) == pkcs11_types::CkRv::PENDING
}

/// The P1 async producer rewrite, shared by END-vs-BEGIN agreement
/// (`returned_fields_agree`) and ordinary-CALL corroboration (both
/// matchers below): an OK `C_AsyncGetID` return may gain ONLY the
/// value-unreadable bit (null output pointer or unreadable id), never
/// clearing it and never beside another capture change. Callers keep the
/// mechanism word exact. Unreachable in production today — async controls
/// are negative-only, never admitted to the open/refused tables — so
/// output-neutral; once tracked, a GetID whose END was lost carries bit 6
/// only on its preserved CALL and corroborates its BEGIN here. Claim
/// attribution checks a claim against its BEGIN through the same rules
/// (`returned_words_agree`), so a tracked OK GetID with a null or
/// unreadable id would name its own BEGIN as well.
pub(super) fn async_get_id_capture_gain(descriptor: u32, rv: u64, before: u32, after: u32) -> bool {
    let lifecycle = crate::kinds::DESCRIPTORS
        .get(descriptor as usize)
        .map(|semantics| semantics.lifecycle);
    lifecycle == Some(p11scope_ebpf_common::lifecycle::ASYNC_GET_ID)
        && rv == 0
        && (before ^ after) == capture::ASYNC_VALUE_UNREADABLE
        && after & capture::ASYNC_VALUE_UNREADABLE != 0
}

/// Whether one ordinary CALL record corroborates one open BEGIN: the
/// exact retained invocation — same image, same process, exact
/// entry-time agreement plus the entry-invariant call identity —
/// observed strictly after the BEGIN with a completed (non-pending)
/// return value. Entry agreement is exact (`ts - duration`, the return
/// path's own entry reconstruction): a merely later timestamp from
/// another invocation never qualifies. The words the return path may
/// rewrite (session, mechanism, capture) follow the same producer rules
/// as END agreement (`returned_fields_agree`): a lost END's preserved
/// CALL carries the return-read mechanism, the `SESSION_NONE` of a
/// sessionless call or the returned `C_OpenSession` handle, and the OK
/// `C_AsyncGetID` value-unreadable bit.
pub(super) fn ordinary_matches_begin(
    event: &p11scope_ebpf_common::Event,
    ordinal: u64,
    begin: &ValidatedJournalBegin,
    begin_ordinal: u64,
) -> bool {
    ordinal > begin_ordinal
        && event.ts_ns.checked_sub(event.duration_ns) == Some(begin.entry_ns())
        && event.pid_tgid == begin.pid_tgid()
        && event.image.task_cookie == begin.image_cookie()
        && event.image.exec_id == begin.image_exec()
        && event.slot == begin.slot()
        && event.slot_id == begin.slot_id()
        && event.user_type == begin.user_type()
        && event.flags == begin.call_flags()
        && returned_fields_agree(begin, event)
}

/// Whether one ordinary CALL record corroborates one refused BEGIN:
/// the same exact-invocation binding and producer rewrite rules as an
/// open BEGIN.
pub(super) fn ordinary_matches_refused(
    event: &p11scope_ebpf_common::Event,
    ordinal: u64,
    refused: &RefusedBegin,
) -> bool {
    let shape = refused.shape();
    ordinal > refused.cut
        && event.ts_ns.checked_sub(event.duration_ns) == Some(refused.entry_ns)
        && event.pid_tgid == refused.pid_tgid
        && event.image.task_cookie == refused.image.0
        && event.image.exec_id == refused.image.1
        && event.slot == refused.slot
        && event.slot_id == refused.slot_id
        && event.user_type == refused.user_type
        && event.flags == refused.flags
        && returned_words_agree(&shape.entry, &ReturnedWords::of_event(event))
}

// ---------------------------------------------------------------------------
// Production conversion: validated wire to model facts (H9's sealed input)
// ---------------------------------------------------------------------------

pub(super) fn returned_word_fits_layout(word: u64, layout: u8) -> bool {
    use p11scope_ebpf_common::object_wire::{OBJECT_LAYOUT_ILP32, OBJECT_LAYOUT_LP64};
    match layout {
        OBJECT_LAYOUT_LP64 => true,
        OBJECT_LAYOUT_ILP32 => word <= u64::from(u32::MAX),
        _ => false,
    }
}

/// Match the session/mechanism rewrites made by capture_return_facts.
/// Unreadable entry evidence is never an absent session; capture states are
/// enums, and a captured VALUE (including zero or MECH_NONE's numeric value)
/// stays exact. Other capture bits and ingress are unchanged; an OK
/// `C_AsyncGetID` return may gain the value-unreadable bit for a null output
/// pointer or unreadable id, here and in ordinary-CALL corroboration alike
/// (`async_get_id_capture_gain`).
pub(super) fn returned_fields_agree(
    begin: &ValidatedJournalBegin,
    event: &p11scope_ebpf_common::Event,
) -> bool {
    returned_words_agree(
        &EntryWords::of_begin(begin),
        &ReturnedWords::of_event(event),
    )
}

/// The rewrite rules of `returned_fields_agree` over plain words, shared by
/// END agreement, ordinary-CALL corroboration (open and refused BEGINs)
/// and claim attribution: an admission claim carries the same return-time
/// words as the END, so it names its BEGIN under exactly these rules.
pub(super) fn returned_words_agree(entry: &EntryWords, event: &ReturnedWords) -> bool {
    use p11scope_ebpf_common::object_capture::handle_status;
    use p11scope_ebpf_common::{ARG_NONE, MECH_NONE, SESSION_NONE, lifecycle};

    let Some(semantics) = crate::kinds::DESCRIPTORS.get(entry.descriptor as usize) else {
        return false;
    };
    let absent_session = semantics.session_arg == ARG_NONE
        && entry.session_status == handle_status::ABSENT
        && entry.session == 0;
    let session_agrees = event.session == entry.session
        || (absent_session
            && (event.session == SESSION_NONE
                || (semantics.lifecycle == lifecycle::OPEN_SESSION
                    && entry.capture & capture::OUTPUT_MASK == capture::OUTPUT_NON_NULL
                    && matches!(event.rv, 0 | 0x204)
                    && returned_word_fits_layout(event.session, entry.layout))));
    if !session_agrees {
        return false;
    }

    if event.mechanism == entry.mechanism && event.capture == entry.capture {
        return true;
    }
    let before = entry.capture;
    let after = event.capture;
    // Wire-contract rule: an OK `C_AsyncGetID` return may gain ONLY
    // the value-unreadable bit (null output pointer or unreadable
    // id), with the mechanism word unchanged — the shared
    // `async_get_id_capture_gain` predicate, also used by
    // ordinary-CALL corroboration. Every other function, return code
    // or bit change falls through to the strict rule below — in
    // particular the bit never clears and never appears beside
    // another change.
    if event.mechanism == entry.mechanism
        && async_get_id_capture_gain(entry.descriptor, event.rv, before, after)
    {
        return true;
    }
    let entry_state = before & capture::MECHANISM_MASK;
    let return_state = after & capture::MECHANISM_MASK;
    let entry_failed = before & capture::ARG_READ_FAILURE != 0;
    let return_failed = after & capture::ARG_READ_FAILURE != 0;
    if (before ^ after) & !(capture::MECHANISM_MASK | capture::ARG_READ_FAILURE) != 0
        || (entry_failed && !return_failed)
        || semantics.mechanism_arg == ARG_NONE
        || !p11scope_ebpf_common::return_allows_mechanism(event.rv)
    {
        return false;
    }
    if entry_state == capture::MECHANISM_VALUE {
        if event.mechanism != entry.mechanism {
            return false;
        }
    } else if !matches!(
        entry_state,
        capture::MECHANISM_NONE | capture::MECHANISM_UNREADABLE
    ) || entry.mechanism != MECH_NONE
    {
        return false;
    }
    match return_state {
        capture::MECHANISM_VALUE => {
            entry_failed == return_failed
                && returned_word_fits_layout(event.mechanism, entry.layout)
        }
        capture::MECHANISM_UNREADABLE => return_failed && event.mechanism == entry.mechanism,
        _ => false,
    }
}

/// Whether one END agrees with the BEGIN's immutable evidence and the
/// producer's finite scalar return rewrites. Entry time is not repeated
/// (the END carries return time), so the existing lower bound remains;
/// ordinary corroboration retains its exact entry-time reconstruction.
pub(super) fn end_agrees_with_begin(
    begin: &ValidatedJournalBegin,
    end: &ValidatedJournalEnd,
) -> bool {
    let base = end.payload_base();
    let tail = end.payload_tail();
    let event = &base.event;
    if event.image.task_cookie != begin.image_cookie()
        || event.image.exec_id != begin.image_exec()
        || event.pid_tgid != begin.pid_tgid()
        || event.slot != begin.slot()
        || !returned_fields_agree(begin, event)
        || event.slot_id != begin.slot_id()
        || event.flags != begin.call_flags()
        || event.user_type != begin.user_type()
        || event.ts_ns < begin.entry_ns()
    {
        return false;
    }
    if base.continuity.entry_ip != begin.entry_ip() {
        return false;
    }
    if !stamp_agrees(&base.continuity.entry_stamp, &begin.entry_stamp()) {
        return false;
    }
    if end.tail_absent() {
        if tail.iter().any(|byte| *byte != 0) {
            return false;
        }
        // Absent tails ride only the no-row path: the BEGIN descriptor
        // names a known non-object function.
        let function = begin.descriptor() - 1;
        if pkcs11_module::function_name(function as usize).is_none()
            || p11scope_ebpf_common::object_policy::object_descriptor(function).is_some()
        {
            return false;
        }
        return true;
    }
    if tail_u32(&tail, 4) != begin.descriptor() || tail[12] != begin.layout() {
        return false;
    }
    for index in 0..2 {
        if tail_u64(&tail, 16 + 8 * index) != begin.input_word(index)
            || tail[112 + index] != begin.input_status(index)
        {
            return false;
        }
    }
    for pair in 0..2 {
        let kept = begin.requested_pair(pair);
        if tail[128 + 36 * pair..128 + 36 * (pair + 1)] != kept {
            return false;
        }
    }
    true
}

pub(super) fn stamp_agrees(stamp: &p11scope_ebpf_common::InstanceStamp, bytes: &[u8; 16]) -> bool {
    u32::from_le_bytes(bytes[0..4].try_into().expect("stamp epoch")) == stamp.epoch
        && u32::from_le_bytes(bytes[4..8].try_into().expect("stamp global")) == stamp.global
        && u32::from_le_bytes(bytes[8..12].try_into().expect("stamp fault")) == stamp.fault
        && u16::from_le_bytes(bytes[12..14].try_into().expect("stamp slot"))
            == stamp.file_slot_plus1
        && u16::from_le_bytes(bytes[14..16].try_into().expect("stamp flags")) == stamp.flags
}

pub(super) fn tail_u32(tail: &[u8; 240], offset: usize) -> u32 {
    u32::from_le_bytes([
        tail[offset],
        tail[offset + 1],
        tail[offset + 2],
        tail[offset + 3],
    ])
}

/// A descriptor-bearing END's carried function ordinal, or None when the
/// tail is absent (no object row, nothing checkable). The descriptor word
/// is `function + 1`; a zero word (invalid for a validated present tail)
/// maps to `u32::MAX` so it never matches a retained valid function.
pub(super) fn end_tail_function(end: &ValidatedJournalEnd) -> Option<u32> {
    if end.tail_absent() {
        return None;
    }
    let descriptor = tail_u32(&end.payload_tail(), 4);
    Some(descriptor.wrapping_sub(1))
}

/// One validated handle word plus its H7 status to a model handle input:
/// absent stays absent, a value carries its nonzero word, and every other
/// finite status (unreadable, invalid, alias, duplicate, unavailable,
/// suppressed, changed) is explicitly unreadable, never a zero handle.
pub(super) fn handle_input<T>(
    status: u8,
    word: u64,
    make: impl Fn(u64) -> Option<T>,
) -> HandleInput<T> {
    match status {
        0 => HandleInput::Absent,
        1 => make(word).map_or(HandleInput::Unreadable, HandleInput::Value),
        _ => HandleInput::Unreadable,
    }
}

/// One validated result slot to a model result: absent and never-authorized
/// (protocol-unavailable, suppressed) stay uncaptured; a value carries its
/// nonzero handle; every other finite status is explicitly unreadable.
pub(super) fn result_slot(status: u8, word: u64) -> ResultSlot {
    match status {
        0 | 7 | 8 => ResultSlot::NotCaptured,
        1 => super::ObjectHandle::new(word).map_or(ResultSlot::Unreadable, ResultSlot::Handle),
        _ => ResultSlot::Unreadable,
    }
}

/// Captured mechanism evidence from a finite capture word plus its
/// mechanism word. The capture bits select the variant; only VALUE reads
/// the word.
pub(super) fn mechanism_evidence(capture_word: u32, mechanism: u64) -> MechanismEvidence {
    match capture_word & capture::MECHANISM_MASK {
        x if x == capture::MECHANISM_NONE => MechanismEvidence::NotCaptured,
        x if x == capture::MECHANISM_NULL => MechanismEvidence::Null,
        x if x == capture::MECHANISM_UNREADABLE => MechanismEvidence::Unreadable,
        _ => MechanismEvidence::Value(mechanism),
    }
}

/// One validated 36-byte attribute list to model requested facts: absent
/// (all zero) and uninspected lists carry no facts; an inspected list maps
/// each cell within its inspected count. The wire TRUNCATED bit (a
/// template beyond eight slots) rides beside the retained first eight
/// cells (controller KEYMETA-T1 rulings 2026-11-16, ruling 2); the
/// validator already pins the honest shape (bit set only at eight
/// inspected cells). The wire HEADER_READ_FAILURE and INVALID_SPAN
/// bits ride beside them the same way (fix round 4): a partly-read
/// template still promotes its observed cells, and its unseen fields
/// name the partly-read reason.
pub(super) fn attribute_list(list: &[u8; 36]) -> Option<AttributeList> {
    if list.iter().all(|byte| *byte == 0) {
        return None;
    }
    if list[33] & p11scope_ebpf_common::object_wire::OBJECT_ATTR_LIST_UNINSPECTED != 0 {
        return None;
    }
    let inspected = usize::from(list[32]);
    let mut observations = Vec::new();
    for cell in list.as_chunks::<4>().0.iter().take(inspected.min(8)) {
        observations.push(attribute_cell(
            cell[0],
            cell[1],
            u16::from_le_bytes([cell[2], cell[3]]),
        ));
    }
    let truncated = list[33] & p11scope_ebpf_common::object_capture::attr_list_flag::TRUNCATED != 0;
    let partly_read = list[33]
        & (p11scope_ebpf_common::object_capture::attr_list_flag::HEADER_READ_FAILURE
            | p11scope_ebpf_common::object_capture::attr_list_flag::INVALID_SPAN)
        != 0;
    Some(AttributeList::with_flags(
        &observations,
        truncated,
        partly_read,
    ))
}

/// One validated attribute cell to a model observation. Values re-check
/// full-width membership (scalars) or exact curve identity (EC params);
/// anything unclassifiable is unsupported, never invented. Unknown
/// selectors retain nothing.
pub(super) fn attribute_cell(kind: u8, status: u8, value: u16) -> AttrObservation {
    use p11scope_ebpf_common::object_policy::classify_attribute_scalar;
    let kind = match kind {
        1 => Some(SafeAttributeKind::Class),
        2 => Some(SafeAttributeKind::KeyType),
        3 => Some(SafeAttributeKind::Token),
        4 => Some(SafeAttributeKind::ValueLen),
        5 => Some(SafeAttributeKind::ModulusBits),
        6 => Some(SafeAttributeKind::EcParams),
        // F16 (7.05 PQC): the parameter-set scalar re-checks
        // full-width membership below like every scalar kind.
        7 => Some(SafeAttributeKind::ParameterSet),
        _ => None,
    };
    let (status, value) = match status {
        1 => {
            let value = match kind {
                Some(SafeAttributeKind::EcParams) => match value {
                    1 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Secp256r1,
                    )),
                    2 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Secp384r1,
                    )),
                    3 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Secp521r1,
                    )),
                    // R2 new-site: Montgomery/Edwards curve codes.
                    4 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::X25519,
                    )),
                    5 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::X448,
                    )),
                    6 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Ed25519,
                    )),
                    7 => Some(FieldValue::Curve(
                        p11scope_ebpf_common::object_policy::SafeCurve::Ed448,
                    )),
                    _ => None,
                },
                Some(kind) => {
                    classify_attribute_scalar(kind, u64::from(value)).map(FieldValue::Scalar)
                }
                None => None,
            };
            match value {
                Some(value) => (QueryStatus::Established, Some(value)),
                None => (QueryStatus::Unsupported, None),
            }
        }
        2 => (QueryStatus::Unsupported, None),
        3 | 5 => (QueryStatus::Unavailable, None),
        4 => (QueryStatus::SizeOnly, None),
        6..=9 => (QueryStatus::Malformed, None),
        10 => (QueryStatus::Unavailable, None),
        _ => (QueryStatus::NotQueried, None),
    };
    AttrObservation::classified(kind, status, value)
}

/// One staged BEGIN to its sealed origin fact. Scope stays unknown: the
/// wire carries no slot/token-epoch proof, and unknown widens
/// conservatively rather than joining across a token reset.
pub(super) fn origin_of(
    domain: ObjectDomain,
    begin_ordinal: u64,
    ticket: JournalTicket,
    begin: &ValidatedJournalBegin,
) -> OriginFact {
    OriginFact {
        domain,
        cut: RefCut::sealed(ConsumptionOrdinal(begin_ordinal)),
        key: CallKey::sealed(ticket),
        entry_ns: begin.entry_ns(),
        function: begin.descriptor() - 1,
        session: handle_input(
            begin.session_status(),
            begin.session_word(),
            SessionHandle::new,
        ),
        inputs: [
            handle_input(
                begin.input_status(0),
                begin.input_word(0),
                super::ObjectHandle::new,
            ),
            handle_input(
                begin.input_status(1),
                begin.input_word(1),
                super::ObjectHandle::new,
            ),
        ],
        requested: [
            attribute_list(&begin.requested_pair(0)),
            attribute_list(&begin.requested_pair(1)),
        ],
        entry_mechanism: mechanism_evidence(begin.capture(), begin.entry_mechanism()),
        scope: super::SlotScope::Unknown,
        entry_output: output_evidence(begin.capture()),
        thread: begin.pid_tgid(),
    }
}

/// Finite S1 output-pointer decision from a capture word: only VALUE
/// reads words elsewhere, and this class never does. Mirrors
/// [`mechanism_evidence`] for the OUTPUT bits.
pub(super) fn output_evidence(capture_word: u32) -> super::OutputEvidence {
    match capture_word & capture::OUTPUT_MASK {
        x if x == capture::OUTPUT_NONE => super::OutputEvidence::NotCaptured,
        x if x == capture::OUTPUT_NULL => super::OutputEvidence::Null,
        x if x == capture::OUTPUT_UNREADABLE => super::OutputEvidence::Unreadable,
        _ => super::OutputEvidence::NonNull,
    }
}

/// One staged BEGIN to its H9 correlation fingerprint: the sealed
/// session and mechanism class, mirroring [`origin_of`] exactly.
pub(super) fn sealed_fingerprint(
    begin: &ValidatedJournalBegin,
) -> (
    super::HandleInput<super::SessionHandle>,
    super::state::MechClass,
) {
    (
        handle_input(
            begin.session_status(),
            begin.session_word(),
            super::SessionHandle::new,
        ),
        super::state::MechClass::of(mechanism_evidence(begin.capture(), begin.entry_mechanism())),
    )
}

/// One staged END to its sealed completion fact. A successful
/// `C_OpenSession` END carries the handle the return read from the
/// application's output cell (allowlist v1; the BEGIN/END agreement admits
/// that rewrite only on an OK or pending return with a non-null output);
/// see [`session_output_of`]. Everything else reports no session output.
/// The settled length outcome for one staged END (keymeta §9): the
/// validated trailer's value, or unavailable when BPF refused the
/// shape (refused shapes retain zero). Base-form ENDs carry nothing.
pub(super) fn sealed_length(end: Option<StagedEnd>) -> Option<crate::keymeta::LengthOutcome> {
    use crate::keymeta::LengthOutcome;
    let trailer = end?.end.length_trailer()?;
    if trailer.status == p11scope_ebpf_common::evidence_table::LENGTH_STATUS_OK {
        Some(LengthOutcome::Value(trailer.value))
    } else {
        Some(LengthOutcome::Unavailable)
    }
}

pub(super) fn completed_of(
    end_ordinal: u64,
    function: u32,
    end: &ValidatedJournalEnd,
) -> CompletedFact {
    let base = end.payload_base();
    let tail = end.payload_tail();
    let event = &base.event;
    let action = tail[13];
    let results = if end.tail_absent() {
        [ResultSlot::NotCaptured, ResultSlot::NotCaptured]
    } else {
        [
            result_slot(tail[114], tail_u64(&tail, 32)),
            result_slot(tail[115], tail_u64(&tail, 40)),
        ]
    };
    CompletedFact {
        cut: RefCut::sealed(ConsumptionOrdinal(end_ordinal)),
        end_ns: event.ts_ns,
        rv: event.rv,
        return_mechanism: mechanism_evidence(event.capture, event.mechanism),
        results,
        session_out: session_output_of(function, event),
        found: find_of(action, &tail, end.tail_absent()),
        attributes: attributes_of(action, &tail, end.tail_absent()),
        thread: event.pid_tgid,
    }
}

pub(super) fn tail_u64(tail: &[u8; 240], offset: usize) -> u64 {
    u64::from_le_bytes([
        tail[offset],
        tail[offset + 1],
        tail[offset + 2],
        tail[offset + 3],
        tail[offset + 4],
        tail[offset + 5],
        tail[offset + 6],
        tail[offset + 7],
    ])
}

/// The session output of one sealed END, by the same rule S1 applies to
/// the same return event: a `CKR_OK` `C_OpenSession` whose return read
/// produced a word (not `SESSION_NONE`, the unread or failed-read value)
/// names its new session. Any other `C_OpenSession` outcome stays
/// honestly unreadable rather than absent; other calls have no output.
pub(super) fn session_output_of(
    function: u32,
    event: &p11scope_ebpf_common::Event,
) -> HandleInput<SessionHandle> {
    if Some(function) != crate::kinds::function_id("C_OpenSession") {
        return HandleInput::Absent;
    }
    if event.rv == pkcs11_types::CkRv::OK.0
        && event.session != p11scope_ebpf_common::SESSION_NONE
        && let Some(handle) = SessionHandle::new(event.session)
    {
        HandleInput::Value(handle)
    } else {
        HandleInput::Unreadable
    }
}

/// The Find section to a model find result: only a validated Find section
/// with all-value cells establishes handles; anything else is explicitly
/// unknown, never a partial guess.
pub(super) fn find_of(action: u8, tail: &[u8; 240], absent: bool) -> FindResult {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_FIND;
    if absent || action != OBJECT_ACTION_FIND || tail[126] == 0 {
        if absent || action != OBJECT_ACTION_FIND {
            return FindResult::NotCaptured;
        }
        return FindResult::Unreadable;
    }
    let len = usize::from(tail[124]);
    let mut handles = Vec::new();
    for index in 0..len {
        if tail[116 + index] != 1 {
            return FindResult::Unreadable;
        }
        let Some(handle) = super::ObjectHandle::new(tail_u64(tail, 48 + 8 * index)) else {
            return FindResult::Unreadable;
        };
        handles.push(handle);
    }
    let mut found = FindResult::handles(&handles);
    if tail[125] & 1 != 0 {
        found = match found {
            FindResult::Handles { handles, .. } => FindResult::Handles {
                handles,
                truncated: true,
            },
            other => other,
        };
    }
    found
}

/// The Get result list to model established facts; only Get populates it.
pub(super) fn attributes_of(action: u8, tail: &[u8; 240], absent: bool) -> Option<AttributeList> {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_GET;
    if absent || action != OBJECT_ACTION_GET {
        return None;
    }
    let mut list = [0u8; 36];
    list.copy_from_slice(&tail[200..236]);
    attribute_list(&list)
}

// ---------------------------------------------------------------------------
// Audit and bootstrap receipts, the sealed prefix and the seal
// ---------------------------------------------------------------------------

/// H3's post-finalizer disposition, minted only by the actual
/// finalizer from its complete disposition state. All positions share
/// H0's one immutable position authority (its checked allocation
/// counter); the seal enforces coverage in that space against the
/// collection's allocation watermark, never against journal ordinals.
/// Private fields: only the finalizer derivation or the test script
/// builds one.
#[derive(Debug, Clone)]
pub(crate) enum H3DispositionEvidence {
    /// Every H0 position at or below the staged maximum is disposed,
    /// except positions at or above the pending floor (route-waiting,
    /// unpublished or lane-stashed). The maximum is monotone over
    /// previous evidence; the floor is always the current one.
    Clean {
        staged_max: u64,
        pending_floor: Option<u64>,
    },
    /// A loss barrier stands at the cut: staged negatives, shed
    /// positions or dropped batches. The seal voids once and forgives
    /// the barrier on re-presentation.
    StagedLoss { barrier: u64 },
    /// The H0 allocator is exhausted: no future position can certify.
    /// Permanent; the seal stops the adapter.
    Exhausted,
}

impl H3DispositionEvidence {
    /// Production derivation from the finalizer's complete disposition
    /// state: staged negatives, staged outcome positions (calls and
    /// invalidations alike), the route-waiting floor, the shed floor,
    /// the unpublished floor, and allocator exhaustion. Called from
    /// the actual `finalize_batch`; the coordinator stores the result
    /// as the seal's H3 evidence. `acked_below` is the seal's H3-loss
    /// acknowledgement: H0 positions below it were voided by a seal.
    #[allow(clippy::too_many_arguments)] // The finalizer's exact disposition facts plus the seal's ack.
    pub(crate) fn from_finalizer_batch(
        negatives: &[crate::inventory_semantics::LaneNegative],
        staged: &[Option<u64>],
        awaiting_floor: Option<u64>,
        shed_floor: Option<u64>,
        unpublished_floor: Option<u64>,
        exhausted: bool,
        previous: &Self,
        acked_below: u64,
    ) -> Self {
        use crate::inventory_semantics::LaneNegative;
        // Exhaustion sticks: an unpositioned outcome (or a dead
        // previous) means the allocator can never certify again.
        if matches!(previous, Self::Exhausted) || exhausted || staged.iter().any(Option::is_none) {
            return Self::Exhausted;
        }
        let mut barrier: Option<u64> = None;
        let mut narrow = |cut: u64| {
            barrier = Some(barrier.map_or(cut, |at: u64| at.min(cut)));
        };
        for negative in negatives {
            match negative {
                LaneNegative::CutBarrier { ordinal } => narrow(*ordinal),
                LaneNegative::CollectionRefused { .. } => narrow(0),
            }
        }
        if let Some(shed) = shed_floor {
            narrow(shed);
        }
        if let Some(barrier) = barrier {
            return Self::StagedLoss { barrier };
        }
        // An unacknowledged loss barrier persists: only the seal's
        // explicit void (positions below `acked_below`) releases the
        // next mint into Clean. A clean batch never overwrites a loss
        // the seal has not consumed.
        if let Self::StagedLoss { barrier } = previous
            && *barrier >= acked_below
        {
            return Self::StagedLoss { barrier: *barrier };
        }
        // The certified maximum is monotone over previous evidence; a
        // voided loss barrier restarts it through the seal's acknowledged
        // interval (those positions were disposed as loss, not success).
        // A quiet next batch need not issue a new position to cover that
        // already disposed interval. The pending floor
        // is the current minimum over route-waiting and unpublished
        // positions.
        let base = match previous {
            Self::Clean { staged_max, .. } => *staged_max,
            Self::StagedLoss { barrier } => (*barrier).max(acked_below.saturating_sub(1)),
            Self::Exhausted => return Self::Exhausted,
        };
        let mut staged_max = base;
        for position in staged.iter().flatten() {
            staged_max = staged_max.max(*position);
        }
        let pending_floor = awaiting_floor.into_iter().chain(unpublished_floor).min();
        Self::Clean {
            staged_max,
            pending_floor,
        }
    }

    /// Genesis evidence: nothing disposed, nothing lost, nothing pending.
    pub(crate) fn genesis() -> Self {
        Self::Clean {
            staged_max: 0,
            pending_floor: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_clean(staged_max: u64) -> Self {
        Self::Clean {
            staged_max,
            pending_floor: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_clean_pending(staged_max: u64, pending_floor: Option<u64>) -> Self {
        Self::Clean {
            staged_max,
            pending_floor,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_loss(barrier: u64) -> Self {
        Self::StagedLoss { barrier }
    }

    #[cfg(test)]
    pub(crate) fn scripted_exhausted() -> Self {
        Self::Exhausted
    }
}

/// The seal's H3 evidence source: the actual H3 finalizer. The audit
/// constructor takes (consumes) the latest minted disposition through
/// this trait, so the seal never audits caller-supplied H3 evidence.
/// Loss barriers persist across takes until the seal voids them; the
/// joint tick forwards the seal's void report to the finalizer's
/// acknowledgement.
pub(crate) trait H3EvidenceSource {
    fn take_h3_disposition(&mut self) -> H3DispositionEvidence;
}

/// The joint tick's H3 finalizer: the actual finalizer takes (consumes)
/// dispositions and accepts the seal's void acknowledgements through
/// one port, so the acknowledgement flows to the finalizer through
/// production code. Production wires a borrow of the retained Session's
/// finalizer state and producer pair.
pub(crate) trait H3FinalizerPort: H3EvidenceSource {
    fn acknowledge_h3_void(&mut self, acknowledgement: H3VoidAcknowledgement);
}

/// One actual joint seal's void acknowledgement. Its private constructor is
/// used only by JointSealTick after a seal reports a void. The retained native
/// and EVENTS identity must match before its numeric H0 watermark is read.
/// Move-only: it cannot be cloned or synthesized from a supplied scalar.
pub(crate) struct H3VoidAcknowledgement {
    pub(super) producers: crate::attach::SessionDrainProducers,
    pub(super) voided_below: u64,
}

impl H3VoidAcknowledgement {
    pub(crate) fn for_producers(
        &self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Option<u64> {
        self.producers
            .same_producers(producers)
            .then_some(self.voided_below)
    }

    #[cfg(test)]
    pub(crate) fn for_legacy_test(&self) -> u64 {
        self.voided_below
    }
}

impl std::fmt::Debug for H3VoidAcknowledgement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("H3VoidAcknowledgement(<retained>)")
    }
}

/// Production birth-evidence source: the seal pulls one fresh
/// observation per seal through this, never receiving a reusable
/// evidence value. Each take re-runs the birth observation against
/// live native state; a failed take refuses the seal and the next
/// tick takes again. Production wires the Session attach side (live
/// map reads, UNRUN); tests wire single-shot scripted evidence or
/// the real observation.
pub(crate) trait BirthEvidenceSource {
    fn take_birth_evidence(
        &mut self,
    ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal>;
}

impl JournalAdapter {
    pub(crate) fn consumed_frontier(&self) -> ConsumptionOrdinal {
        ConsumptionOrdinal(self.consumed_through)
    }

    /// Ingest one consumed record in delivery order, assigning it the next
    /// checked ordinal. Birth sightings are recorded before dispatch, so
    /// every consumed observation counts even when dispatch refuses it;
    /// a full sighting table taints the untrackable image and refuses the
    /// record. Ordinary records count toward completeness and may
    /// corroborate an open key's synchronous return; journal records match
    /// terminally against retained wire truth.
    pub(crate) fn ingest_any(&mut self, item: JournalIngestItem) -> JournalDisposition {
        // Direct fixtures/legacy consumers have no cursor-to-ordinal proof.
        // Never permit a later real cut to backfill that missing prefix.
        self.stream_broken = true;
        self.ingest_any_from_raw(item, None, false)
    }

    /// Advance the consumption ordinal for one record disposed before
    /// any key existed, without sighting its images: that interval is
    /// fenced loss (the caller raises `voided_through`), so no later
    /// birth answers for it as seen history.
    pub(super) fn note_disposed_without_sighting(&mut self) {
        let Some(next) = self.consumed_through.checked_add(1) else {
            self.invalidated = true;
            return;
        };
        self.consumed_through = next;
    }

    /// Assign the next original consumed position and record its actual
    /// sightings. Negative raw disposal uses this same accounting without
    /// interpreting a BEGIN/END as admitted H8 input.
    pub(super) fn note_consumed_item(
        &mut self,
        item: &JournalIngestItem,
        proved_irrelevant: bool,
    ) -> Option<ConsumptionOrdinal> {
        let Some(next) = self.consumed_through.checked_add(1) else {
            self.invalidated = true;
            return None;
        };
        self.consumed_through = next;
        let ordinal = ConsumptionOrdinal(next);
        let mut sighted: [(u64, u64); 2] = [(0, 0); 2];
        let mut sighted_len = 0;
        let mut sight = |image: (u64, u64)| {
            if !sighted[..sighted_len].contains(&image) {
                sighted[sighted_len] = image;
                sighted_len += 1;
            }
        };
        match item {
            JournalIngestItem::Journal(record) => match record {
                JournalRecord::Begin(begin) => sight(Self::image_of_begin(begin)),
                JournalRecord::End(end) => sight(end_image(end)),
                JournalRecord::Abandon(abandon) => {
                    sight((abandon.image_cookie(), abandon.image_exec()));
                }
            },
            JournalIngestItem::Ordinary(decoded) => {
                let event = &decoded.base.event;
                sight((event.image.task_cookie, event.image.exec_id));
                let child = event.child_image;
                if child.task_cookie != 0 || child.exec_id != 0 {
                    sight((child.task_cookie, child.exec_id));
                }
            }
        }
        for image in &sighted[..sighted_len] {
            let affecting = match item {
                JournalIngestItem::Journal(_) => true,
                JournalIngestItem::Ordinary(decoded) => {
                    let event = &decoded.base.event;
                    let child = (event.child_image.task_cookie, event.child_image.exec_id);
                    // A forked child inherits its parent's provider state,
                    // so a present child sighting always counts as
                    // affecting; the acting image counts only when its
                    // function is not proved irrelevant (unclassified is
                    // suspect).
                    (*image == child && child != (0, 0)) || !proved_irrelevant
                }
            };
            // Fork records sight inheritance, not provider history: a
            // fork carries no call and no mapping of its own, so it
            // must not date the key's history (exec novelty below).
            // Fail closed: only the two known fork types are exempt.
            let history = match item {
                JournalIngestItem::Journal(_) => true,
                JournalIngestItem::Ordinary(decoded) => {
                    let kind = decoded.base.event.event_type;
                    kind != p11scope_ebpf_common::event_type::FORK
                        && kind != p11scope_ebpf_common::event_type::FORK_INTO_CGROUP
                }
            };
            if !self.note_sighting(*image, affecting, history, next) {
                self.taint_image_at(*image, TaintCause::SightingFailure, Some(next));
                return None;
            }
        }
        Some(ordinal)
    }

    pub(super) fn ingest_any_from_raw(
        &mut self,
        item: JournalIngestItem,
        resource: Option<ledger::ExistingReservation>,
        proved_irrelevant: bool,
    ) -> JournalDisposition {
        let Some(ordinal) = self.note_consumed_item(&item, proved_irrelevant) else {
            return JournalDisposition::Refused;
        };
        let next = ordinal.0;
        match item {
            JournalIngestItem::Journal(record) => {
                if let JournalRecord::Begin(begin) = record
                    && !self.stopped
                    && !self.invalidated
                {
                    self.ingest_begin(next, begin, resource)
                } else {
                    self.ingest(AuditedJournalRecord::collected(ordinal, record))
                }
            }
            JournalIngestItem::Ordinary(decoded) => self.ingest_ordinary(next, &decoded.base.event),
        }
    }

    /// Record one image observation: first-sighting, first-affecting
    /// and first-history ordinals only move earlier-or-equal, never
    /// later. `history` is false for fork records (inheritance without
    /// provider history) and true for everything else. A new image
    /// past the sighting bound is untrackable: report false so the
    /// caller taints it and refuses the record. Past taint saturation
    /// every untracked image is untrackable even when the sighting
    /// table has room: a taint that cannot be retained must still
    /// refuse.
    pub(super) fn note_sighting(
        &mut self,
        image: (u64, u64),
        affecting: bool,
        history: bool,
        ordinal: u64,
    ) -> bool {
        if let Some(sighting) = self.sightings.edit().get_mut(&image) {
            sighting.first_seen = sighting.first_seen.min(ordinal);
            if affecting {
                sighting.first_affecting = Some(
                    sighting
                        .first_affecting
                        .map_or(ordinal, |at| at.min(ordinal)),
                );
            }
            if history {
                sighting.first_history =
                    Some(sighting.first_history.map_or(ordinal, |at| at.min(ordinal)));
            }
            return true;
        }
        if *self.taint_overflow {
            return false;
        }
        if self.sightings.len() >= self.limits.image_sightings {
            return false;
        }
        self.sightings.edit().insert(
            image,
            ImageSighting {
                first_seen: ordinal,
                first_affecting: affecting.then_some(ordinal),
                first_history: history.then_some(ordinal),
            },
        );
        true
    }

    /// The plan's ingest entry: one audited journal record to its finite
    /// disposition. Wire matching only; no model input.
    pub(crate) fn ingest(&mut self, record: AuditedJournalRecord) -> JournalDisposition {
        if self.stopped || self.invalidated {
            return JournalDisposition::Refused;
        }
        match record.record {
            JournalRecord::Begin(begin) => self.ingest_begin(record.ordinal.0, begin, None),
            JournalRecord::End(end) => self.ingest_end(record.ordinal.0, end),
            JournalRecord::Abandon(abandon) => self.ingest_abandon(record.ordinal.0, abandon),
        }
    }

    pub(super) fn image_of_begin(begin: &ValidatedJournalBegin) -> (u64, u64) {
        (begin.image_cookie(), begin.image_exec())
    }

    pub(super) fn ingest_begin(
        &mut self,
        ordinal: u64,
        begin: ValidatedJournalBegin,
        resource: Option<ledger::ExistingReservation>,
    ) -> JournalDisposition {
        let key = (begin.thread(), begin.sequence());
        let image = Self::image_of_begin(&begin);
        // The frozen endpoint table is enforced here, before the
        // tainted shortcut and before key mechanics: meaning before
        // state. A negative-only invocation is the valid NO_END
        // invalidation signal; anything outside the journaled set, or
        // a negative-only call promising an END, contradicts the
        // table. This independent evidence must interpret even for an
        // already-tainted image, so a shed-only taint still in grace
        // promotes to permanent; only ordinary modeled staging keeps
        // the refusal shortcut below. Tainted records advance no
        // floors.
        let function = begin.descriptor() - 1;
        match endpoint_class(function) {
            Some(EndpointClass::ModeledAffecting) => {}
            Some(EndpointClass::NegativeOnlyAffecting) if begin.no_end() => {
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(image, TaintCause::NegativeOnlyInvalidated, evidence);
                return JournalDisposition::NegativeOnlyInvalidated;
            }
            _ => {
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::UnclosedEndpoint),
                    evidence,
                );
                return JournalDisposition::Contradiction(JournalContradiction::UnclosedEndpoint);
            }
        }
        if self.image_taint_blocks(image, *self.voided_through)
            && !(call_establishes_object_proof(function)
                && self.quarantine_recovery_candidate(image))
        {
            // Its terminal will arrive unmatched: expected-absent
            // because of this refusal, never a promotion. A taint
            // evidencing only fenced history does not refuse fresh
            // records: they ingest for the rebirth above the fence.
            // Quarantine-end admits establishing calls for void-fenced
            // blocked images, so their proof can stage and end the
            // quarantine; uses still refuse.
            self.note_derived_absence(image, key, function);
            return JournalDisposition::Refused;
        }
        if self.open.contains_key(&key) {
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::DuplicateBegin),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::DuplicateBegin);
        }
        // Floors track observed sequences even for refused begins: a later
        // begin below an observed sequence is genuinely regressive.
        match self.floors.get(&begin.thread()) {
            Some(floor) if *floor >= begin.sequence() => {
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::SequenceRegression),
                    evidence,
                );
                return JournalDisposition::Contradiction(JournalContradiction::SequenceRegression);
            }
            _ => {}
        }
        // Budget pressure evidences its window (a void past it lifts
        // the taint): only genuine contradictions taint permanently.
        if !self.floors.contains_key(&begin.thread())
            && self.floors.len() >= self.limits.thread_floors
        {
            let evidence = self.contradiction_evidence(key).or(Some(ordinal));
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::FloorExhausted),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::FloorExhausted);
        }
        if !self.physical_return_floors.contains_key(&begin.pid_tgid())
            && self.physical_return_floors.len() >= self.limits.thread_floors
        {
            let evidence = self.contradiction_evidence(key).or(Some(ordinal));
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::FloorExhausted),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::FloorExhausted);
        }
        let floor = self
            .physical_return_floors
            .entry(begin.pid_tgid())
            .or_default();
        if begin.pid_tgid() as u32 == 0 || begin.pid_tgid() >> 32 == 0 || begin.entry_ns() < *floor
        {
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::SequenceRegression),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::SequenceRegression);
        }
        self.floors.insert(begin.thread(), begin.sequence());
        if self.open.len() >= self.limits.open_calls {
            return self.refuse_begin(ordinal, &begin, image);
        }
        // One shared reservation owner (N1c): the open begin takes
        // its ticket before it lands. A full shared census refuses
        // exactly like a full open table.
        let charged = match &resource {
            Some(reservation) => self.ledger.charge_h8open_from_raw(
                ordinal,
                size_of::<OpenEntry>() as u64,
                reservation,
            ),
            None => self
                .ledger
                .charge_h8open(ordinal, size_of::<OpenEntry>() as u64),
        };
        if charged.is_err() {
            return self.refuse_begin(ordinal, &begin, image);
        }
        let inserted = identity_of_begin(&begin);
        // The replacing entry carries no S1-only subject.
        self.s1only_open.remove(&key);
        if let Some(old) = self.open.insert(
            key,
            OpenEntry {
                begin_ordinal: ordinal,
                image,
                function: begin.descriptor() - 1,
                begin,
                call_key: None,
                end: None,
                abandon: None,
                corroborated_return: None,
                negative_return: false,
                converted_ticket: None,
                converted_for: None,
                end_converted: false,
                raw_resource: resource,
                collected_origin: None,
                s1only_subject: None,
            },
        ) && old.converted_ticket.is_none()
        {
            self.retained_member_dec(identity_of_begin(&old.begin), RetainedMember::Open(key));
        }
        self.retained_member_inc(inserted, RetainedMember::Open(key));
        JournalDisposition::BeginAdmitted
    }

    pub(super) fn refuse_begin(
        &mut self,
        ordinal: u64,
        begin: &ValidatedJournalBegin,
        image: (u64, u64),
    ) -> JournalDisposition {
        if self.refused.len() >= self.limits.refused_begins {
            let key = (begin.thread(), begin.sequence());
            // Budget pressure evidences its window (a void past it
            // lifts the taint): only genuine contradictions taint
            // permanently.
            let evidence = self.contradiction_evidence(key).or(Some(ordinal));
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::RefusedOverflow),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::RefusedOverflow);
        }
        let refused = RefusedBegin::of_begin(ordinal, begin, image);
        self.retained_refused_inc(&refused);
        self.refused.edit().push(refused);
        JournalDisposition::BeginRefusedCapacity
    }

    pub(super) fn ingest_end(
        &mut self,
        ordinal: u64,
        end: ValidatedJournalEnd,
    ) -> JournalDisposition {
        let key = (end.thread(), end.sequence());
        let Some(entry) = self.open.get(&key) else {
            let image = end_image(&end);
            if self.is_tainted(image) {
                // On a tainted image the release is the taint working
                // as intended (a refused BEGIN or a dropped open):
                // consume the excuse without promoting, so exit-churn
                // terminals never revoke a shed-taint's lift. Without
                // an excuse the terminal is new evidence and promotes
                // (duplicates, foreign terminals). A descriptor-bearing
                // END whose function contradicts the released call is
                // likewise new evidence: it promotes with
                // EndBeginMismatch (revoking shed-only lift) instead of
                // disposing. Descriptor-less terminals (absent tail)
                // and matching functions still dispose. Excusing a
                // dropped state-changing terminal here stays safe: a
                // shed-taint lands only on images without journal
                // keys, birth and attestation refuse tainted images,
                // tainted BEGINs refuse, and the taint already
                // dropped every open and refused entry — the excused
                // terminal can neither prove a key nor open new
                // staging, and records ingest in ordinal order past
                // the taint. The lift purge still removes its
                // absence before the image goes clean.
                if let Some(released) = self.take_derived_absence(image, key) {
                    if end_tail_function(&end).is_some_and(|carried| carried != released) {
                        self.taint_image(
                            image,
                            TaintCause::Contradiction(JournalContradiction::EndBeginMismatch),
                        );
                        return JournalDisposition::Contradiction(
                            JournalContradiction::EndBeginMismatch,
                        );
                    }
                    self.contradictions.note(TaintCause::Contradiction(
                        JournalContradiction::TerminalBeforeBegin,
                    ));
                    return JournalDisposition::Contradiction(
                        JournalContradiction::TerminalBeforeBegin,
                    );
                }
                let evidence = self.contradiction_evidence(key);
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
                    evidence,
                );
                return JournalDisposition::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                );
            }
            // On a clean image a terminal with a recorded release
            // (a void wipe, a shed-taint drop) disposes when its
            // available immutable identity agrees: the release already
            // disclosed the loss, so a matching terminal is expected
            // fallout, never new taint evidence — regardless of return.
            // A descriptor-bearing END for another function is
            // independently checkable contradiction evidence and taints
            // with EndBeginMismatch instead; the void explains the
            // missing BEGIN, never the wrong function. Descriptor-less
            // terminals (absent tail) and ABANDONs carry no function to
            // check and still dispose. The disposed call never proves,
            // and the void retired the domain's live views, cleared its
            // bindings and bumped its generation, so a later create
            // reusing the handle mints a new object instead of naming
            // the destroyed key. The absence is consumed either way:
            // a second terminal for one key still promotes. Terminals
            // with no recorded release taint below. The lift purge
            // keeps removing state-changing absences before an image
            // goes clean, so a destroy that outlived a shed-taint plus
            // lift still taints there instead of riding the lift.
            if let Some(released) = self.take_derived_absence(image, key) {
                if end_tail_function(&end).is_some_and(|carried| carried != released) {
                    self.taint_image(
                        image,
                        TaintCause::Contradiction(JournalContradiction::EndBeginMismatch),
                    );
                    return JournalDisposition::Contradiction(
                        JournalContradiction::EndBeginMismatch,
                    );
                }
                self.contradictions.note(TaintCause::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                ));
                return JournalDisposition::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                );
            }
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin);
        };
        if self.image_taint_blocks(entry.image, *self.voided_through)
            && !call_establishes_object_proof(entry.function)
        {
            return JournalDisposition::Refused;
        }
        // Terminals for staged establishing calls ingest past a taint:
        // their BEGIN admitted above only for a fenced blocked image
        // (or staged before the taint landed), and staging the
        // terminal completes the proof a quarantine-end mint needs.
        // Abandons still refuse: a failed establishing call is not
        // proof, and its BEGIN sits open until a void wipes it.
        if entry.end.is_some() || entry.abandon.is_some() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::DuplicateTerminal),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::DuplicateTerminal);
        }
        if entry.begin.no_end() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::NoEndCompleted),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::NoEndCompleted);
        }
        if entry.corroborated_return.is_some() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::CallAndEnd),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::CallAndEnd);
        }
        if !end_agrees_with_begin(&entry.begin, &end) {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::EndBeginMismatch),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::EndBeginMismatch);
        }
        self.open.get_mut(&key).expect("open entry").end = Some(StagedEnd { ordinal, end });
        JournalDisposition::EndStaged
    }

    pub(super) fn ingest_abandon(
        &mut self,
        ordinal: u64,
        abandon: ValidatedJournalAbandon,
    ) -> JournalDisposition {
        let key = (abandon.thread(), abandon.sequence());
        let Some(entry) = self.open.get(&key) else {
            // Pre-BEGIN removals carry no staged custody to dispose; the
            // accompanying fault independently invalidates. Without a BEGIN
            // the key is unrepresentable, never silently absorbed.
            let image = (abandon.image_cookie(), abandon.image_exec());
            if self.take_derived_absence(image, key).is_some() {
                // The journal deliberately released this call's BEGIN:
                // keep the disposition and telemetry, but do not
                // promote to a permanent taint for it. (Abandons carry
                // no return; like END, the void's fence and named gap
                // already disclose the loss and the disposed call never
                // proves, so the arrival consumes blindly. The lift
                // purge keeps stripping state-changing shed absences
                // before an image goes clean.)
                self.contradictions.note(TaintCause::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                ));
                return JournalDisposition::Contradiction(
                    JournalContradiction::TerminalBeforeBegin,
                );
            }
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin);
        };
        if self.image_taint_blocks(entry.image, *self.voided_through) {
            return JournalDisposition::Refused;
        }
        if entry.end.is_some() || entry.abandon.is_some() {
            let image = entry.image;
            let evidence = self.contradiction_evidence(key);
            self.taint_image_at(
                image,
                TaintCause::Contradiction(JournalContradiction::DuplicateTerminal),
                evidence,
            );
            return JournalDisposition::Contradiction(JournalContradiction::DuplicateTerminal);
        }
        self.open.get_mut(&key).expect("open entry").abandon =
            Some(StagedAbandon { ordinal, abandon });
        JournalDisposition::AbandonStaged
    }

    /// One ordinary CALL against open and refused keys: at most one exact
    /// identity match corroborates a synchronous return; zero matches count
    /// toward completeness; ambiguity taints, never guesses. A match on an
    /// END-staged key is the producer's never-both violation in the other
    /// arrival order, so it taints; a match on an ABANDON-staged key
    /// corroborates in either arrival order (the seal only honors reason 9).
    pub(super) fn ingest_ordinary(
        &mut self,
        ordinal: u64,
        event: &p11scope_ebpf_common::Event,
    ) -> JournalDisposition {
        use p11scope_ebpf_common::event_type;
        if self.stopped || self.invalidated {
            return JournalDisposition::Refused;
        }
        if event.event_type != event_type::CALL || is_pending_rv(event.rv) {
            return JournalDisposition::OrdinaryCounted;
        }
        let mut matches = Vec::new();
        for (key, entry) in &self.open {
            if entry.corroborated_return.is_none()
                && ordinary_matches_begin(event, ordinal, &entry.begin, entry.begin_ordinal)
            {
                matches.push((*key, entry.image, entry.end.is_some()));
            }
        }
        let mut refused_matches = Vec::new();
        for (index, refused) in self.refused.iter().enumerate() {
            if refused.corroborated_return.is_none()
                && ordinary_matches_refused(event, ordinal, refused)
            {
                refused_matches.push(index);
            }
        }
        if matches.iter().any(|(_, _, ended)| *ended) {
            let evidenced: Vec<((u64, u64), Option<u64>)> = matches
                .iter()
                .map(|(key, image, _)| (*image, self.contradiction_evidence(*key)))
                .chain(
                    refused_matches
                        .iter()
                        .map(|index| (self.refused[*index].image, None)),
                )
                .collect();
            for (image, evidence) in evidenced {
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::CallAndEnd),
                    evidence,
                );
            }
            return JournalDisposition::Contradiction(JournalContradiction::CallAndEnd);
        }
        if matches.len() + refused_matches.len() > 1 {
            let evidenced: Vec<((u64, u64), Option<u64>)> = matches
                .iter()
                .map(|(key, image, _)| (*image, self.contradiction_evidence(*key)))
                .chain(
                    refused_matches
                        .iter()
                        .map(|index| (self.refused[*index].image, None)),
                )
                .collect();
            for (image, evidence) in evidenced {
                self.taint_image_at(
                    image,
                    TaintCause::Contradiction(JournalContradiction::AmbiguousReturn),
                    evidence,
                );
            }
            return JournalDisposition::Contradiction(JournalContradiction::AmbiguousReturn);
        }
        if let Some((key, _, _)) = matches.first() {
            let mut entry = self.open.get_mut(key).expect("matched open entry");
            entry.corroborated_return = Some(ordinal);
            entry.negative_return |=
                !super::state::return_leaves_no_lifecycle_effect(entry.function, event.rv);
            return JournalDisposition::ReturnObserved;
        }
        if let Some(index) = refused_matches.first() {
            self.refused.edit()[*index].corroborated_return = Some(ordinal);
            return JournalDisposition::ReturnObserved;
        }
        JournalDisposition::OrdinaryCounted
    }

    /// Whether one image is refused future proof: individually
    /// retained, or untracked past taint saturation (the conservative
    /// bounded fallback — an image whose taint could not be recorded
    /// is never silently admitted).
    pub(super) fn is_tainted(&self, image: (u64, u64)) -> bool {
        self.tainted_images.contains(&image)
            || (*self.taint_overflow && !self.sightings.contains_key(&image))
    }

    /// Taint one image permanently: attestation for it is refused, its keys'
    /// seals are refused, and its staged entries are disposed without proof.
    /// Retained history stays; only future proof for this image ends.
    /// The retained set is capped at the sighting bound; past it, the
    /// overflow latches, the image's sighting is dropped (future
    /// attestation refuses it as unknown), and its existing keys are
    /// tainted directly so their seals still refuse.
    /// Ingest contradiction telemetry for the stop disclosure (counts
    /// only): contradiction counts by kind plus the first taint's
    /// cause. No image identities.
    pub(crate) fn contradiction_diagnosis(&self) -> JournalContradictionDiagnosis {
        self.contradictions
    }

    /// Diagnostic-only (Task 0): count a dispose-side break, but only
    /// on a linked lane — an unlinked (S1-only) lane re-syncs without
    /// moving any fence, so its breaks are not voids. Saturating;
    /// instrumentation only, never authority.
    pub(super) fn note_break_dispose(&mut self) {
        if self
            .resource_producers
            .as_ref()
            .is_some_and(|producers| producers.journal_linked())
        {
            self.break_dispose = self.break_dispose.saturating_add(1);
        }
    }

    /// Diagnostic-only (Task 0): count an ingest-side break, linked
    /// lanes only (see note_break_dispose). Saturating; instrumentation
    /// only, never authority.
    pub(super) fn note_break_ingest(&mut self) {
        if self
            .resource_producers
            .as_ref()
            .is_some_and(|producers| producers.journal_linked())
        {
            self.break_ingest = self.break_ingest.saturating_add(1);
        }
    }

    /// Diagnostic-only (scope round): count a void that ended at least
    /// one Joint feed. The frame calls this once per void (deduped by
    /// fence and gap). Saturating; instrumentation only, never
    /// authority.
    pub(super) fn note_void_ended_joint_feed(&mut self) {
        self.voids_ended_joint_feed = self.voids_ended_joint_feed.saturating_add(1);
    }

    /// Diagnostic-only (Task 0): adopt a retired owner's event counters
    /// across joint-owner replacement. Global counters never reset; the
    /// per-key gauges are not carried (they recompute from this owner's
    /// own retained state on read). Instrumentation only, never
    /// authority.
    /// Diagnostic-only Joint re-entry counts: the run-global
    /// re-entry events. Counts only; instrumentation only, never
    /// authority.
    /// Current fallback pass clock (diagnostic row ordinals).
    pub(crate) fn fallback_pass_clock(&self) -> u64 {
        self.fallback_pass
    }

    pub(crate) fn joint_reentry_counts(&self) -> JointReentryCounts {
        JointReentryCounts {
            sibling_binds: self.reentry_sibling_binds,
            incarnations: self.reentry_incarnations,
            taint_lifts: self.reentry_taint_lifts,
            quarantine_ends: self.reentry_quarantine_ends,
            uses_quorums: self.reentry_uses_quorums,
        }
    }

    pub(crate) fn carry_joint_reentry_counts(&mut self, carried: &JointReentryCounts) {
        self.reentry_sibling_binds = carried.sibling_binds;
        self.reentry_incarnations = carried.incarnations;
        self.reentry_taint_lifts = carried.taint_lifts;
        self.reentry_quarantine_ends = carried.quarantine_ends;
        self.reentry_uses_quorums = carried.uses_quorums;
    }

    pub(crate) fn carry_joint_void_counts(&mut self, carried: &JointVoidCounts) {
        self.break_dispose = carried.break_dispose;
        self.break_ingest = carried.break_ingest;
        self.void_audit = carried.void_audit;
        self.void_resync = carried.void_resync;
        self.seal_below_fence = carried.seal_below_fence;
        self.audit_fault_changed_chain = carried.audit_fault_changed_chain;
        self.audit_fault_changed_reread = carried.audit_fault_changed_reread;
        self.audit_h3_loss = carried.audit_h3_loss;
        self.audit_discarded = carried.audit_discarded;
        self.audit_malformed = carried.audit_malformed;
        self.audit_counter_unprovable = carried.audit_counter_unprovable;
        self.audit_fault_unreadable = carried.audit_fault_unreadable;
        self.audit_resource_unavailable = carried.audit_resource_unavailable;
        self.audit_fault_absorbed_chain = carried.audit_fault_absorbed_chain;
        self.audit_fault_absorbed_reread = carried.audit_fault_absorbed_reread;
        self.voids_ended_joint_feed = carried.voids_ended_joint_feed;
    }

    /// Diagnostic-only (bootstrap arms): count one seal bootstrap refusal arm.
    /// Saturating; instrumentation only, never authority.
    pub(super) fn note_bootstrap_arm(&mut self, arm: SealBootstrapArm) {
        let counts = &mut self.seal_bootstrap;
        match arm {
            SealBootstrapArm::Take(refusal) => {
                let index = SealBootstrapCounts::take_index(refusal);
                if let Some(slot) = counts.take_failed.get_mut(index) {
                    *slot = slot.saturating_add(1);
                } else {
                    debug_assert!(false, "take arm index past its table");
                }
            }
            SealBootstrapArm::Reverify(refusal) => {
                let index = SealBootstrapCounts::reverify_index(refusal);
                if let Some(slot) = counts.reverify_failed.get_mut(index) {
                    *slot = slot.saturating_add(1);
                } else {
                    debug_assert!(false, "re-verify arm index past its table");
                }
            }
            SealBootstrapArm::Covers => {
                counts.covers_failed = counts.covers_failed.saturating_add(1);
            }
            SealBootstrapArm::Pin => {
                counts.pin_failed = counts.pin_failed.saturating_add(1);
            }
            SealBootstrapArm::Other => {
                counts.other_failed = counts.other_failed.saturating_add(1);
            }
        }
    }

    /// Diagnostic-only (bootstrap arms): adopt a retired owner's bootstrap-arm
    /// counters across joint-owner replacement. Instrumentation only,
    /// never authority.
    pub(crate) fn carry_seal_bootstrap_counts(&mut self, carried: &SealBootstrapCounts) {
        self.seal_bootstrap = *carried;
    }

    /// Diagnostic-only (bootstrap arms): snapshot the seal bootstrap refusal
    /// arms. Instrumentation only, never authority.
    pub(crate) fn seal_bootstrap_diagnosis(&self) -> SealBootstrapCounts {
        self.seal_bootstrap
    }

    /// Diagnostic-only (seal stages): count one seal-stage gate.
    /// Saturating; instrumentation only, never authority.
    pub(crate) fn note_seal_stage(&mut self, gate: SealStageGate) {
        let counts = &mut self.seal_stages;
        match gate {
            SealStageGate::DomainTainted => {
                counts.domain_tainted = counts.domain_tainted.saturating_add(1);
            }
            SealStageGate::ImageTainted => {
                counts.image_tainted = counts.image_tainted.saturating_add(1);
            }
            SealStageGate::DrainMismatch => {
                counts.drain_mismatch = counts.drain_mismatch.saturating_add(1);
            }
            SealStageGate::DomainEnded => {
                counts.domain_ended = counts.domain_ended.saturating_add(1);
            }
            SealStageGate::ClosureStale => {
                counts.closure_stale = counts.closure_stale.saturating_add(1);
            }
            SealStageGate::FrontierRegression => {
                counts.frontier_regression = counts.frontier_regression.saturating_add(1);
            }
            SealStageGate::BelowFence => {
                counts.below_fence = counts.below_fence.saturating_add(1);
            }
            SealStageGate::UnboundStaging => {
                counts.unbound_staging = counts.unbound_staging.saturating_add(1);
            }
            SealStageGate::AttributionPending => {
                counts.attribution_pending = counts.attribution_pending.saturating_add(1);
            }
            SealStageGate::ClaimUnmatched => {
                counts.claim_unmatched = counts.claim_unmatched.saturating_add(1);
            }
            SealStageGate::FreshBirthNoHistory => {
                counts.fresh_birth_no_history = counts.fresh_birth_no_history.saturating_add(1);
            }
            SealStageGate::FloorsPastFrontier => {
                counts.floors_past_frontier = counts.floors_past_frontier.saturating_add(1);
            }
            SealStageGate::AbandonReturnPending => {
                counts.abandon_return_pending = counts.abandon_return_pending.saturating_add(1);
            }
            SealStageGate::RefusedReturnPending => {
                counts.refused_return_pending = counts.refused_return_pending.saturating_add(1);
            }
            SealStageGate::H3Pending => {
                counts.h3_pending = counts.h3_pending.saturating_add(1);
            }
            SealStageGate::ModelRefused => {
                counts.model_refused = counts.model_refused.saturating_add(1);
            }
            SealStageGate::Success => {
                counts.success = counts.success.saturating_add(1);
            }
            SealStageGate::Stopped => {
                counts.stopped = counts.stopped.saturating_add(1);
            }
            SealStageGate::AdapterInvalidated => {
                counts.adapter_invalidated = counts.adapter_invalidated.saturating_add(1);
            }
            SealStageGate::ResourceUnavailable => {
                counts.resource_unavailable = counts.resource_unavailable.saturating_add(1);
            }
            SealStageGate::CutExhausted => {
                counts.cut_exhausted = counts.cut_exhausted.saturating_add(1);
            }
        }
    }

    /// Diagnostic-only (seal stages): adopt a retired owner's
    /// seal-stage counters across joint-owner replacement.
    /// Instrumentation only, never authority.
    pub(crate) fn carry_seal_stage_counts(&mut self, carried: &SealStageCounts) {
        // Gauges are recomputed at diagnosis; only counters carry.
        let gauges = (
            self.seal_stages.open_staged,
            self.seal_stages.refused_staged,
            self.seal_stages.claims_held,
        );
        self.seal_stages = *carried;
        self.seal_stages.open_staged = gauges.0;
        self.seal_stages.refused_staged = gauges.1;
        self.seal_stages.claims_held = gauges.2;
    }

    /// Diagnostic-only (seal stages): snapshot the per-stage seal
    /// gates with current staging gauges. Instrumentation only,
    /// never authority.
    pub(crate) fn seal_stage_diagnosis(&self) -> SealStageCounts {
        let mut counts = self.seal_stages;
        counts.open_staged = self.open.len() as u64;
        counts.refused_staged = self.refused.len() as u64;
        counts.claims_held = self.claim_counts as u64;
        counts
    }

    /// Diagnostic-only (Task 0 plus the scope-round split): snapshot
    /// the run-global event counters without scanning any key.
    /// Retirement adopts this; verbose diagnostics read the full
    /// diagnosis below. Instrumentation only, never authority.
    pub(crate) fn joint_void_counts(&self) -> JointVoidCounts {
        JointVoidCounts {
            break_dispose: self.break_dispose,
            break_ingest: self.break_ingest,
            void_audit: self.void_audit,
            void_resync: self.void_resync,
            seal_below_fence: self.seal_below_fence,
            audit_fault_changed_chain: self.audit_fault_changed_chain,
            audit_fault_changed_reread: self.audit_fault_changed_reread,
            audit_h3_loss: self.audit_h3_loss,
            audit_discarded: self.audit_discarded,
            audit_malformed: self.audit_malformed,
            audit_counter_unprovable: self.audit_counter_unprovable,
            audit_fault_unreadable: self.audit_fault_unreadable,
            audit_resource_unavailable: self.audit_resource_unavailable,
            audit_fault_absorbed_chain: self.audit_fault_absorbed_chain,
            audit_fault_absorbed_reread: self.audit_fault_absorbed_reread,
            voids_ended_joint_feed: self.voids_ended_joint_feed,
        }
    }

    /// Diagnostic-only Joint void telemetry (Task 0): break source
    /// counts, below-fence seal endings, and per-key gauges computed
    /// from retained state. Counts only; no identities. Readonly;
    /// instrumentation only, never authority.
    pub(crate) fn joint_void_diagnosis(&self) -> JointVoidDiagnosis {
        let mut refused = 0u64;
        let mut tainted = 0u64;
        let mut pending = 0u64;
        for (key, state) in &self.keys {
            if state.refused {
                refused = refused.saturating_add(1);
            }
            if state.tainted || self.is_tainted((key.cookie, key.exec)) {
                tainted = tainted.saturating_add(1);
            }
            if state.bootstraps.is_empty() {
                pending = pending.saturating_add(1);
            }
        }
        let counts = self.joint_void_counts();
        JointVoidDiagnosis {
            break_dispose: counts.break_dispose,
            break_ingest: counts.break_ingest,
            void_audit: counts.void_audit,
            void_resync: counts.void_resync,
            seal_below_fence: counts.seal_below_fence,
            audit_fault_changed_chain: counts.audit_fault_changed_chain,
            audit_fault_changed_reread: counts.audit_fault_changed_reread,
            audit_h3_loss: counts.audit_h3_loss,
            audit_discarded: counts.audit_discarded,
            audit_malformed: counts.audit_malformed,
            audit_counter_unprovable: counts.audit_counter_unprovable,
            audit_fault_unreadable: counts.audit_fault_unreadable,
            audit_resource_unavailable: counts.audit_resource_unavailable,
            audit_fault_absorbed_chain: counts.audit_fault_absorbed_chain,
            audit_fault_absorbed_reread: counts.audit_fault_absorbed_reread,
            voids_ended_joint_feed: counts.voids_ended_joint_feed,
            keys_total: self.keys.len() as u64,
            keys_refused: refused,
            keys_tainted: tainted,
            keys_pending: pending,
        }
    }

    /// End Joint after a linked stream broke while ingesting (keyrows
    /// C1): preserve staged unbounded abandonments first (they refuse
    /// their incarnations permanently), then fence the consumed
    /// history on every domain, invalidate the stream, and drop staged
    /// custody — refusing no key. Later seals re-prove above the
    /// recorded fence; nothing re-covers fenced history. The
    /// all-domain scope is kept: what is left after the break is a
    /// missing stream position, which is stream-wide. Test-only
    /// synchronous form: production drives the sliced stream
    /// recovery through the machine budget and yields.
    #[cfg(test)]
    pub(crate) fn void_ingest_break_inner(
        &mut self,
        model: &mut ObjectSemantics,
        gap: JournalGap,
    ) -> SealFailure {
        let failure = self.void_ingest_break_start(model, gap);
        while !self.void_ingest_break_poll(64).0 {}
        failure
    }

    /// Start the ingest-break void: fence and invalidate at once, start
    /// the staged sweep resumably. The caller drives
    /// `void_ingest_break_poll` until it completes before collecting.
    /// The returned failure is fenced but not yet published.
    pub(crate) fn void_ingest_break_start(
        &mut self,
        model: &mut ObjectSemantics,
        gap: JournalGap,
    ) -> SealFailure {
        let upper = self.consumed_through;
        let mut effects = self.preserve_abandonment_refusals(model, upper);
        effects
            .effects
            .extend(self.fence_void(model, upper).effects);
        self.invalidated = true;
        self.void_staged_start();
        // Bind future births at void time, like reject_audit: births
        // naming a cut below the void refuse even when their key did
        // not exist at the void, without waiting for the re-sync.
        let fenced = (*self.voided_through).max(upper);
        *self.voided_through.edit() = fenced;
        SealFailure {
            take_failed: None,
            scope: self.affected_failure_scope(),
            gap,
            effects,
            h3_voided: None,
            fence: Some(upper),
        }
    }

    /// Drive the ingest-break void's reservation sweep for at most
    /// `units` leaf units. Returns whether the sweep completed and the
    /// units spent.
    pub(crate) fn void_ingest_break_poll(&mut self, units: usize) -> (bool, usize) {
        self.void_staged_poll(units)
    }

    /// Whether any live key outside the stuck set claims this staged
    /// shape: such entries belong (at least in part) to a healthy
    /// session and a scoped wipe must keep them.
    pub(super) fn has_healthy_claimant(
        &self,
        shape: &StagedShape,
        stuck: &[JournalDomainKey],
    ) -> bool {
        self.claimants_naming(shape)
            .is_some_and(|claimants| claimants.keys().any(|key| !stuck.contains(key)))
    }

    pub(super) fn has_s1only_subjects(&self) -> bool {
        !self.s1only_open.is_empty()
    }

    /// Remove one open entry, keeping the S1-only subject index exact.
    pub(super) fn take_open(&mut self, native: JournalNativeKey) -> Option<OpenEntry> {
        let removed = self.open.remove(&native)?;
        if removed.s1only_subject.is_some() {
            self.s1only_open.remove(&native);
        }
        Some(removed)
    }

    /// Drop every open entry (a bulk free) and the S1-only subject index.
    pub(super) fn clear_open(&mut self) {
        self.open.clear();
        self.s1only_open.clear();
    }

    /// Whether every queued claim on this identity reports a return that
    /// leaves no lifecycle effect for `function` (the claim half of
    /// [`Self::abandonment_disposes_here`]).
    pub(super) fn queued_returns_neutral(&self, identity: &CallIdentity, function: u32) -> bool {
        self.claims.get(identity).is_none_or(|claimants| {
            claimants
                .values()
                .flat_map(|claims| claims.iter())
                .all(|claim| super::state::return_leaves_no_lifecycle_effect(function, claim.rv))
        })
    }

    /// One owed taint-overflow step (paid by the caller): mark the next
    /// key of the image past the adapter cursor, or close that image when
    /// its key list is exhausted. A cursor past every pending image wraps
    /// (no read). Marks are idempotent and the refusal already published
    /// at enqueue, so yielding between steps never double-applies.
    pub(super) fn taint_overflow_step(&mut self, _paid: Paid) {
        loop {
            if self.taint_overflow_pending.is_empty() {
                self.taint_overflow_after = None;
                return;
            }
            let Some((image, at)) =
                next_after(&self.taint_overflow_pending, self.taint_overflow_after)
                    .map(|(image, at)| (image, *at))
            else {
                self.taint_overflow_after = None;
                continue;
            };
            let key = self
                .image_keys
                .get(&image)
                .and_then(|listed| listed.get(at))
                .copied();
            let Some(key) = key else {
                self.taint_overflow_pending.remove(&image);
                self.taint_overflow_after = Some(image);
                if self.taint_overflow_pending.is_empty() {
                    self.taint_overflow_after = None;
                }
                return;
            };
            let lived = self.key_is_live(key);
            if let Some(state) = self.keys.edit().get_mut(&key) {
                state.tainted = true;
                self.note_tainted_mark(key);
            }
            self.claims_prune_dirty |= lived;
            self.taint_overflow_pending.insert(image, at + 1);
            return;
        }
    }

    /// Dispose one exact S1-only original: its own claim (when the paid
    /// decision could check it) leaves the store, its key records the
    /// original refusal, and its custody refunds.
    pub(super) fn dispose_s1only_original(&mut self, native: JournalNativeKey, with_claim: bool) {
        let Some(entry) = self.take_open(native) else {
            return;
        };
        let key = entry.s1only_subject.expect("selected original subject");
        if with_claim && let Some(Some(original)) = self.s1only_original_claim(&entry, key) {
            let claim = self
                .consume_claim(&identity_of_begin(&entry.begin), key)
                .expect("retained original own claim");
            assert_eq!(claim.admission, original.admission);
            assert_eq!(claim.return_ns, original.return_ns);
        }
        if let Some(state) = self.keys.edit().get_mut(&key) {
            state.s1only_original_refused = true;
        }
        self.ledger.release_h8open(entry.begin_ordinal);
    }

    #[cfg(test)]
    pub(crate) fn restrict_thread_floors_for_test(&mut self, limit: usize) {
        assert!(self.floors.is_empty() && self.physical_return_floors.is_empty());
        assert!(limit <= self.limits.thread_floors);
        self.limits.thread_floors = limit;
    }

    #[cfg(test)]
    pub(crate) fn proof_refused_for_test(&self, proof: JournalDomainProof) -> bool {
        self.keys
            .get(&proof.key)
            .is_some_and(|state| state.era == proof.era && state.refused)
    }

    /// A disposed/no-admission collection cannot convert an earlier terminal
    /// or release its claim. Real incomplete STARTs may await future END input;
    /// COMPLETE/ABANDON/ordinary-return and marked subjects require their
    /// original ingested or explicit loss consumer instead.
    pub(super) fn disposed_has_only_future_input(&self, frontier: ConsumptionOrdinal) -> bool {
        !self.has_s1only_subjects()
            && self.claim_counts == 0
            && !self.refused.iter().any(|entry| entry.cut <= frontier.0)
            && self.open.values().all(|entry| {
                entry.begin_ordinal <= frontier.0
                    && entry.raw_resource.as_ref().is_some_and(|resource| {
                        self.ledger.matches_unconverted_original(
                            entry.begin_ordinal,
                            resource,
                            None,
                        )
                    })
                    && entry.converted_ticket.is_none()
                    && entry.call_key.is_none()
                    && !entry.end_converted
                    && entry.end.is_none()
                    && entry.abandon.is_none()
                    && entry.corroborated_return.is_none()
            })
    }

    /// Read every marked physical owner before reserving/taking H3 or
    /// changing the model. A marker never excuses an incomplete, converted,
    /// foreign or colliding original; only its exact own claim may remain.
    pub(super) fn s1only_subjects_are_owned(&self, frontier: ConsumptionOrdinal) -> bool {
        self.s1only_subject_mismatch_detail(frontier).is_none()
    }

    /// First failing audit conjunct for a marked S1-only subject, if
    /// any: the same checks as [`Self::s1only_subjects_are_owned`], in
    /// the same order, naming the disagreement instead of refusing
    /// silently. The mark read a subset of these (no frontier bounds,
    /// the admitted reservation instead of the entry's, fingerprint
    /// shape instead of event shape), so the label tells the next
    /// soak which side's premise broke. Diagnostic only: a re-read
    /// of live state, never authority.
    pub(crate) fn s1only_subject_mismatch_detail(
        &self,
        frontier: ConsumptionOrdinal,
    ) -> Option<&'static str> {
        self.open.values().find_map(|entry| {
            let key = entry.s1only_subject?;
            let (Some(end), Some(origin), Some(resource)) =
                (entry.end, entry.collected_origin, entry.raw_resource)
            else {
                return Some("end_origin_resource");
            };
            if entry.image != (key.cookie, key.exec) {
                return Some("image");
            }
            if origin.position() > frontier.0 {
                return Some("origin_frontier");
            }
            if end.ordinal > frontier.0 {
                return Some("end_frontier");
            }
            if !end_agrees_with_begin(&entry.begin, &end.end) {
                return Some("end_begin");
            }
            if !event_names_shape(&shape_of_entry(entry), &end.end.payload_base().event) {
                return Some("event_shape");
            }
            if entry.call_key.is_some() {
                return Some("call_key");
            }
            if entry.converted_ticket.is_some() {
                return Some("converted_ticket");
            }
            if entry.converted_for.is_some() {
                return Some("converted_for");
            }
            if entry.end_converted {
                return Some("end_converted");
            }
            if entry.abandon.is_some() {
                return Some("abandon");
            }
            if entry.corroborated_return.is_some() {
                return Some("corroborated_return");
            }
            if self.s1only_original_claim(entry, key).is_none() {
                return Some("claim");
            }
            if !self
                .ledger
                .matches_unconverted_original(entry.begin_ordinal, &resource, None)
            {
                return Some("ledger");
            }
            None
        })
    }

    /// One bulk original negative. A retained exact key has a durable refusal
    /// tombstone; an unbound subject still taints its image conservatively.
    /// Freeze the complete retained domain union before state/model changes.
    /// Claimed sibling rows remain H8-owned for bounded fallback; only the
    /// exact S1Only originals (with at most their own claim) are disposed here.
    pub(super) fn refuse_s1only_subjects(
        &mut self,
        model: &mut ObjectSemantics,
    ) -> Option<(SealFailure, Option<u64>)> {
        if !self.has_s1only_subjects() {
            return None;
        }
        // Audit preflight paid for at most keys.len() domains: the cursor
        // collects the union by sorted unique insertion, then refuses it,
        // then disposes the exact originals, one row per unit.
        let ticket = self.issue_rejection(RecoveryMode::S1Only, true, None);
        let mut failure = SealFailure {
            take_failed: None,
            scope: SealFailure::deferred_scope(),
            gap: JournalGap::DomainTainted,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
        };
        let pending = (!self.settle_inline(model, ticket, &mut failure)).then_some(ticket);
        Some((failure, pending))
    }

    /// Attribute one staged fingerprint under a sealing key. Every
    /// staged call converts only under its key's admission claim —
    /// including under a sole live key, which does not prove a sole
    /// provider instance. A sole live claim converts here, a sibling's
    /// claim (or solely dead claims) skips, and no claim — or a live
    /// collision — waits.
    pub(super) fn attribute_call(
        &self,
        key: JournalDomainKey,
        shape: &StagedShape,
        live: &[JournalDomainKey],
    ) -> CallAttribution {
        self.attribute_call_by(key, shape, |claimant| live.contains(claimant))
    }

    /// [`Self::attribute_call`] with the liveness test supplied (an
    /// indexed lookup in a frozen sorted live set, for the doom cursor).
    pub(super) fn attribute_call_by(
        &self,
        key: JournalDomainKey,
        shape: &StagedShape,
        is_live: impl Fn(&JournalDomainKey) -> bool,
    ) -> CallAttribution {
        let mut mine = false;
        let mut sibling = false;
        let mut dead = false;
        if let Some(claimants) = self.claimants_naming(shape) {
            for (claimant, ordinals) in claimants {
                if ordinals.is_empty() {
                    continue;
                }
                if *claimant == key {
                    mine = true;
                } else if is_live(claimant) {
                    sibling = true;
                } else {
                    dead = true;
                }
            }
        }
        match (mine, sibling, dead) {
            (true, false, _) => CallAttribution::Mine,
            (false, true, _) | (false, false, true) => CallAttribution::Sibling,
            _ => CallAttribution::Unclaimed,
        }
    }

    /// The claimants that may attribute one staged entry: its identity's
    /// claims, only when every claim there names the entry (the
    /// producer's rewrite rules against the BEGIN, exact against a staged
    /// END). A claim on the same entry-time identity that reports a return
    /// this entry cannot have made is a different call: no claimant
    /// attributes, so the entry stays Unclaimed and the seal ends
    /// `ClaimUnmatched` (a second claim on the identity would taint); it
    /// holds only while no claim sits on the identity.
    pub(super) fn claimants_naming(
        &self,
        shape: &StagedShape,
    ) -> Option<&BTreeMap<JournalDomainKey, VecDeque<AdmittedJournalClaim>>> {
        let claimants = self.claims.get(&shape.identity)?;
        claimants
            .values()
            .flatten()
            .all(|claim| claim_names_shape(shape, claim))
            .then_some(claimants)
    }

    /// Whether any live-or-dead claim, naming the entry or not, sits on
    /// one entry-time identity: the conservative test for "unclaimed".
    pub(super) fn identity_claimed(&self, identity: &CallIdentity) -> bool {
        self.claims
            .get(identity)
            .is_some_and(|claimants| claimants.values().any(|claims| !claims.is_empty()))
    }
}
