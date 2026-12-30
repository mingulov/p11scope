//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/ingest.rs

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
pub(in crate::semantics_objects::journal) fn disposes_unclaimable_original(function: u32) -> bool {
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

/// Whether an unknown call may have freed a handle for another object, or
/// changed the object behind one. Opening sessions, logging in, searching and
/// creating only give handles out, and a function the journal does not follow
/// takes none that is in use. A return that names an invalid handle or session
/// tells of an end that was not seen.
pub(crate) fn call_may_free_a_handle(function: u32, rv: u64) -> bool {
    endpoint_class(function) == Some(EndpointClass::ModeledAffecting)
        && !found_the_library_started(function, rv)
        && !call_leaves_key_history_whole(function, rv)
        && !(only_gives_handles_out(function)
            && super::super::super::state::return_leaves_no_lifecycle_effect(function, rv))
}

/// A `C_Initialize` that only learned that the library runs already.
fn found_the_library_started(function: u32, rv: u64) -> bool {
    pkcs11_types::CkRv(rv) == pkcs11_types::CkRv::CRYPTOKI_ALREADY_INITIALIZED
        && usize::try_from(function)
            .ok()
            .and_then(pkcs11_module::function_name)
            == Some("C_Initialize")
}

fn only_gives_handles_out(function: u32) -> bool {
    use p11scope_ebpf_common::lifecycle;
    use p11scope_ebpf_common::object_policy::{ObjectAction, object_descriptor};
    if let Some(descriptor) = object_descriptor(function) {
        return matches!(
            descriptor.action,
            ObjectAction::Create
                | ObjectAction::Copy
                | ObjectAction::Generate
                | ObjectAction::GeneratePair
                | ObjectAction::Derive
                | ObjectAction::Unwrap
                | ObjectAction::Encapsulate
                | ObjectAction::Decapsulate
                | ObjectAction::Find
        );
    }
    usize::try_from(function)
        .ok()
        .and_then(pkcs11_module::function_name)
        .and_then(crate::kinds::descriptor)
        .is_some_and(|slot| {
            matches!(
                slot.lifecycle,
                lifecycle::OPEN_SESSION
                    | lifecycle::LOGIN
                    | lifecycle::FIND_INIT
                    | lifecycle::FIND_FINAL
            )
        })
}

/// Whether a call without its original may be passed while the history of its
/// keys goes on: neither the function nor what it returned can change what a
/// handle or a session names afterwards.
pub(crate) fn call_leaves_key_history_whole(function: u32, rv: u64) -> bool {
    disposes_unclaimable_original(function)
        && super::super::super::state::return_leaves_no_lifecycle_effect(function, rv)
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
    if super::super::state::is_modeled_function(function) {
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
pub(in crate::semantics_objects::journal) fn call_establishes_object_proof(function: u32) -> bool {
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
