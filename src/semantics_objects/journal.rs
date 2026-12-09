//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Sealed object-journal authority (H8): the private consumer that turns the
//! inactive journal wire into proven model inputs.
//!
//! This child owns the frozen effect-neutral S1 vocabulary, the finite
//! ABANDON reason-to-disposition matrix, the retained-cursor consumer
//! (frontier/audit), endpoint closure, birth witnesses and the sealed
//! prefix H9 consumes. It produces sealed authority, never public object
//! rows: conversion into the existing model lives here, projection stays
//! with H9.
//!
//! The native producer is inactive: no BPF root emits journal records, so
//! every ingest below consumes Session-decoded bytes plus Session-owned
//! audit evidence, never live ring state. Slices land in order: vocabulary
//! and disposition first, then ingest/terminal matching, then frontier and
//! capacity, then closure and bootstrap.
//!
//! Provenance: the internal object-journal bootstrap plan.
//! Privacy: raw handles, words, cuts and keys stay in the model's private
//! newtypes; this module adds no target-memory read, pointer output or
//! capture beyond allowlist v1/v2 and the six approved v3 attributes.

#[path = "journal/joint_audit.rs"]
pub(crate) mod joint_audit;
#[path = "joint_driver.rs"]
pub(crate) mod joint_driver;
pub(in crate::semantics_objects) mod leaves;
#[cfg(test)]
mod native_producer_tests;
mod reservations;
pub(crate) use reservations::LeafBudget;
#[cfg(all(test, p11scope_journal_roots))]
mod root_proof_tests;
mod seal_inputs;
mod seal_replay;
use seal_inputs::{OpenTable, Tracked};
use seal_replay::ReplayPreparation;
pub(crate) use seal_replay::{SealBatchDelivery, SealReplayPhase, SealReplayStep};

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
fn disposes_unclaimable_original(function: u32) -> bool {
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
fn call_establishes_object_proof(function: u32) -> bool {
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

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;

use super::credit::{Credit, Paid};

use p11scope_ebpf_common::ImageIdentity;
use p11scope_ebpf_common::MAX_DESCRIPTORS;
use p11scope_ebpf_common::capture;
use p11scope_ebpf_common::object_journal::{
    JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, JournalRecord, ValidatedJournalAbandon,
    ValidatedJournalBegin, ValidatedJournalEnd,
};
use p11scope_ebpf_common::object_policy::SafeAttributeKind;

use super::{
    AttrObservation, AttributeList, CallKey, CallToken, CompleteInputPrefix, CompletedFact,
    FieldValue, FindResult, HandleInput, MechanismEvidence, ObjectDomain, ObjectEffect,
    ObjectEffects, ObjectGap, ObjectSemantics, OriginFact, QueryStatus, RefCut, ResultSlot,
    SessionHandle,
};
use crate::attach::capture::NativeDomainId;
use crate::discovery::caller_registry::instance_input::{AdmittedInstanceCall, PlainS1Cause};

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

/// Injectable journal bounds. [`JournalLimits::policy`] is the H8 proposal:
/// 4,096 open plus completed-unsettled calls, 16,448 capture-lifetime
/// thread floors, 1,024 refused begins awaiting a bound, 8,192 domain keys,
/// 16,448 image birth sightings. Marker admissions (16,384) arrive with the
/// native marker experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JournalLimits {
    pub(crate) open_calls: usize,
    pub(crate) thread_floors: usize,
    pub(crate) refused_begins: usize,
    pub(crate) domain_keys: usize,
    pub(crate) image_sightings: usize,
}

impl JournalLimits {
    pub(crate) const fn policy() -> Self {
        Self {
            // One claim per staged slot: open H8 calls share the
            // MAX_UNSETTLED_STAGED ticket space (H9 §89), so the
            // journal holds what the staging ledger admits (raised
            // 1,024 to 4,096 with it; refused_begins is a separate
            // population and stays).
            open_calls: 4_096,
            thread_floors: 16_448,
            refused_begins: 1_024,
            // One domain key per occupant plus headroom: the room's
            // 4,096 begins plus held associations exceed 4,096
            // (raised to 8,192 with MAX_UNSETTLED_STAGED).
            domain_keys: 8_192,
            image_sightings: 16_448,
        }
    }
}

/// Unsettled payloads across the whole capture (H9 §89): at most
/// 4,096 open H8 calls, staged H9 payloads and prospective key
/// associations share one logical ticket space. The H9 staging
/// bound mirrors this ceiling; the [`StagingLedger`] enforces it
/// across all feeds. Raised 1,024 to 4,096 (measured: sustained
/// 10k/s holds ~3,080 unsettled at ~300 ms seal delay; the 1,024
/// table closed quanta early and fragmented flow; raises never
/// lower a limit, OD29).
pub(crate) const MAX_UNSETTLED_STAGED: usize = 4_096;

#[path = "journal/ledger.rs"]
mod ledger;
pub(in crate::semantics_objects) use ledger::ExistingReservation;
pub(crate) use ledger::{
    LedgerMintCursor, LedgerRefusal, LedgerReleaseCursor, MintStepOutcome, StagedResourceOrigin,
    StagingLedger,
};

// ---------------------------------------------------------------------------
// Sealed primitives: only the adapter mints these
// ---------------------------------------------------------------------------

/// One checked immutable consumption ordinal in reservation-consumption
/// order over the retained drain. Minted only by collection; the only path
/// to a production [`RefCut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ConsumptionOrdinal(u64);

impl ConsumptionOrdinal {
    /// Test-only ordinal mint: cache-key twins need distinct
    /// frontiers without collecting quanta.
    #[cfg(test)]
    pub(crate) fn for_test(value: u64) -> Self {
        Self(value)
    }

    pub(in crate::semantics_objects) fn cut(self) -> u64 {
        self.0
    }
}

/// One checked nonrecycled call ticket from the reservation owner. Minted
/// only by the adapter; the only path to a production [`CallKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct JournalTicket(u64);

impl JournalTicket {
    pub(in crate::semantics_objects) fn key(self) -> u64 {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Sealed domain identity: only actual H3 admission proves these
// ---------------------------------------------------------------------------

/// One journal-tracked incarnation key: the native domain tag, the H3-bound
/// caller, the exact image (task cookie plus exec id), the H3 router,
/// and the journal-minted incarnation. Keys are never removed until
/// the adapter drops, so a refused or ended incarnation is never
/// silently reborn under the same key; instead, a dead void-fenced
/// binding mints the next incarnation (same binding, fresh state and
/// model domain) for post-void re-entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::semantics_objects) struct JournalDomainKey {
    domain_tag: u64,
    caller: u32,
    cookie: u64,
    exec: u64,
    router: u64,
    incarnation: u32,
}

impl JournalDomainKey {
    /// The key's image (task cookie plus exec id).
    pub(in crate::semantics_objects) fn image(&self) -> (u64, u64) {
        (self.cookie, self.exec)
    }

    /// Whether two keys name the same admission binding (same domain,
    /// caller, image and router), whatever their incarnations.
    pub(in crate::semantics_objects) fn same_binding(&self, other: &Self) -> bool {
        self.domain_tag == other.domain_tag
            && self.caller == other.caller
            && self.cookie == other.cookie
            && self.exec == other.exec
            && self.router == other.router
    }
}

/// The first entry of an ordered map past `after` (`None` starts at the
/// first): the resumable cursor read every recovery phase shares.
fn next_after<K: Ord + Copy, V>(map: &BTreeMap<K, V>, after: Option<K>) -> Option<(K, &V)> {
    match after {
        None => map.iter().next(),
        Some(last) => map
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .map(|(key, value)| (*key, value))
}

/// The first member of an ordered set past `after`.
fn next_member_after<K: Ord + Copy>(set: &BTreeSet<K>, after: Option<K>) -> Option<K> {
    match after {
        None => set.iter().next(),
        Some(last) => set
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .copied()
}

/// Production domain proof: a key plus the adapter-tracked initialization
/// era, built only from actual H3 admission evidence. The only path to a
/// production [`ObjectDomain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JournalDomainProof {
    key: JournalDomainKey,
    era: u64,
}

impl JournalDomainProof {
    /// The proof key's bound image (B2: the unattributed row's image).
    pub(in crate::semantics_objects) fn key_image(&self) -> (u64, u64) {
        (self.key.cookie, self.key.exec)
    }
}

/// One admitted call's journal-attribution shape: the exact overlap
/// between H3's admitted facts and a staged BEGIN's wire scalars (plus
/// the image both sides bind). Original Event duration reconstructs
/// the exact retained START timestamp; physical thread and attested slot
/// distinguish same-shaped invocations. Return time stays claim-side
/// until checked against an END and advanced into its physical fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CallFingerprint {
    pub(crate) image: (u64, u64),
    pub(crate) function: u32,
    pub(crate) pid_tgid: u64,
    pub(crate) entry_ns: u64,
    pub(crate) slot: u32,
    pub(crate) session: u64,
    pub(crate) mechanism: u64,
    pub(crate) capture: u32,
    pub(crate) slot_id: u64,
    pub(crate) flags: u64,
    pub(crate) user_type: u32,
}

fn fingerprint_matches_event(
    fingerprint: &CallFingerprint,
    event: &p11scope_ebpf_common::Event,
) -> bool {
    fingerprint.image == (event.image.task_cookie, event.image.exec_id)
        && fingerprint.pid_tgid == event.pid_tgid
        && event.duration_ns != 0
        && Some(fingerprint.entry_ns) == event.ts_ns.checked_sub(event.duration_ns)
        && fingerprint.slot == event.slot
        && fingerprint.session == event.session
        && fingerprint.mechanism == event.mechanism
        && fingerprint.capture == event.capture
        && fingerprint.slot_id == event.slot_id
        && fingerprint.flags == event.flags
        && fingerprint.user_type == event.user_type
}

impl CallFingerprint {
    /// The entry-invariant part: the words a staged BEGIN already holds
    /// exactly as the H0 return reports them.
    pub(crate) fn identity(&self) -> CallIdentity {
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
}

/// One invocation's entry-invariant identity: image, function, physical
/// thread, exact entry time, attested slot and the slot-id/flags/user-type
/// words that the return path never rewrites. Physical thread plus entry
/// time make it unique per invocation, so it keys the claim store. The
/// return-enriched words (session, mechanism, capture) are NOT part of
/// it: a BEGIN carries their entry-time values while the claim carries
/// the returned ones, and the two are checked against each other by the
/// producer's rewrite rules (`returned_words_agree`), never by equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CallIdentity {
    image: (u64, u64),
    function: u32,
    pid_tgid: u64,
    entry_ns: u64,
    slot: u32,
    slot_id: u64,
    flags: u64,
    user_type: u32,
}

#[cfg(test)]
impl CallIdentity {
    /// A scripted identity for cursor unit tests (no wire meaning).
    pub(crate) fn scripted_for_test(word: u64) -> Self {
        Self {
            image: (word, word),
            function: word as u32,
            pid_tgid: word,
            entry_ns: word,
            slot: word as u32,
            slot_id: word,
            flags: word,
            user_type: word as u32,
        }
    }
}

/// One stop-loss head recorded for counted-loss disposal (r4): the
/// verification saw a staged admission it cannot replay at stop, so
/// head consumption disposes it instead. Keyed by admission in the
/// cursor (B5); the native and identity locate the retained entry
/// and claims even after an ambiguous sibling consumed the shared
/// native first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) struct StopLossHead {
    pub native: JournalNativeKey,
    pub identity: CallIdentity,
    /// Several claims or keys share this entry: consumption drains
    /// whatever claims remain without asserting admission order.
    pub ambiguous: bool,
}

/// One planned stop-loss release (B4): the verification walk
/// classified a stale or unclaimed open; the apply phase runs the
/// disposal only after validation passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) struct PlannedStopRelease {
    pub native: JournalNativeKey,
    pub identity: CallIdentity,
    pub kind: PlannedStopReleaseKind,
}

/// What one planned release does at apply time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) enum PlannedStopReleaseKind {
    /// Claimed but unstaged: release silently (already counted).
    Stale,
    /// Unclaimed, sole-bound image, in-frame: dispose and count
    /// under this consumer.
    Attributed,
    /// Unclaimed, multi-bound or post-frontier: dispose and count
    /// caller-less per image (B2).
    Unattributed,
}

/// How head consumption drains one consumed head's claims: exact
/// heads assert their single claim's admission; tolerant heads
/// (ambiguous or native-less difference) drain whatever remains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadConsumeMode {
    Exact,
    Tolerant,
}

/// One of my claims' staged linkage for the stop split: which
/// admission staged, and whether its binding holds.
struct StopStagedAdmission {
    admission: u64,
    shape_ok: bool,
    ledger_ok: bool,
    fingerprint_ok: bool,
}

/// Every predicate input the stop split reads for one open entry.
/// Gathered once per entry; decided purely by
/// [`Self::decide_stop_original`].
struct StopOriginalEvidence {
    /// Non-empty claims under my key.
    my_claims: usize,
    /// Distinct keys with non-empty claims for this shape.
    claiming_keys: usize,
    /// My claims' admissions staged for this feed, with linkage.
    staged: Vec<StopStagedAdmission>,
    end_present: bool,
    image_ok: bool,
    /// Another disposer owns this entry (conversion or S1-only).
    owner_marked: bool,
    abandon: bool,
    corroborated: bool,
    raw_present: bool,
    begin_past_frontier: bool,
    end_past_frontier: bool,
    end_agrees: bool,
    ts_ok: bool,
    floors_ok: bool,
    origin_ok: bool,
    bounds_ok: bool,
    key_live: bool,
    me_bound: bool,
    bound_total: usize,
}

/// One open entry's stop disposition (r4 B1 split).
#[derive(Debug, Clone, PartialEq, Eq)]
enum StopOriginalOutcome {
    /// Verified complete: replay this admission.
    Complete(u64),
    /// Counted loss: dispose these staged admissions.
    Loss {
        admissions: Vec<u64>,
        ambiguous: bool,
    },
    /// Claimed but unstaged: release silently (already counted).
    Stale,
    /// Unclaimed, sole-bound in-frame image: dispose and count
    /// under this consumer.
    UnclaimedAttributed,
    /// Unclaimed, multi-bound or post-frontier: dispose and count
    /// caller-less per image.
    UnclaimedImage,
    /// No claim under my key: untouched, uncounted.
    Outside,
    /// My claims exist but another owner, an abandon, or a dead
    /// key keeps this path hands-off: untouched, uncounted.
    Skip,
}

/// The entry-time words of one staged BEGIN (open or capacity-refused)
/// that the return path may rewrite, with the descriptor and layout that
/// decide which rewrites are legitimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntryWords {
    descriptor: u32,
    session: u64,
    session_status: u8,
    mechanism: u64,
    capture: u32,
    layout: u8,
}

impl EntryWords {
    fn of_begin(begin: &ValidatedJournalBegin) -> Self {
        Self {
            descriptor: begin.descriptor(),
            session: begin.session_word(),
            session_status: begin.session_status(),
            mechanism: begin.entry_mechanism(),
            capture: begin.capture(),
            layout: begin.layout(),
        }
    }
}

/// The return-time words of one completed invocation (END, preserved
/// CALL or H0 admission) that the producer may have rewritten, plus the
/// return value that decides which rewrites it may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReturnedWords {
    session: u64,
    mechanism: u64,
    capture: u32,
    rv: u64,
}

impl ReturnedWords {
    fn of_event(event: &p11scope_ebpf_common::Event) -> Self {
        Self {
            session: event.session,
            mechanism: event.mechanism,
            capture: event.capture,
            rv: event.rv,
        }
    }

    fn of_fingerprint(fingerprint: &CallFingerprint, rv: u64) -> Self {
        Self {
            session: fingerprint.session,
            mechanism: fingerprint.mechanism,
            capture: fingerprint.capture,
            rv,
        }
    }
}

/// One staged entry as attribution sees it: its identity, its entry-time
/// words and, once staged, its END's returned words (a claim must report
/// that same return exactly).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) struct StagedShape {
    identity: CallIdentity,
    entry: EntryWords,
    end: Option<ReturnedWords>,
}

/// One staged BEGIN in the retained census. An open entry is named by
/// its native key (its shape gains an END while staged); a refused
/// BEGIN by its shape, which never changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetainedMember {
    Open(JournalNativeKey),
    Refused(StagedShape),
}

/// One admitted invocation claim. `returned` keeps the H0 admission's full
/// return-time fingerprint and `rv` its return value: END corroboration
/// stays exact against them, and BEGIN attribution checks them through
/// the producer's rewrite rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdmittedJournalClaim {
    admission: u64,
    return_ns: u64,
    returned: CallFingerprint,
    rv: u64,
}

/// Whether one admitted return (its full fingerprint and rv) is the
/// return of one staged entry: the same entry-invariant identity, entry
/// words the producer could have rewritten into these returned words, and
/// (once the END is staged) exactly the END's own returned words.
fn fingerprint_names_shape(shape: &StagedShape, fingerprint: &CallFingerprint, rv: u64) -> bool {
    let returned = ReturnedWords::of_fingerprint(fingerprint, rv);
    fingerprint.identity() == shape.identity
        && returned_words_agree(&shape.entry, &returned)
        && shape.end.is_none_or(|end| end == returned)
}

fn claim_names_shape(shape: &StagedShape, claim: &AdmittedJournalClaim) -> bool {
    fingerprint_names_shape(shape, &claim.returned, claim.rv)
}

/// Whether one completed return event (END payload, preserved CALL or
/// collected H0 original) is the return of one staged entry: exact
/// identity including the reconstructed entry time, the producer's
/// rewrite rules for the enriched words, and the staged END's words
/// exactly once an END is staged.
fn event_names_shape(shape: &StagedShape, event: &p11scope_ebpf_common::Event) -> bool {
    let returned = ReturnedWords::of_event(event);
    let identity = &shape.identity;
    identity.image == (event.image.task_cookie, event.image.exec_id)
        && identity.pid_tgid == event.pid_tgid
        && event.duration_ns != 0
        && Some(identity.entry_ns) == event.ts_ns.checked_sub(event.duration_ns)
        && identity.slot == event.slot
        && identity.slot_id == event.slot_id
        && identity.flags == event.flags
        && identity.user_type == event.user_type
        && returned_words_agree(&shape.entry, &returned)
        && shape.end.is_none_or(|end| end == returned)
}

/// One staged entry's attribution under a sealing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallAttribution {
    /// Sole live claim is this key (or this key is the sole live key
    /// for the image, whose admission completeness the H3-disposition
    /// gate covers): convertible here.
    Mine,
    /// Another key owns this entry (a live sibling's claim, or solely
    /// dead claims): skipped by this seal, never converted here.
    Sibling,
    /// No claim names this entry, or two live keys collide on it:
    /// the seal waits rather than attribute.
    Unclaimed,
}

impl JournalDomainProof {
    /// Whether this proof supersedes an older proof as a reseed
    /// target: the same admission binding at a strictly newer
    /// incarnation. A sibling instance's proof (another router or
    /// caller) never supersedes: it names another feed, never this
    /// feed's next incarnation.
    pub(crate) fn reseed_supersedes(&self, old: &Self) -> bool {
        self.key.same_binding(&old.key) && self.key.incarnation > old.key.incarnation
    }

    pub(crate) fn matches_admitted(&self, admitted: &AdmittedInstanceCall) -> bool {
        let (native, image, router, caller) = admitted.journal_binding();
        self.key.domain_tag == native.journal_tag()
            && self.key.cookie == image.task_cookie
            && self.key.exec == image.exec_id
            && self.key.router == router.get()
            && self.key.caller == caller.0
    }
    pub(in crate::semantics_objects) fn domain(&self) -> ObjectDomain {
        ObjectDomain::from_sealed_parts(
            u64::from(self.key.caller),
            self.key.cookie,
            self.key.domain_tag,
            self.key.router,
            self.era,
            self.key.incarnation,
        )
    }

    /// The sealed domain identity for cross-module proof comparison
    /// (the birth association's drain-doom pre-check mirrors the
    /// drain's same-domain gate through this).
    pub(crate) fn object_domain(&self) -> ObjectDomain {
        self.domain()
    }

    /// Tests-only proof: the birth association's drain-doom decision
    /// table pins same, superseding, foreign and era-moved proofs
    /// through this. Production proofs come only from H3 admission
    /// evidence.
    #[cfg(test)]
    pub(crate) fn scripted_for_test(
        cookie: u64,
        exec: u64,
        router: u64,
        caller: u32,
        domain_tag: u64,
        incarnation: u32,
        era: u64,
    ) -> Self {
        Self {
            key: JournalDomainKey {
                domain_tag,
                caller,
                cookie,
                exec,
                router,
                incarnation,
            },
            era,
        }
    }

    /// Tests-only superseding proof: the same admission binding at the
    /// next incarnation, mimicking the fresh incarnation a void-fenced
    /// death mints. The mint itself is pinned at the adapter (void
    /// fenced dead bindings mint); this poses the proof it produces
    /// for the birth association's stuck-bar pressure cell, which
    /// cannot drive a real death through its two-quantum fixture.
    #[cfg(test)]
    pub(crate) fn superseding_for_test(&self) -> Self {
        Self {
            key: JournalDomainKey {
                incarnation: self.key.incarnation.saturating_add(1),
                ..self.key
            },
            era: self.era,
        }
    }

    /// Tests-only read of the proof key's incarnation.
    #[cfg(test)]
    pub(crate) fn incarnation_for_test(&self) -> u32 {
        self.key.incarnation
    }
}

/// One image's birth evidence: its first consumed ordinal in any form
/// and its first affecting ordinal (any journal record, or an ordinary
/// record naming a modeled, negative-only or unclassified function).
/// Ordinary records naming proved-irrelevant functions observe the image
/// without affecting it; a fork sighting of a child image always counts
/// as affecting (inherited provider state). Consumed-history facts:
/// voids never clear them. Exec-marker novelty stays strict (a fenced
/// past is still a past); the reseed fallback may attach-birth the
/// same image at/above the fence, and its seal still refuses staged
/// history the cut does not cover.
#[derive(Debug, Clone, Copy)]
struct ImageSighting {
    first_seen: u64,
    first_affecting: Option<u64>,
}

/// Which rule mints a binding's next incarnation (see
/// [`JournalAdapter::successor_mint_rule`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuccessorRule {
    /// A fenced dead key with recorded dead-frame grounding.
    Death,
    /// New post-fence object proof ends the binding's quarantine.
    QuarantineEnd,
}

/// One key's attribution of its image's staged history at a frontier.
/// Death evidence for one dead journal key, kept outside the
/// size-pinned per-key state (only dead keys hold an entry): which
/// deaths were recorded and whether any refusal grounds in a
/// capable frame. A fresh incarnation mints only for recorded
/// deaths on a fenced key, never past a capable frame, and never
/// for test-posed flags without an entry. No ordinals: the dead key
/// never seals again, births cut at the current frontier, and claims
/// gate conversion, so a mint re-examines nothing regardless of when
/// the death landed relative to the fence.
#[derive(Debug, Default)]
struct JournalDeathMarks {
    /// Refusal grounding: capable frame (never mints) or dead frame.
    refused_capable: Option<bool>,
    /// Tainted (its confusion does not transfer domains).
    tainted: bool,
    /// Clean close.
    ended: bool,
    /// The proof-destroying fallback close that fenced this key, if
    /// any (see [`JournalAdapter::fence_destroyed_proof`]).
    fallback: Option<FallbackFenceMark>,
    /// The begin ordinal of a call that began at or below the
    /// predecessor's fallback fence and had not returned by it, and
    /// so refused this successor's birth (`BootstrapMismatch`): a
    /// straddler of that close, never attributed. This key's own
    /// fallback close counts it as its own field (see
    /// [`FallbackFenceDecision::straddlers`]).
    straddler: Option<u64>,
    /// The refusing seal stopped at its deciding mismatch with rows it
    /// never paid for still staged: more straddlers may sit there, so
    /// the close names its count as a lower bound
    /// ([`FallbackFenceDecision::straddlers_at_least`]).
    straddlers_unscanned: bool,
}

/// One proof-destroying fallback close's fence on a dead key: the
/// close's frontier (the key's own fence, and the floor every
/// successor birth cuts at or above), the length of the unproductive
/// successor chain it ends, and the passes left before a successor
/// may mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FallbackFence {
    pub(crate) fence: u64,
    pub(crate) chain: u32,
    pub(crate) wait: u32,
}

/// The stored form of a [`FallbackFence`]: the wait is kept as the
/// adapter Births-pass count at which it ends
/// ([`JournalAdapter::fallback_pass`]), so serving a pass is one
/// counter step and never visits the retained marks (INV-2: a pass
/// pays one unit however many fences are retained).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FallbackFenceMark {
    fence: u64,
    chain: u32,
    expires_at: u64,
}

/// What one proof-destroying fallback close decided (see
/// [`JournalAdapter::fence_destroyed_proof`]): the typed record the
/// close discloses as one gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FallbackFenceDecision {
    /// The close's frontier: the closed key's fence and the floor
    /// every successor birth must cut at or above.
    pub(crate) fence: u64,
    /// Consecutive successors that died without ever sealing (not
    /// even an empty seal; zero: this key sealed, or was not such a
    /// successor).
    pub(crate) chain: u32,
    /// Passes before a successor may mint (zero: at once).
    pub(crate) backoff_passes: u32,
    /// Whether the death rule may mint past this key once it is dead:
    /// false when a refusal already grounds in a capable frame, which
    /// never mints (the binding then waits for quarantine-end proof).
    /// It names key-level death-rule eligibility only: an image taint
    /// still governs every later bind (`ImageTainted`, named there).
    pub(crate) successor_allowed: bool,
    /// Calls that began at or below the predecessor's fallback fence,
    /// returned after it and refused this key's birth: straddlers of
    /// the earlier close, never attributed. Named here beside the
    /// close's replayed or disposed `calls` (which may include it), so
    /// the loss names its cause instead of folding silently into this
    /// close's count. A seal stops at its first birth mismatch, so at
    /// most one per key: the exact count within the rows the seal
    /// paid for.
    pub(crate) straddlers: u32,
    /// The refusing seal stopped at its mismatch with rows past its
    /// charge unvisited, so `straddlers` is a lower bound: the gap
    /// prints `straddlers>=N` instead of an exact `straddlers=N`. Never
    /// an undercount presented as exact.
    pub(crate) straddlers_at_least: bool,
}

impl FallbackFenceDecision {
    /// The gap reason for this close, with the calls it disposed.
    pub(crate) fn gap_reason(&self, calls: u64) -> String {
        format!(
            "install_segment_fallback_fenced calls={calls} fence={} chain={} backoff_passes={} successor={} straddlers{}{}",
            self.fence,
            self.chain,
            self.backoff_passes,
            if self.successor_allowed {
                "minted"
            } else {
                "capable_frame"
            },
            if self.straddlers_at_least { ">=" } else { "=" },
            self.straddlers
        )
    }
}

/// The successor backoff after `chain` consecutive unproductive
/// successors: zero for none, else [`RESEED_COOLDOWN_PASSES`] doubled
/// per further one, never beyond its square (finite: a backoff always
/// ends, so the binding stays recoverable).
fn fallback_backoff_passes(chain: u32) -> u32 {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES as UNIT;
    if chain == 0 {
        return 0;
    }
    let doublings = chain - 1;
    let ceiling = UNIT.saturating_mul(UNIT);
    if doublings >= 32 {
        return ceiling;
    }
    UNIT.saturating_mul(1u32 << doublings.min(31)).min(ceiling)
}

/// Whether one unclaimed staged call's END sits at an H0 position the
/// audit shows already disposed: clean H3 coverage through it, no pending
/// floor at or below it, and below the allocation watermark. Admission
/// files the claim when it disposes the position, so a disposed position
/// without a claim can never gain one. A scripted audit without a
/// watermark (zero) never qualifies.
fn admission_disposed_unclaimed(entry: &OpenEntry, audit: &JournalAuditReceipt) -> bool {
    let (Some(_), Some(origin)) = (entry.end, entry.collected_origin) else {
        return false;
    };
    let position = origin.position();
    let H3DispositionEvidence::Clean {
        staged_max,
        pending_floor,
    } = audit.h3
    else {
        return false;
    };
    staged_max >= position
        && pending_floor.is_none_or(|floor| floor > position)
        && position < audit.h0_below
}

/// Per-key adapter state: the current era, refusal stickiness, model
/// registration, the bootstrap cuts and bounded-loss uppers that gate
/// later seals, and the void fence (history at or below it is explicitly
/// lost, so later proof resumes at or above it).
#[derive(Debug, Default)]
struct JournalDomainState {
    era: u64,
    refused: bool,
    /// A genuinely marked S1Only original was disposed for this retained
    /// exact key. This negative provenance survives image-independent voids;
    /// it never restores a live key, changes its era or authorizes a seal.
    s1only_original_refused: bool,
    tainted: bool,
    era_ended: bool,
    /// A seal of this key settled a qualified successful `C_Finalize`
    /// that left nothing unfinished (the model's completed domain). The
    /// era is completed history: a later seal with nothing new for this
    /// key succeeds empty instead of refusing `DomainEnded`.
    era_completed: bool,
    sealed_through: u64,
    bootstraps: BTreeMap<u64, u64>,
    /// The maximum recorded bounded-loss upper for this key. The fence
    /// needs the max alone, so no per-loss vector is retained.
    bounded_upper: Option<u64>,
    void_fence: u64,
    model_registered: bool,
}

// ---------------------------------------------------------------------------
// Fault audit seam
// ---------------------------------------------------------------------------

/// Finite checked-fault read failure. Any failure withholds proof; it never
/// reads as a clean zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FaultReadError {
    Unreadable,
    /// The cell exceeds the u32 domain: saturated, permanently disabling
    /// proof for this adapter.
    Saturated,
}

/// The checked-fault epoch reader the seal audits. Production reads the
/// session's mmapable fault cell through the existing instance maps; tests
/// script an equivalent cell. A read/CAS error is not a clean audit.
pub(crate) trait FaultEpoch {
    fn fault_epoch(&self) -> Result<u64, FaultReadError>;
}

impl FaultEpoch for crate::attach::InstanceMaps<'_> {
    fn fault_epoch(&self) -> Result<u64, FaultReadError> {
        let epoch = self.fault().map_err(|_| FaultReadError::Unreadable)?;
        if epoch > u64::from(u32::MAX) {
            return Err(FaultReadError::Saturated);
        }
        Ok(epoch)
    }
}

// ---------------------------------------------------------------------------
// Ingest records and dispositions
// ---------------------------------------------------------------------------

/// One journal record with its Session-owned consumption ordinal. Built
/// only by collection over the retained drain, in delivery order.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditedJournalRecord {
    ordinal: ConsumptionOrdinal,
    record: JournalRecord,
}

impl AuditedJournalRecord {
    /// Collection-only constructor: the ingest assigns the ordinal.
    fn collected(ordinal: ConsumptionOrdinal, record: JournalRecord) -> Self {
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

/// Why one image was tainted: an ingest contradiction, a
/// negative-only invalidation, a sighting failure, an
/// other-caller refusal, or a seal-time claim gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaintCause {
    Contradiction(JournalContradiction),
    NegativeOnlyInvalidated,
    SightingFailure,
    OtherCallerRefused,
    ClaimAmbiguity,
    ClaimUnmatched,
    UnclaimedInvalidation,
}

impl TaintCause {
    /// Frozen snake_case name for diagnostics.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Contradiction(kind) => kind.label(),
            Self::NegativeOnlyInvalidated => "negative_only_invalidated",
            Self::SightingFailure => "sighting_failure",
            Self::OtherCallerRefused => "other_caller_refused",
            Self::ClaimAmbiguity => "claim_ambiguity",
            Self::ClaimUnmatched => "claim_unmatched",
            Self::UnclaimedInvalidation => "unclaimed_invalidation",
        }
    }
}

/// Diagnostic-only ingest-taint telemetry: contradiction counts by
/// kind plus the first taint's cause. Global counts and one frozen
/// label only — no image identities; disclosed beside the stop
/// line while stage timings are requested, never a contract.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalContradictionDiagnosis {
    pub(crate) duplicate_begin: u64,
    pub(crate) terminal_before_begin: u64,
    pub(crate) duplicate_terminal: u64,
    pub(crate) sequence_regression: u64,
    pub(crate) no_end_completed: u64,
    pub(crate) end_begin_mismatch: u64,
    pub(crate) call_and_end: u64,
    pub(crate) ambiguous_return: u64,
    pub(crate) floor_exhausted: u64,
    pub(crate) refused_overflow: u64,
    pub(crate) unclosed_endpoint: u64,
    pub(crate) negative_only_invalidated: u64,
    pub(crate) sighting_failure: u64,
    pub(crate) other_caller_refused: u64,
    pub(crate) claim_ambiguity: u64,
    pub(crate) claim_unmatched: u64,
    pub(crate) unclaimed_invalidation: u64,
    /// Total contradiction events, including re-taints of one image.
    pub(crate) events: u64,
    pub(crate) first_cause: &'static str,
}

impl Default for JournalContradictionDiagnosis {
    fn default() -> Self {
        Self {
            duplicate_begin: 0,
            terminal_before_begin: 0,
            duplicate_terminal: 0,
            sequence_regression: 0,
            no_end_completed: 0,
            end_begin_mismatch: 0,
            call_and_end: 0,
            ambiguous_return: 0,
            floor_exhausted: 0,
            refused_overflow: 0,
            unclosed_endpoint: 0,
            negative_only_invalidated: 0,
            sighting_failure: 0,
            other_caller_refused: 0,
            claim_ambiguity: 0,
            claim_unmatched: 0,
            unclaimed_invalidation: 0,
            events: 0,
            first_cause: "none",
        }
    }
}

impl JournalContradictionDiagnosis {
    pub(crate) fn note(&mut self, cause: TaintCause) {
        self.events = self.events.saturating_add(1);
        if self.first_cause == "none" {
            self.first_cause = cause.label();
        }
        match cause {
            TaintCause::Contradiction(JournalContradiction::DuplicateBegin) => {
                self.duplicate_begin = self.duplicate_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin) => {
                self.terminal_before_begin = self.terminal_before_begin.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::DuplicateTerminal) => {
                self.duplicate_terminal = self.duplicate_terminal.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::SequenceRegression) => {
                self.sequence_regression = self.sequence_regression.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::NoEndCompleted) => {
                self.no_end_completed = self.no_end_completed.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::EndBeginMismatch) => {
                self.end_begin_mismatch = self.end_begin_mismatch.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::CallAndEnd) => {
                self.call_and_end = self.call_and_end.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::AmbiguousReturn) => {
                self.ambiguous_return = self.ambiguous_return.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::FloorExhausted) => {
                self.floor_exhausted = self.floor_exhausted.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::RefusedOverflow) => {
                self.refused_overflow = self.refused_overflow.saturating_add(1);
            }
            TaintCause::Contradiction(JournalContradiction::UnclosedEndpoint) => {
                self.unclosed_endpoint = self.unclosed_endpoint.saturating_add(1);
            }
            TaintCause::NegativeOnlyInvalidated => {
                self.negative_only_invalidated = self.negative_only_invalidated.saturating_add(1);
            }
            TaintCause::SightingFailure => {
                self.sighting_failure = self.sighting_failure.saturating_add(1);
            }
            TaintCause::OtherCallerRefused => {
                self.other_caller_refused = self.other_caller_refused.saturating_add(1);
            }
            TaintCause::ClaimAmbiguity => {
                self.claim_ambiguity = self.claim_ambiguity.saturating_add(1);
            }
            TaintCause::ClaimUnmatched => {
                self.claim_unmatched = self.claim_unmatched.saturating_add(1);
            }
            TaintCause::UnclaimedInvalidation => {
                self.unclaimed_invalidation = self.unclaimed_invalidation.saturating_add(1);
            }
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

/// Diagnostic-only seal bootstrap refusal arms: which
/// bootstrap check refused a seal. Counts only; no identities, paths
/// or payloads. Disclosed on stderr when verbose text is requested,
/// never a contract and never part of reports. Instrumentation only:
/// it changes no Joint decision, seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SealBootstrapCounts {
    /// Fresh-evidence takes that failed, by refusal variant (see
    /// `take_arm_name` for the slot order).
    pub(crate) take_failed: [u64; SealBootstrapCounts::TAKE_ARMS],
    /// Birth re-verifications that failed, by refusal variant (see
    /// `reverify_arm_name` for the slot order).
    pub(crate) reverify_failed: [u64; SealBootstrapCounts::REVERIFY_ARMS],
    /// Seals refused because the birth cut does not cover retained
    /// staged history for the key.
    pub(crate) covers_failed: u64,
    /// Seals refused on a pinned-cut mismatch (rebirth above a
    /// different cut for the same key-era).
    pub(crate) pin_failed: u64,
    /// Seals refused at any other bootstrap-mismatch arm (missing
    /// key, era mismatch, stream-cut rejection, cut above frontier).
    pub(crate) other_failed: u64,
}

impl SealBootstrapCounts {
    /// Take-failure slots: one per `BirthObservationRefusal`
    /// variant. A new variant extends this count, the name table and
    /// the index match together (the index match is exhaustive, so a
    /// new variant fails to compile until it is placed).
    pub(crate) const TAKE_ARMS: usize = 25;
    /// Re-verify-failure slots: one per `BirthRefusal` variant,
    /// with the same extend-together rule.
    pub(crate) const REVERIFY_ARMS: usize = 8;
    /// Take-failure slot names in index order.
    const TAKE_ARM_NAMES: [&'static str; Self::TAKE_ARMS] = [
        "CurrentPartition",
        "StreamCut",
        "AbsenceHistory",
        "MarkerNotReady",
        "LatchTripped",
        "SpentExhausted",
        "CustodyLost",
        "AttachmentMismatch",
        "MarkerPublished",
        "RowUnreadable",
        "BindingMismatch",
        "GenerationMismatch",
        "AppearanceForeign",
        "AppearanceNotAdvanced",
        "AppearanceRejected",
        "NegativeFenceMismatch",
        "RetainedWitnessMismatch",
        "EpochDrift",
        "CaptureDrift",
        "WitnessStale",
        "TakeDeadline",
        "SessionBorrowed",
        "Stopped",
        "AuthorityExhausted",
        "CoverageFailed",
    ];
    /// Re-verify-failure slot names in index order.
    const REVERIFY_ARM_NAMES: [&'static str; Self::REVERIFY_ARMS] = [
        "ImageTainted",
        "ImageUnknown",
        "ClosureStale",
        "NoveltyBroken",
        "AbsenceUnproven",
        "EvidenceMismatch",
        "BelowVoidFence",
        "AttachHistoryBroken",
    ];

    /// Slot for one take-failure refusal (exhaustive: a new variant
    /// must take a slot here and a name above).
    pub(crate) fn take_index(refusal: crate::attach::BirthObservationRefusal) -> usize {
        use crate::attach::BirthObservationRefusal::*;
        match refusal {
            CurrentPartition => 0,
            StreamCut => 1,
            AbsenceHistory => 2,
            MarkerNotReady => 3,
            LatchTripped => 4,
            SpentExhausted => 5,
            CustodyLost => 6,
            AttachmentMismatch => 7,
            MarkerPublished => 8,
            RowUnreadable => 9,
            BindingMismatch => 10,
            GenerationMismatch => 11,
            AppearanceForeign => 12,
            AppearanceNotAdvanced => 13,
            AppearanceRejected => 14,
            NegativeFenceMismatch => 15,
            RetainedWitnessMismatch => 16,
            EpochDrift => 17,
            CaptureDrift => 18,
            WitnessStale => 19,
            TakeDeadline => 20,
            SessionBorrowed => 21,
            Stopped => 22,
            AuthorityExhausted => 23,
            CoverageFailed => 24,
        }
    }

    /// Slot for one re-verify refusal (exhaustive, same rule).
    pub(crate) fn reverify_index(refusal: BirthRefusal) -> usize {
        use BirthRefusal::*;
        match refusal {
            ImageTainted => 0,
            ImageUnknown => 1,
            ClosureStale => 2,
            NoveltyBroken => 3,
            AbsenceUnproven => 4,
            EvidenceMismatch => 5,
            BelowVoidFence => 6,
            AttachHistoryBroken => 7,
        }
    }

    /// Name of one take-failure slot (`None` past the table: a
    /// misplaced index prints nothing rather than panicking).
    pub(crate) fn take_arm_name(index: usize) -> Option<&'static str> {
        Self::TAKE_ARM_NAMES.get(index).copied()
    }

    /// Name of one re-verify-failure slot (same fail-soft rule).
    pub(crate) fn reverify_arm_name(index: usize) -> Option<&'static str> {
        Self::REVERIFY_ARM_NAMES.get(index).copied()
    }

    /// Total failed takes across all refusal variants.
    pub(crate) fn take_failed_total(&self) -> u64 {
        self.take_failed
            .iter()
            .fold(0u64, |total, count| total.saturating_add(*count))
    }

    /// Total failed re-verifications across all refusal variants.
    pub(crate) fn reverify_failed_total(&self) -> u64 {
        self.reverify_failed
            .iter()
            .fold(0u64, |total, count| total.saturating_add(*count))
    }
}

/// Diagnostic-only per-stage seal counts: which gate refused,
/// waited, passed or stopped a seal, plus successes and current
/// staging gauges. Every seal attempt that reaches staging
/// adjudication lands in exactly one gate; attempts refused before
/// it are counted elsewhere, never here: collection-audit voids
/// (`Fault*`, `Malformed`, `CounterUnprovable`, `H3Loss`,
/// `H3Exhausted`, `Discarded`, `IngestBreakLoss`, plus audit-level
/// `H3Pending`, `ClosureStale` and `ResourceUnavailable` — whose
/// staging-adjudication twins count stage gates instead) in the
/// void/failure telemetry, and bootstrap mismatches per arm in
/// `SealBootstrapCounts` (a below-fence resumption carries the
/// `BootstrapMismatch` gap but has its own stage gate). Counts only;
/// no identities, paths or payloads. Disclosed on stderr when
/// verbose text is requested, never a contract and never part of
/// reports. Instrumentation only: it changes no Joint decision,
/// seal, fence or gap.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SealStageCounts {
    pub(crate) domain_tainted: u64,
    pub(crate) image_tainted: u64,
    pub(crate) drain_mismatch: u64,
    pub(crate) domain_ended: u64,
    pub(crate) closure_stale: u64,
    pub(crate) frontier_regression: u64,
    pub(crate) below_fence: u64,
    pub(crate) unbound_staging: u64,
    pub(crate) attribution_pending: u64,
    pub(crate) claim_unmatched: u64,
    pub(crate) fresh_birth_no_history: u64,
    pub(crate) floors_past_frontier: u64,
    pub(crate) abandon_return_pending: u64,
    pub(crate) refused_return_pending: u64,
    pub(crate) h3_pending: u64,
    pub(crate) model_refused: u64,
    pub(crate) success: u64,
    pub(crate) stopped: u64,
    pub(crate) adapter_invalidated: u64,
    pub(crate) resource_unavailable: u64,
    pub(crate) cut_exhausted: u64,
    pub(crate) open_staged: u64,
    pub(crate) refused_staged: u64,
    pub(crate) claims_held: u64,
}

/// One seal-stage gate (diagnostic-only): counted by
/// `JournalAdapter::note_seal_stage`, never authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealStageGate {
    DomainTainted,
    ImageTainted,
    DrainMismatch,
    DomainEnded,
    ClosureStale,
    FrontierRegression,
    BelowFence,
    UnboundStaging,
    AttributionPending,
    ClaimUnmatched,
    FreshBirthNoHistory,
    FloorsPastFrontier,
    AbandonReturnPending,
    RefusedReturnPending,
    H3Pending,
    ModelRefused,
    Success,
    Stopped,
    AdapterInvalidated,
    /// A seal-time convert shortfall (missing H8 reservation), not an
    /// audit-void resource refusal (which stays in void telemetry).
    ResourceUnavailable,
    /// A `u64::MAX` floor increment with no successor. The seal's
    /// floor inputs never exceed the consumed frontier, so this is
    /// unreachable end to end; the gate exists so the line stays
    /// exhaustive.
    CutExhausted,
}

/// One seal bootstrap refusal arm (diagnostic-only): counted by
/// `JournalAdapter::note_bootstrap_arm`, never authority.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SealBootstrapArm {
    /// The fresh-evidence take failed with this refusal.
    Take(crate::attach::BirthObservationRefusal),
    /// Birth re-verification failed with this refusal.
    Reverify(BirthRefusal),
    /// The birth cut does not cover retained staged history.
    Covers,
    /// A pinned-cut mismatch for the key-era.
    Pin,
    /// Any other bootstrap-mismatch arm.
    Other,
}

/// Why a seal attempt answered `BoundNotReady` (internal diagnostics
/// and the frame's future-input decision; never authority).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealWait {
    None,
    UnboundStaging,
    AttributionPending,
    /// A fresh birth whose key has no staged call of its own above the
    /// birth cut inside this frontier: only the caller's future calls
    /// can ground it, so an immutable frame can never seal it.
    FreshBirthNoHistory,
    FloorsPastFrontier,
    AbandonReturnPending,
    RefusedReturnPending,
}

/// Finite seal/audit refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalGap {
    FaultChanged,
    FaultUnreadable,
    FaultSaturated,
    Malformed,
    /// A cumulative reader counter regressed or saturated; the lost
    /// history bound cannot be established from this audit.
    CounterUnprovable,
    /// Resource custody could not retain an original invocation or a
    /// required physical role. This is separate from malformed wire/loss.
    ResourceUnavailable,
    H3Pending,
    H3Loss,
    AdapterInvalidated,
    DomainTainted,
    ImageTainted,
    FrontierRegression,
    BootstrapMismatch,
    /// A required terminal or capacity bound is not yet established within
    /// this frontier: staged inputs are kept for a later seal, nothing is
    /// published, and no proof is voided.
    BoundNotReady,
    ModelRefused,
    DomainEnded,
    ClosureStale,
    Stopped,
    /// The collection's Session drain is not the proof's: history
    /// collected through one Session never seals under another's key.
    /// A wiring refusal, not a loss: nothing is voided.
    DrainMismatch,
    /// The H0 allocator is exhausted: no future history can certify.
    /// The adapter stops permanently.
    H3Exhausted,
    /// The retained reader consumed kernel-discarded reservations
    /// during the collection: lost history voids the seal.
    Discarded,
    /// A required strict cut increment overflowed the cut space:
    /// `u64::MAX` has no successor, so no fence above it can be
    /// derived. The seal refuses explicitly instead of saturating
    /// into a vacuous re-seal; staged inputs are kept.
    CutExhausted,
    /// A staged entry no admission claim can ever name: a claim on its
    /// own entry-time identity reports a return it cannot have made,
    /// two entries share one entry-time identity, or its END's H0
    /// position was disposed (clean H3 coverage) without a claim. The
    /// image is tainted; the seal ends named instead of waiting.
    ClaimUnmatched,
    /// A linked stream broke while ingesting: the void fenced the
    /// consumed history as an explicitly lost interval (no key
    /// refused) and dropped staged custody. Later seals re-prove
    /// above the recorded fence; nothing re-covers fenced history.
    IngestBreakLoss,
    /// Ruling O6-2b: a quantum collected before any journal key existed
    /// was disposed without an admission (a request closed it before
    /// any admission bound a grant). Its interval is fenced as loss and
    /// every call still open in it is counted, named loss, never
    /// attributed; the images keep no permanent taint and re-enter
    /// Joint at the next admission that binds above the fence.
    PregrantNonAdmission,
    /// The same pre-key disposal for a capacity or terminal loss.
    PregrantRawLoss,
}

impl JournalGap {
    /// Frozen snake_case name for disclosures (`joint_seal_<label>_<class>`).
    /// Never the `Debug` spelling: renaming a variant must not change
    /// published output.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::FaultChanged => "fault_changed",
            Self::FaultUnreadable => "fault_unreadable",
            Self::FaultSaturated => "fault_saturated",
            Self::Malformed => "malformed",
            Self::CounterUnprovable => "counter_unprovable",
            Self::ResourceUnavailable => "resource_unavailable",
            Self::H3Pending => "h3_pending",
            Self::H3Loss => "h3_loss",
            Self::AdapterInvalidated => "adapter_invalidated",
            Self::DomainTainted => "domain_tainted",
            Self::ImageTainted => "image_tainted",
            Self::FrontierRegression => "frontier_regression",
            Self::BootstrapMismatch => "bootstrap_mismatch",
            Self::BoundNotReady => "bound_not_ready",
            Self::ModelRefused => "model_refused",
            Self::DomainEnded => "domain_ended",
            Self::ClosureStale => "closure_stale",
            Self::Stopped => "stopped",
            Self::DrainMismatch => "drain_mismatch",
            Self::H3Exhausted => "h3_exhausted",
            Self::Discarded => "discarded",
            Self::CutExhausted => "cut_exhausted",
            Self::ClaimUnmatched => "claim_unmatched",
            Self::IngestBreakLoss => "ingest_break_loss",
            Self::PregrantNonAdmission => "pregrant_nonadmission",
            Self::PregrantRawLoss => "pregrant_raw_loss",
        }
    }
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
fn derive_model_floors(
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
struct OpenEntry {
    begin_ordinal: u64,
    image: (u64, u64),
    function: u32,
    begin: ValidatedJournalBegin,
    call_key: Option<CallKey>,
    end: Option<StagedEnd>,
    abandon: Option<StagedAbandon>,
    corroborated_return: Option<u64>,
    /// Whether a return already observed for this invocation (the
    /// corroborating ordinary CALL, or the admitted claim at conversion,
    /// where the claim leaves the store) carried negative authority:
    /// evidence an abandonment's per-call disposal must not erase (see
    /// [`JournalAdapter::abandonment_disposes_here`]). A flag, so the
    /// retained entry keeps its charged layout.
    negative_return: bool,
    converted_ticket: Option<CallToken>,
    converted_for: Option<JournalDomainKey>,
    end_converted: bool,
    /// Resource-only lineage from this exact retained native invocation.
    raw_resource: Option<ledger::ExistingReservation>,
    /// The actual END's H0 allocation survives while that original remains
    /// in H8, including a real refresh-stash handoff into a later quantum.
    collected_origin: Option<joint_driver::CollectedCallOrigin>,
    /// Exact admitted S1Only subject retained before registry staging. The
    /// original END/origin/reservation above remain the only physical owner;
    /// this association permits a later bulk negative, never conversion.
    s1only_subject: Option<JournalDomainKey>,
}

#[derive(Debug, Clone, Copy)]
struct StagedEnd {
    ordinal: u64,
    end: ValidatedJournalEnd,
}

#[derive(Debug, Clone, Copy)]
struct StagedAbandon {
    ordinal: u64,
    abandon: ValidatedJournalAbandon,
}

/// One consumed but unrepresentable BEGIN (reservation full): its cut and
/// identity are retained for a later lost-outcome bound or seal refusal.
/// Never silently dropped below its bound.
#[derive(Debug, Clone, Copy)]
struct RefusedBegin {
    cut: u64,
    image: (u64, u64),
    pid_tgid: u64,
    function: u32,
    slot: u32,
    session: u64,
    mechanism: u64,
    slot_id: u64,
    user_type: u32,
    capture: u32,
    flags: u64,
    entry_ns: u64,
    /// Entry session status and layout: they decide which return
    /// rewrites a later CALL or claim may legitimately carry.
    session_status: u8,
    layout: u8,
    corroborated_return: Option<u64>,
}

impl RefusedBegin {
    fn of_begin(cut: u64, begin: &ValidatedJournalBegin, image: (u64, u64)) -> Self {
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

    fn identity(&self) -> CallIdentity {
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

    fn shape(&self) -> StagedShape {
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

/// Test-only per-claim cost phases for the phase trace (the
/// s1-rate-loss phase-trace approach, kept behind this test-only switch).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestCostPhase {
    Claim,
}

/// One test-only phase-trace sample: the phase and its duration.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestPhaseSample {
    pub(crate) phase: TestCostPhase,
    pub(crate) duration_ns: u64,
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

/// One scoped void in progress: the owner drives it slice by slice
/// through the machine budget, yielding when the budget exhausts
/// and resuming on the next Idle tick. Cursors make every phase
/// resumable; custody releases exactly once (entries leave the open
/// map as they release, fences take maxima, taints stick), so a
/// stop/yield interleave never double-applies.
pub(crate) struct ScopedRecovery {
    /// The taken break scope (domains to fence, images to wipe).
    /// Empty for stream recoveries, which fence and wipe everything.
    pub(in crate::semantics_objects) scope: ScopedWatchdogBreak,
    /// Whether this recovery voids the whole stream (classify wipes
    /// every entry, the fence covers every key) rather than one
    /// stuck session.
    pub(in crate::semantics_objects) stream: bool,
    /// What the recovery does past its shared phases: a watchdog or
    /// ingest-break void, or one deferred adapter rejection (see
    /// [`RecoveryMode`]).
    pub(in crate::semantics_objects) mode: RecoveryMode,
    /// Consumed upper at recovery start (fence cut).
    pub(in crate::semantics_objects) upper: u64,
    /// Prepaid failure storage bound and its lease (held across
    /// slices until the failure publishes). Deferred rejections carry
    /// none: their frame (or raw disposal) already prepaid the failure.
    pub(in crate::semantics_objects) bytes: usize,
    pub(in crate::semantics_objects) lease: Option<crate::semantics_edge::resources::ResourceLease>,
    /// Accumulated preserve + fence effects for the void failure.
    pub(in crate::semantics_objects) effects: ObjectEffects,
    /// Stream failure scope, accumulated in key order as the
    /// all-keys fence visits each key (scoped recoveries scope
    /// from their break instead).
    pub(in crate::semantics_objects) stream_scope: Vec<ObjectDomain>,
    /// Exact wipe membership, built by classification.
    pub(in crate::semantics_objects) wiped_open: BTreeSet<JournalNativeKey>,
    pub(in crate::semantics_objects) wiped_refused: BTreeSet<CallIdentity>,
    /// Preservation decisions, collected against one fixed liveness
    /// basis across all decide slices and applied in a separate
    /// bounded pass: keys to refuse, images to taint. Deciding
    /// everything before applying anything keeps a later decision
    /// from observing an earlier doom's refusal.
    pub(in crate::semantics_objects) preserve_doomed: BTreeSet<JournalDomainKey>,
    /// Doomed keys grounded in a capable frame's abandonment (a
    /// subset of `preserve_doomed`): their doom never mints a fresh
    /// incarnation past it.
    pub(in crate::semantics_objects) preserve_doomed_capable: BTreeSet<JournalDomainKey>,
    pub(in crate::semantics_objects) preserve_taint: BTreeSet<(u64, u64)>,
    /// Fixed liveness basis per decided image, built incrementally
    /// under the recovery budget: live keys collected so far plus
    /// the key-table membership and scan extent frozen at first
    /// touch, so every slice decides against the same original
    /// basis. Decisions read only completed bases.
    pub(in crate::semantics_objects) preserve_basis: BTreeMap<(u64, u64), PreservedBasis>,
    /// Keys whose abandonment refusal already applied (the doom pass
    /// runs once per key across slices).
    pub(in crate::semantics_objects) doomed_done: BTreeSet<JournalDomainKey>,
    /// The one model-domain retirement in progress (a doomed key's
    /// abandonment or a fenced key's voided interval). Its adapter-side
    /// refusal or fence already published; its model rows (views,
    /// sessions, bindings, call tickets) retire one leaf unit each under
    /// the shared slice budget, resuming across credits.
    pub(in crate::semantics_objects) model_retire: Option<super::state::DomainRetirement>,
    /// Stop rejections: keys with a converted open entry (tracked,
    /// collected in one bounded pass), and each image's refused-begin
    /// indices (one bounded pass), so the per-key decision never
    /// rescans the staged tables.
    pub(in crate::semantics_objects) stop_tracked: BTreeSet<JournalDomainKey>,
    pub(in crate::semantics_objects) stop_refused: BTreeMap<(u64, u64), Vec<usize>>,
    /// Whether the failure scope (every key in key order) is
    /// accumulated by the cursor.
    pub(in crate::semantics_objects) collect_scope: bool,
    /// A claim-dependent read awaiting its paid decision: persisted when
    /// the decision yields, so the next slice resumes at the probe
    /// without re-reading (or re-paying for) the row.
    pub(in crate::semantics_objects) check: Option<CheckedRead>,
    /// A preservation entry whose disposal is decided and whose basis or
    /// claimant decision is still owed.
    pub(in crate::semantics_objects) decided: Option<CheckedRead>,
    /// A decided verdict awaiting the unit that applies it (and, for a
    /// doom's open entry, the entry it applies to).
    pub(in crate::semantics_objects) verdict: Option<bool>,
    pub(in crate::semantics_objects) verdict_at: Option<JournalNativeKey>,
    /// Seal-time doom: the doomed key and the live set frozen at the
    /// decision (its staged rows attribute against it).
    pub(in crate::semantics_objects) doom_key: Option<JournalDomainKey>,
    pub(in crate::semantics_objects) doom_live: BTreeSet<JournalDomainKey>,
    /// S1-only negative: a subject's key was gone (or independent image
    /// evidence stood), so the failure names the image taint.
    pub(in crate::semantics_objects) image_fallback: bool,
    /// Units paid toward the pending claim decision.
    pub(in crate::semantics_objects) deposit: ProbeDeposit,
    /// Current phase and its resume cursor.
    pub(in crate::semantics_objects) phase: ScopedRecoveryPhase,
}

/// What one sliced recovery does past the shared preserve, fence and
/// wipe phases. Watchdog and ingest-break voids are [`Self::Break`];
/// the rest are adapter rejections deferred out of the seal/audit call
/// that decided them (their O(1) bookkeeping publishes at once; their
/// per-row work runs here under the caller's budget).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) enum RecoveryMode {
    /// Watchdog scoped or ingest-break stream void.
    Break,
    /// Audit void: preserve staged unbounded abandonments, fence every
    /// key at the consumed upper, wipe staged custody; no
    /// invalidation. An H3 loss also counts one named loss per pending
    /// unregistered key as the fence visits it.
    AuditVoid { count_unregistered: bool },
    /// Unlocalized raw disposal: preserve, refuse every key, wipe. The
    /// stream invalidation published with the decision.
    RefuseAll,
    /// Adapter stop: refuse every key with tracked calls, then drop
    /// staged custody.
    Stop,
    /// Failure scope only (every key, in key order).
    ScopeOnly,
    /// One key's seal-time abandonment refusal: its image's staged rows
    /// attributing to it drop, then its model rows retire.
    Doom,
    /// Localized raw disposal: every key on a tainted image refuses (the
    /// failure scope collects them), and tainted images' staged rows and
    /// claims drop.
    LocalRaw,
    /// Bulk S1-only original negative: freeze the retained domain union,
    /// refuse it, then dispose the exact originals.
    S1Only,
}

/// One claim-dependent read whose decision waits for its paid probe.
#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) struct CheckedRead {
    pub(in crate::semantics_objects) native: Option<JournalNativeKey>,
    pub(in crate::semantics_objects) identity: Option<CallIdentity>,
    pub(in crate::semantics_objects) shape: StagedShape,
    pub(in crate::semantics_objects) function: u32,
    pub(in crate::semantics_objects) image: (u64, u64),
    /// Whether the preserved abandonment leaves a capable frame (only
    /// meaningful on preserve-phase reads): a doom grounded in one
    /// never mints a fresh incarnation past it.
    pub(in crate::semantics_objects) capable: bool,
}

impl CheckedRead {
    pub(in crate::semantics_objects) fn open(native: JournalNativeKey, shape: StagedShape) -> Self {
        Self {
            native: Some(native),
            identity: None,
            shape,
            function: 0,
            image: (0, 0),
            capable: false,
        }
    }

    pub(in crate::semantics_objects) fn refused(
        identity: CallIdentity,
        shape: StagedShape,
    ) -> Self {
        Self {
            native: None,
            identity: Some(identity),
            shape,
            function: 0,
            image: (0, 0),
            capable: false,
        }
    }

    pub(in crate::semantics_objects) fn refused_shape(shape: StagedShape) -> Self {
        Self {
            native: None,
            identity: None,
            shape,
            function: 0,
            image: (0, 0),
            capable: false,
        }
    }

    pub(in crate::semantics_objects) fn preserve(
        native: JournalNativeKey,
        shape: StagedShape,
        function: u32,
        image: (u64, u64),
        capable: bool,
    ) -> Self {
        Self {
            native: Some(native),
            identity: None,
            shape,
            function,
            image,
            capable,
        }
    }
}

/// Units already paid toward one pending claim decision, so a decision
/// whose cost exceeds one service tick still completes across ticks
/// (never a livelock re-paying the same probe). The claim-set metadata
/// it was priced against is kept: a change between ticks (O(1) to see)
/// restarts the probe, so no decision reads more than it paid for.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::semantics_objects) struct ProbeDeposit {
    pub(super) paid: usize,
    pub(super) named: Option<usize>,
    pub(super) total: Option<usize>,
    pub(super) claims_seen: usize,
    pub(super) keys_seen: usize,
}

/// A stop's visit of one key: the resume index into its image's refused
/// begins and whether it is already tracked.
#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) struct StopVisit {
    pub(in crate::semantics_objects) key: JournalDomainKey,
    pub(in crate::semantics_objects) at: usize,
    pub(in crate::semantics_objects) tracked: bool,
}

/// One deferred adapter rejection, activated when it reaches the head
/// of the queue (activation clears the per-void wipe record, exactly
/// as the synchronous void did when it ran).
struct RejectionPlan {
    ticket: u64,
    mode: RecoveryMode,
    upper: u64,
    /// Whether the failure scope (every key in key order) is
    /// accumulated by the cursor.
    scope: bool,
    retire: Option<super::state::DomainRetirement>,
    /// A seal-time doom's key and frozen live set.
    doom: Option<(JournalDomainKey, BTreeSet<JournalDomainKey>)>,
}

/// A finished deferred rejection: the effects its cursor applied, for
/// all-key rejections the failure scope it accumulated, and a gap the
/// cursor decided (an S1-only negative's image fallback).
pub(crate) struct CompletedRejection {
    ticket: u64,
    effects: ObjectEffects,
    scope: Option<Vec<ObjectDomain>>,
    gap: Option<JournalGap>,
}

/// One image's preservation liveness basis under construction:
/// live keys collected so far, key-table membership and scan
/// extent frozen at first touch, resume cursor into the frozen
/// extent, and completion. The per-image key list never removes
/// or reorders, so indices below the frozen length stay stable
/// across slices; keys attested after first touch stay out of
/// this basis (fail closed: their absence routes toward taint,
/// never toward a forged doom).
#[derive(Clone)]
pub(in crate::semantics_objects) struct PreservedBasis {
    /// Indexed membership: a decision's claimant check is one lookup
    /// per claimant, never a scan of the completed basis.
    pub(in crate::semantics_objects) live: BTreeSet<JournalDomainKey>,
    pub(in crate::semantics_objects) keyed: bool,
    pub(in crate::semantics_objects) next: usize,
    pub(in crate::semantics_objects) frozen_len: usize,
    pub(in crate::semantics_objects) done: bool,
}

impl PreservedBasis {
    /// A basis whose key-list membership and extent froze at first touch.
    pub(in crate::semantics_objects) fn frozen(keyed: bool, frozen_len: usize) -> Self {
        Self {
            live: BTreeSet::new(),
            keyed,
            next: 0,
            frozen_len,
            done: false,
        }
    }
}

/// Outcome of one bounded production-seal scan (every staged-row
/// predicate a seal decides on, one cursor, one paid unit per visit).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BarrierCheck {
    /// Unbound staging bars seals (birth covers, barrier stands).
    Barrier,
    /// No barrier stands and every row and identity was examined.
    Clear,
    /// Birth does not cover retained staged history for this key.
    BirthMismatch,
    /// Budget exhausted mid-scan: call again to resume.
    Yielded,
}

/// Resumable watchdog barrier-scan cursor (park check): open resumes by
/// key, refused by index. Its inputs stamp drops it whenever any
/// barrier input (open, refused, image bindings) changed, so a visited
/// prefix never stands for rows that changed under it.
#[derive(Clone, Debug)]
pub(crate) struct BarrierScan {
    stamp: (u64, u64, u64, u64),
    open_after: Option<JournalNativeKey>,
    refused_index: usize,
    refused_phase: bool,
}

/// The revisions of every adapter input a production seal scan or its
/// decision reads. Each field is a [`Tracked`] or [`OpenTable`]
/// wrapper whose only mutable access bumps its revision, so equal
/// revisions prove no input changed since the scan stamped them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealInputRevision {
    open: u64,
    refused: u64,
    image_keys: u64,
    claims: u64,
    keys: u64,
    tainted_images: u64,
    taint_evidence: u64,
    taint_overflow: u64,
    sightings: u64,
    voided_through: u64,
    void_wiped: u64,
}

/// What a production seal scan serves: a seal attempt (birth coverage
/// refuses early), or the disposed-frame terminal check (no birth).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealScanMode {
    Seal,
    AwaitsOnly,
}

/// The exact inputs one scan's partial and completed answers depend
/// on: every adapter input's revision plus the seal target. A scan
/// whose stamp differs from the current one is dropped whole (cursor,
/// accumulators, identity facts, prepaid credit) and restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SealScanStamp {
    inputs: SealInputRevision,
    frontier: u64,
    key: JournalDomainKey,
    birth_cut: u64,
    mode: SealScanMode,
}

/// Resume position of one production seal scan.
#[derive(Clone, Copy, Debug)]
enum SealScanPhase {
    /// Open rows past the key (`None` starts at the first).
    Open { after: Option<JournalNativeKey> },
    /// Refused begins from the index.
    Refused { index: usize },
    /// Per-identity claim coverage past the identity.
    Identities { after: Option<CallIdentity> },
    /// Every row and identity examined: the facts are final.
    Done,
}

/// Per-identity aggregates over this image's staged rows: the same
/// counts the attribution, terminal and invocation-claim checks keyed
/// by identity before, gathered on the one paid row visit.
#[derive(Clone, Copy, Default)]
struct IdentityFacts {
    /// Staged calls at or below the frontier attributing here
    /// (unconverted opens plus refused begins).
    mine: u64,
    /// Of those, unconverted opens (the terminal check's count).
    mine_open: usize,
    /// Contradiction evidence over the open `mine` rows: the latest
    /// void-wiped ordinal, or permanent once any row has none.
    evidence_max: u64,
    evidence_perm: bool,
    /// The last such open row's staged END at or below the frontier.
    candidate_end: Option<p11scope_ebpf_common::Event>,
    /// Every retained staged BEGIN of this identity (any key, any
    /// conversion state).
    total: usize,
}

impl std::fmt::Debug for IdentityFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityFacts")
            .field("mine", &self.mine)
            .field("mine_open", &self.mine_open)
            .field("evidence_max", &self.evidence_max)
            .field("evidence_perm", &self.evidence_perm)
            .field("candidate_end", &self.candidate_end.is_some())
            .field("total", &self.total)
            .finish()
    }
}

/// The first invocation-claim validation failure in identity order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaimValidation {
    /// Two staged BEGINs share an identity, or the claim count is not
    /// exactly one: taint the identity's image.
    Ambiguous((u64, u64)),
    /// The claim's admission or END fingerprint is not loss-audited.
    H3Pending,
}

/// Every fact a seal decides on after the barrier, accumulated over
/// one paid scan instead of one synchronous table pass per gate.
#[derive(Clone, Copy, Debug)]
struct SealScanFacts {
    birth_mismatch: bool,
    /// The deciding birth mismatch is a straddler of the predecessor's
    /// fallback fence: its begin ordinal (see
    /// [`JournalDeathMarks::straddler`]).
    straddler_begin: Option<u64>,
    /// The scan stopped at its deciding birth mismatch, under an
    /// inherited fallback fence, with staged rows it never visited:
    /// straddlers past the charge are unknown, not absent.
    straddlers_unscanned: bool,
    barrier: bool,
    /// Some barrier row is settled history this frame already holds:
    /// an unbound open BEGIN with its terminal at or below the
    /// frontier, or an unbound refused BEGIN.
    barrier_settled: bool,
    /// The lowest begin ordinal of the unbound open BEGINs still in
    /// flight at the cut (no terminal at or below the frontier): their
    /// return, and the S1 call that disposes or refuses their image,
    /// can only arrive in a later quantum.
    barrier_in_flight_min: Option<u64>,
    attribution_pending: bool,
    unmatched_perm: bool,
    unmatched_max: Option<u64>,
    claims_cover: bool,
    terminal_blocked: bool,
    terminal_waiting: bool,
    terminal_uncovered: bool,
    staged_history: bool,
    history_through: bool,
    pending_bound: Option<u64>,
    held: Option<u64>,
    dooming: bool,
    doom_capable: bool,
    abandon_unready: bool,
    refused_unready: bool,
    validation: Option<ClaimValidation>,
}

impl Default for SealScanFacts {
    fn default() -> Self {
        Self {
            birth_mismatch: false,
            straddler_begin: None,
            straddlers_unscanned: false,
            barrier: false,
            barrier_settled: false,
            barrier_in_flight_min: None,
            attribution_pending: false,
            unmatched_perm: false,
            unmatched_max: None,
            claims_cover: true,
            terminal_blocked: false,
            terminal_waiting: false,
            terminal_uncovered: false,
            staged_history: false,
            history_through: false,
            pending_bound: None,
            held: None,
            dooming: false,
            doom_capable: false,
            abandon_unready: false,
            refused_unready: false,
            validation: None,
        }
    }
}

impl SealScanFacts {
    fn note_unmatched(&mut self, evidence: Option<u64>) {
        match evidence {
            None => self.unmatched_perm = true,
            Some(at) => {
                self.unmatched_max = Some(self.unmatched_max.map_or(at, |kept| kept.max(at)));
            }
        }
    }

    /// Whether the frontier's staging waits only on a future terminal
    /// (the settlement's fallback for undecided waits).
    fn awaits_terminal(&self) -> bool {
        !self.barrier && !self.terminal_blocked && self.terminal_waiting && !self.terminal_uncovered
    }
}

/// One seal outcome decided over a clear scan's final facts, before
/// its own table work runs (prepaid first, see
/// [`JournalAdapter::seal_decision_cost`]).
#[derive(Clone, Copy, Debug)]
enum SealDecision {
    /// A staged call no claim can ever name: taint the image.
    Unmatched(Option<u64>),
    /// A gate that waits on more input.
    Wait(SealStageGate, SealWait),
    CutExhausted,
    /// A completed era with no new history seals empty.
    CompletedEra,
    /// A staged unbounded abandonment refuses the key.
    Doom {
        capable: bool,
    },
    /// An ambiguous invocation claim taints its image.
    Ambiguous((u64, u64)),
    H3Pending,
    /// Every rule passed: convert and settle under this model fence.
    Convert {
        fence: Option<u64>,
    },
}

/// Test-only upper bound on the paid units one production seal advance
/// charges over `rows` staged rows and `keys` keys of its image, from
/// the charge model: one unit per row, at most one per identity (each
/// identity comes from a row), the largest prepaid decision (conversion
/// visits each open row [`SEAL_CONVERT_OPEN_PASSES`] times and each
/// refused row fewer, plus the key list; a taint drain visits each row
/// twice; a doom's live set visits each key twice), plus the one
/// settlement credit. Tests derive poll bounds from this.
#[cfg(test)]
pub(crate) fn seal_advance_units_bound(rows: usize, keys: usize) -> usize {
    let prepay = (rows * SEAL_CONVERT_OPEN_PASSES + keys)
        .max(rows * SEAL_TAINT_PASSES)
        .max(keys * SEAL_DOOM_KEY_PASSES);
    rows + rows + prepay + 1
}

/// Whether an `UnboundStaging` barrier whose lowest in-flight row is
/// `in_flight_min` (None when any barrier row is settled history) gets
/// its grace frame at `frontier`, given the last granted frontier: every
/// barrier row must be newer than the last grant, or this is the same
/// frame asking again.
fn unbound_in_flight_grace_applies(
    in_flight_min: Option<u64>,
    granted: u64,
    frontier: u64,
) -> bool {
    in_flight_min.is_some_and(|min| min > granted || granted == frontier)
}

/// Open-table row visits one conversion makes per open row after its
/// prepay: the begin selection and the begin actions, the terminal
/// delta, the frozen replay table, the terminal selection and its
/// actions (up to two terminals per row: an end and an abandonment),
/// the settled open list, settlement's walk over the converted calls,
/// and pruning's earliest-open pass and removal pass.
const SEAL_CONVERT_OPEN_PASSES: usize = 11;
/// Refused-table row visits one conversion makes per refused row: the
/// cut selection and its model refusals, the corroborated upper, the
/// compaction and the consumed rows' census and claim release.
const SEAL_CONVERT_REFUSED_PASSES: usize = 5;
/// Row visits an image taint's synchronous drain makes per staged row:
/// the open selection, its derived-absence notes and the removal pass;
/// the refused selection, the retain and the dropped rows' census.
const SEAL_TAINT_PASSES: usize = 3;
/// Key-list visits a doom makes per key of its image: the live-set
/// build and its frozen set.
const SEAL_DOOM_KEY_PASSES: usize = 2;

/// One production seal scan held by its frame across polls: stamp,
/// resume phase, accumulated facts, the per-identity aggregates, the
/// per-call disposals it classified, and the credit prepaid toward the
/// decided outcome's own table work.
#[derive(Clone, Debug)]
struct SealScan {
    stamp: SealScanStamp,
    phase: SealScanPhase,
    facts: SealScanFacts,
    identities: BTreeMap<CallIdentity, IdentityFacts>,
    disposable: BTreeSet<JournalNativeKey>,
    prepaid: usize,
}

/// Test-only view of one held seal scan.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SealScanProgress {
    /// Distinct identities the scan aggregated (its identity-phase
    /// units).
    pub(crate) identities: usize,
    /// Units prepaid toward the decided outcome's own table work.
    pub(crate) prepaid: usize,
    /// Whether every row and identity was examined.
    pub(crate) done: bool,
}

/// Production-seal scan work held by its frame: the resumable scan and,
/// once it finishes, its final facts. Both survive same-frame retries
/// while the stamp stands; any input change drops them on next use.
#[derive(Clone, Debug, Default)]
pub(crate) struct SealBarrierState {
    scan: Option<SealScan>,
}

impl SealBarrierState {
    #[cfg(test)]
    pub(crate) fn progress_for_test(&self) -> Option<SealScanProgress> {
        self.scan.as_ref().map(|scan| SealScanProgress {
            identities: scan.identities.len(),
            prepaid: scan.prepaid,
            done: matches!(scan.phase, SealScanPhase::Done),
        })
    }
}

/// One production-seal attempt: either a decided seal outcome, or a
/// yielded barrier scan that spent its slice and must resume with
/// more budget before the seal can decide.
#[allow(clippy::large_enum_variant)] // Seal attempts stay allocation-free; Yielded is a transient fuel signal, Decided moves its large outcome once per seal.
pub(crate) enum SealAttempt {
    Decided(Result<SealSuccess, SealFailure>),
    Yielded,
}

/// Row-scale units per seal credit (INV-2): one machine seal or
/// delivery call funds its barrier scan from a fresh slice of this
/// many units while its steps draw from the shared action pool. Never
/// raise this: an unfinished scan resumes on the next call's slice.
pub(crate) const SEAL_CREDIT_UNITS: usize = 64;

/// Split seal budgets: row-scale barrier-scan work vs step-scale
/// advance/delivery work. Machine calls split the two (each call
/// funds its scan from a fresh [`SEAL_CREDIT_UNITS`] slice while
/// steps draw from the shared action pool, so a small seal still
/// decides in one service); direct unit calls share one pool for
/// both (the lane's per-row charge model).
pub(crate) struct SealPools<'a> {
    scan: &'a mut usize,
    steps: SealSteps<'a>,
}

/// Step pool: shared with the scan pool, or a pool of its own.
pub(crate) enum SealSteps<'a> {
    Shared,
    Split(&'a mut usize),
}

impl<'a> SealPools<'a> {
    pub(crate) fn shared(pool: &'a mut usize) -> Self {
        Self {
            scan: pool,
            steps: SealSteps::Shared,
        }
    }

    pub(crate) fn split(scan: &'a mut usize, steps: &'a mut usize) -> Self {
        Self {
            scan,
            steps: SealSteps::Split(steps),
        }
    }

    pub(crate) fn scan(&mut self) -> &mut usize {
        self.scan
    }

    pub(crate) fn steps(&mut self) -> &mut usize {
        match &mut self.steps {
            SealSteps::Shared => &mut *self.scan,
            SealSteps::Split(steps) => steps,
        }
    }
}

/// Resumable scoped-recovery phases in order.
#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) enum ScopedRecoveryPhase {
    /// Classify open entries past the cursor (None starts at first).
    ClassifyOpen { after: Option<JournalNativeKey> },
    /// Classify refused begins from the index.
    ClassifyRefused { index: usize },
    /// Decide preservation for wiped opens past the cursor
    /// (collect only; nothing applies yet).
    Preserve { after: Option<JournalNativeKey> },
    /// Mark decided image taints past the cursor (irreversible
    /// first, so no later seal can use a doomed image).
    PreserveTaint { after: Option<(u64, u64)> },
    /// Refuse decided abandonment keys past the cursor (tainted
    /// images keep precedence: their keys are skipped).
    PreserveDoom { after: Option<JournalDomainKey> },
    /// Mark owed taint-overflow keys past the adapter cursor (one
    /// unit per key). The refusals already published when their
    /// taints overflowed, so seals refuse throughout the drain.
    OverflowDrain,
    /// Drain tainted images' open entries past the cursor (absence
    /// plus census plus refund per entry).
    TaintDrainOpen { after: Option<JournalNativeKey> },
    /// Drain tainted images' refused begins (read/write cursors).
    TaintDrainRefused { read: usize, write: usize },
    /// Fence stuck domains from the index.
    Fence { index: usize },
    /// Fence every key past the cursor (stream voids): void fence
    /// plus model loss per key, bootstrap pins cleared, failure
    /// scope accumulated.
    FenceAll { after: Option<JournalDomainKey> },
    /// Release and drop wiped opens past the cursor.
    WipeOpen { after: Option<JournalNativeKey> },
    /// Compact refused begins (read/write cursors into the vec).
    WipeRefused { read: usize, write: usize },
    /// Stop: collect keys with converted open entries past the cursor.
    StopOpen { after: Option<JournalNativeKey> },
    /// Stop: index refused begins by image from the index.
    StopRefused { index: usize },
    /// Stop: decide and refuse each key past the cursor in key order
    /// (`visiting` resumes inside the key's refused list; `None` means
    /// the next key's visit is not yet paid).
    StopKeys {
        after: Option<JournalDomainKey>,
        visiting: Option<StopVisit>,
    },
    /// Stop: drop staged custody (bulk frees, one unit).
    StopClear,
    /// Accumulate the failure scope over every key past the cursor.
    ScopeAll { after: Option<JournalDomainKey> },
    /// Seal-time doom: drop the doomed key's image's open entries that
    /// converted for it or attribute to it.
    DoomOpen { after: Option<JournalNativeKey> },
    /// Seal-time doom: compact its refused begins.
    DoomRefused { read: usize, write: usize },
    /// Localized raw: refuse keys on tainted images past the cursor.
    RawKeys { after: Option<JournalDomainKey> },
    /// Localized raw: drop tainted images' open entries.
    RawOpen { after: Option<JournalNativeKey> },
    /// Localized raw: compact tainted images' refused begins.
    RawRefused { read: usize, write: usize },
    /// Localized raw: drop tainted images' claims per identity.
    RawClaims {
        after: Option<CallIdentity>,
        current: Option<CallIdentity>,
    },
    /// S1-only: collect the subjects' retained domains.
    S1Subjects { after: Option<JournalNativeKey> },
    /// S1-only: add independent tainted-image keys to the union.
    S1Tainted { after: Option<JournalDomainKey> },
    /// S1-only: refuse every key in the frozen union.
    S1Refuse { after: Option<JournalDomainKey> },
    /// S1-only: dispose the exact originals with their own claims.
    S1Dispose { after: Option<JournalNativeKey> },
    /// Retire the standing model domain only.
    Retire,
    /// Rebuild nothing: the census stays incremental (each removal
    /// decrements), so no survivor scan is needed.
    Done,
}

pub(crate) struct JournalAdapter {
    /// The current seal attempt's wait cause (internal; never authority
    /// and never user-visible text). Reset at every seal attempt.
    seal_wait: std::cell::Cell<SealWait>,
    /// Whether the current seal attempt's decided wait could only be
    /// grounded by a future terminal, from the same paid scan that
    /// decided it (internal; never authority). Reset with `seal_wait`.
    seal_awaits_terminal: std::cell::Cell<bool>,
    /// The lowest begin ordinal of the current attempt's unbound
    /// barrier rows when every one of them is still in flight at the
    /// cut, from the same paid scan (internal; never authority).
    /// Reset with `seal_wait`.
    seal_unbound_in_flight: std::cell::Cell<Option<u64>>,
    /// The frontier of the last frame an in-flight unbound barrier let
    /// advance as future input. A barrier row at or below it already
    /// had its one grace frame: if it still bars a later frame, its
    /// return never came and the frame retries toward the void shed.
    unbound_grace_through: std::cell::Cell<u64>,
    limits: JournalLimits,
    consumed_through: u64,
    stream_boundary: Option<crate::events::EventsConsumptionCut>,
    stream_broken: bool,
    /// A pending watchdog scoped break (stuck session only), recorded
    /// by the re-arm after it discarded the stuck feeds. The next Idle
    /// collect consumes it with a scoped void; a stream break
    /// subsumes it. At most one pends: the Idle collect consumes any
    /// pending break before ingesting the next quantum.
    scoped_break: Option<ScopedWatchdogBreak>,
    /// A scoped void in progress (sliced recovery): the Idle void
    /// resumes it across ticks until done. A stream break aborts it
    /// (the stream void subsumes the partial work); a new scoped
    /// break unions into the pending slot for the next void.
    scoped_recovery: Option<ScopedRecovery>,
    /// Deferred adapter rejections (audit voids and scopes, unlocalized
    /// raw refusals, stops, seal-time dooms), in decision order: queued
    /// plans, the active cursor, and finished results awaiting the
    /// frame (or raw disposal) that holds their failure. Their O(1)
    /// refusals published when they were decided; the per-row work
    /// runs through the caller's budget, never inside the deciding call.
    rejection_queue: VecDeque<RejectionPlan>,
    rejection_active: Option<(u64, bool, ScopedRecovery)>,
    rejection_done: Vec<CompletedRejection>,
    rejection_seq: u64,
    /// The latest unlocalized raw disposal's rejection ticket, taken by
    /// the negative audit frame that carries its failure.
    raw_rejection: Option<u64>,
    /// Open entries carrying an S1-only subject: the bulk negative visits
    /// exactly these, never the whole open table.
    s1only_open: BTreeSet<JournalNativeKey>,
    /// Test-only count of journal leaves (entries, refused begins, keys,
    /// claims) recovery and rejection work visited, independent of the
    /// credit it debited.
    #[cfg(test)]
    test_leaf_visits: std::cell::Cell<usize>,
    /// Test-only count of terminal-input checks. Each check re-examines
    /// staging (a full open/refused scan when the barrier is clear), so
    /// settlement must skip it for an already-decided wait.
    #[cfg(test)]
    awaits_terminal_checks: std::cell::Cell<usize>,
    /// Test-only count of staging rows examined by seal barrier checks.
    /// Each examined open/refused row costs one budget unit in the
    /// bounded scan, so a populated table must yield across polls
    /// instead of reading every row synchronously before charging.
    #[cfg(test)]
    barrier_row_visits: std::cell::Cell<usize>,
    /// Test-only count of paid production-seal scan units: every row,
    /// identity and prepaid decision unit the scan debits. A one-unit
    /// poll that yields must advance this by exactly one. Never
    /// authority.
    #[cfg(test)]
    seal_scan_units: std::cell::Cell<usize>,
    /// Test-only count of rows a decided seal's application visited
    /// after its prepay (taint drains, live-set builds, conversion and
    /// pruning passes), to prove the prepay covers them. Never
    /// authority.
    #[cfg(test)]
    seal_apply_visits: std::cell::Cell<usize>,
    /// Test-only cumulative paid units through adapter recovery slices
    /// (voids, deferred rejections, taint drains), harvested from each
    /// slice's credit after it runs. Every journal leaf, model row,
    /// claim-probe deposit unit, doom decision and empty-table probe
    /// counts; the leaf and retire visitors name strict subsets. A
    /// budget-1 Idle poll with void work outstanding must advance this
    /// by exactly one, so a void stall fails at its poll. Never authority.
    #[cfg(test)]
    test_recovery_units: std::cell::Cell<usize>,
    /// The inline allowance a deciding call may spend on its own
    /// rejection (at most one credit; a budgeted caller lowers it to
    /// what its service budget has left) and what the last deciding
    /// calls spent, so that caller can charge it.
    inline_credit: usize,
    inline_spent: usize,
    /// A barrier scan in progress (watchdog park check): resumes
    /// across ticks until it finds a barrier or clears.
    barrier_scan: Option<BarrierScan>,
    /// Diagnostic-only break source counts (Task 0): breaks recorded
    /// through the dispose arm vs the ingest arm. Saturating;
    /// instrumentation only, never authority.
    break_dispose: u64,
    break_ingest: u64,
    /// Diagnostic-only audit voids (Task 0): seals voided through
    /// reject_audit. Saturating; instrumentation only.
    void_audit: u64,
    /// Diagnostic-only re-sync total (Task 0): linked-lane re-syncs
    /// that fenced a void. Saturating; instrumentation only.
    void_resync: u64,
    /// Diagnostic-only below-fence seal endings (Task 0): seals refused
    /// at the void-fence check. Saturating; instrumentation only.
    seal_below_fence: u64,
    /// Diagnostic-only audit-void split (scope round): the `void_audit`
    /// total by voiding gap, with `fault_changed` split further by site
    /// (chain check vs seal-time re-read). Saturating; instrumentation
    /// only, never authority.
    audit_fault_changed_chain: u64,
    audit_fault_changed_reread: u64,
    audit_h3_loss: u64,
    audit_discarded: u64,
    audit_malformed: u64,
    audit_counter_unprovable: u64,
    audit_fault_unreadable: u64,
    audit_resource_unavailable: u64,
    /// Diagnostic-only absorbed post-collection faults: `FaultChanged`
    /// audits the seal absorbed instead of voiding, split by site (chain
    /// check vs seal-time re-read) like the void split. Outside the void
    /// sum (absorbs void nothing); saturating, instrumentation only.
    audit_fault_absorbed_chain: u64,
    audit_fault_absorbed_reread: u64,
    /// Diagnostic-only voids that ended at least one Joint feed (scope
    /// round): one per void however many feeds it ended. Saturating;
    /// instrumentation only, never authority.
    voids_ended_joint_feed: u64,
    /// Diagnostic-only Joint re-entry counts: new keys bound past
    /// void-fenced siblings, fresh incarnations minted for dead fenced
    /// bindings, fenced taint quarantines lifted, and quarantines
    /// ended on new object proof. Saturating; instrumentation only,
    /// never authority.
    reentry_sibling_binds: u64,
    reentry_incarnations: u64,
    reentry_taint_lifts: u64,
    reentry_quarantine_ends: u64,
    /// Diagnostic-only seal bootstrap refusal arms: which
    /// bootstrap check refused a seal, by arm. Saturating;
    /// instrumentation only, never authority.
    seal_bootstrap: SealBootstrapCounts,
    /// Diagnostic-only per-stage seal gates: which gate refused,
    /// waited or passed a seal. Saturating; instrumentation only,
    /// never authority. Gauges in the stored copy are stale until
    /// `seal_stage_diagnosis` overwrites them.
    seal_stages: SealStageCounts,
    open: OpenTable,
    /// Maintained open-population cardinalities for O(1) replay sizing:
    /// unconverted begins, ends awaiting conversion, and staged
    /// abandonments. Every open mutation below maintains them; replay
    /// sizing reads them without walking rows, so retries size without
    /// rereading the prefix. Debug builds recount and compare on every
    /// sample to catch drift.
    floors: BTreeMap<u64, u64>,
    /// One ordered Session EVENTS/boot-clock namespace. Non-evicted
    /// physical-thread return fences complement native sequence floors:
    /// newly arriving STARTs must follow a proved physical API return.
    /// Existing retained overlapping STARTs are not compared to this.
    /// Both maps survive void, exec, era and native-thread-ticket changes.
    /// The pinned Rust B-tree requested-allocation estimate is 320 bytes
    /// per retained u64 pair plus 224 root/2560 split scratch: at the
    /// policy bound, 5,266,144 bytes. Count enforcement is active; full
    /// H9 shared-byte enforcement remains an explicit separate carry.
    physical_return_floors: BTreeMap<u64, u64>,
    refused: Tracked<Vec<RefusedBegin>>,
    keys: Tracked<BTreeMap<JournalDomainKey, JournalDomainState>>,
    /// Death evidence for dead keys (one entry per dead key, bounded
    /// by the key table): when each death was recorded and whether
    /// any refusal grounds in a capable frame. Lives outside the
    /// size-pinned per-key state; incarnation minting reads it.
    death_marks: BTreeMap<JournalDomainKey, JournalDeathMarks>,
    /// Births passes served so far: the clock every fallback backoff
    /// counts against ([`JournalAdapter::tick_fallback_backoff`]).
    fallback_pass: u64,
    image_keys: Tracked<BTreeMap<(u64, u64), Vec<JournalDomainKey>>>,
    /// The latest minted incarnation of each admission binding, keyed
    /// by the binding's incarnation-0 base (B2, round 13): resolving a
    /// binding reads one entry instead of walking the image's whole
    /// append-only key list (INV-2). Only the latest incarnation can
    /// be live: a successor mints past a permanently dead latest
    /// (refused, tainted or ended, flags that never clear), and the
    /// quarantine-end mint retires its blocked latest first. Updated
    /// beside the one `image_keys` append.
    binding_latest: BTreeMap<JournalDomainKey, JournalDomainKey>,
    /// Test-only count of binding-incarnation resolutions, for the
    /// per-bind work bound.
    #[cfg(test)]
    binding_resolutions: std::cell::Cell<usize>,
    /// Test-only one-shot: the next failure delivery replays as if a
    /// head's reducer reservation had already failed (the production
    /// `resource_failed` cursor state), so its heads dispose.
    #[cfg(test)]
    replay_resource_failure_once: bool,
    /// Individually retained taints, capped at the sighting bound (the
    /// same image population). Past the cap, `taint_overflow` latches
    /// and every untracked image counts as tainted — the conservative
    /// bounded fallback: no per-image retention, no silent admission.
    tainted_images: Tracked<BTreeSet<(u64, u64)>>,
    /// Taint evidence per retained tainted image: `Some(ordinal)` when
    /// every contradiction evidences explicitly voided history (a
    /// void-wiped invocation's ordinal — re-presented voided records
    /// contradicting retained floors), `None` once any contradiction
    /// evidences unknown effects (a genuine inconsistency, an
    /// unaccounted abandonment, disposed raw content). A `Some` taint
    /// lifts for fresh births at/above the void fence covering it; a
    /// `None` taint never lifts. Same cap as the taint set; entries
    /// leave with their taint.
    taint_evidence: Tracked<BTreeMap<(u64, u64), Option<u64>>>,
    taint_overflow: Tracked<bool>,
    /// Taint-overflow key marks still owed: images whose taint
    /// overflowed the retained set, each with its resume cursor
    /// into its per-image key list. The irreversible refusal
    /// (overflow latch plus dropped sighting) publishes at enqueue;
    /// the per-key marks land through the bounded drain, one unit
    /// per key, so one credit never marks a whole image at once.
    /// Bounded by the keyed images; an overflowed image admits no
    /// new keys, so cursors never invalidate.
    taint_overflow_pending: BTreeMap<(u64, u64), usize>,
    /// Resume cursor for the overflow drain: the image completed
    /// last (`None` restarts at the first pending image, wrapping
    /// past newly enqueued predecessors).
    taint_overflow_after: Option<(u64, u64)>,
    /// Shed-only taint provenance (JK-19b): tainted images whose only
    /// cause is a shed refusal, hence eligible to lift on timely
    /// binding. Any non-shed taint promotes the image to permanent by
    /// removing it here — including re-taints before the early
    /// return — so a genuine contradiction during grace is never
    /// cleared by the lift. Terminals expected-absent because of
    /// taint never reach `taint_image`, so a bursting shed-tainted
    /// image's own later ENDs do not promote. A lifted image leaves
    /// this set; a later fresh shed re-enters it. Capped at the
    /// sighting bound; past it the taint lands but never lifts (fail
    /// closed).
    shed_only_taints: BTreeSet<(u64, u64)>,
    /// Terminals expected-absent because the journal deliberately
    /// released their BEGIN (JK-19b): (image, native key) pairs whose
    /// BEGIN was refused-due-to-taint, dropped by a taint, disposed
    /// as an unclaimable original, or wiped by a void — each with
    /// the released call's function ordinal. Their terminal keeps the
    /// Contradiction disposition and telemetry, but it is the release
    /// working as intended — a bursting shed-tainted image's own later
    /// ENDs — not new evidence, so it never promotes to a permanent
    /// taint. Consumed on arrival: a second terminal for one key is
    /// genuinely duplicative and promotes. Image-scoped, so one
    /// image's refused keys never excuse another image's unmatched
    /// terminal. The stored function lets a shed-taint lift purge
    /// state-changing absences (their terminals must still taint)
    /// and lets an untainted arrival require an effect-neutral call
    /// with a clean return. Capped at the open-table bound (the same
    /// key population); past the cap new keys are not recorded and
    /// their terminals promote (fail closed).
    derived_absent: BTreeMap<((u64, u64), JournalNativeKey), u32>,
    /// Shed-taints lifted by timely binding (JK-19b): images whose
    /// pre-bind sheds stay first-observed / not attributed, eligible
    /// for the Exec-to-attach birth fallback. Capped like the taint
    /// set; past the cap the taint stays (fail closed). Only
    /// `untaint_shed_image` inserts.
    lifted_images: BTreeSet<(u64, u64)>,
    contradictions: JournalContradictionDiagnosis,
    sightings: Tracked<BTreeMap<(u64, u64), ImageSighting>>,
    /// Exact physical invocation claims, qualified by native domain,
    /// image, caller/router and era authority. A deque represents
    /// duplicate/colliding inputs only; conversion never selects a
    /// winner by FIFO rank. Counts remain bounded by unsettled work.
    claims:
        Tracked<BTreeMap<CallIdentity, BTreeMap<JournalDomainKey, VecDeque<AdmittedJournalClaim>>>>,
    claim_counts: usize,
    /// Incremental census of staged BEGINs by entry-invariant identity:
    /// unconverted opens (by native key, whose shape later gains an END)
    /// plus refused begins (by their fixed shape). It replaces the
    /// per-claim linear retained scan: a claim evaluates the exact
    /// shape rules against only its own identity's members. Every
    /// open/refused mutation below maintains it.
    retained_counts: BTreeMap<CallIdentity, Vec<RetainedMember>>,
    /// Set when a census removal found no member (an invariant break):
    /// the next claim rebuilds the census from the staged entries
    /// instead of trusting it, so drift never panics the observer.
    retained_census_drift: bool,
    /// Whether a live-to-dead key transition (or a claim pushed for a
    /// dead key) happened since the last prune: the prune runs only
    /// then. Liveness is monotone-decreasing (death flags and image
    /// taints are sticky, keys are never removed, sightings never insert
    /// under overflow), so a clean flag proves the prune would drop
    /// nothing.
    claims_prune_dirty: bool,
    /// Test-only per-claim cost counters: retained-scan visits, claim
    /// calls and prune runs. Production pays nothing for these.
    #[cfg(test)]
    test_claim_scan_visits: usize,
    #[cfg(test)]
    test_claim_calls: u64,
    #[cfg(test)]
    test_prune_runs: u64,
    /// Test-only phase trace: `None` (off) by default; `Some` records
    /// one sample per claim while enabled.
    #[cfg(test)]
    test_phase_trace: Option<Vec<TestPhaseSample>>,
    /// Test-only prune-skip oracle: off by default; when on, every
    /// skipped prune re-scans all claims to prove it would drop
    /// nothing. The scan is O(claims) per claim, so it stays behind
    /// this switch instead of taxing every test and wall-time probe.
    #[cfg(test)]
    test_prune_oracle: bool,
    last_audit_failure: Option<u64>,
    /// H0 positions below this watermark were voided by an H3-loss
    /// seal: re-presented barriers at or below it wait instead of
    /// voiding twice. Monotone; H0's allocator ascends, so each new
    /// loss lies above it.
    h3_voided_below: u64,
    /// Consumption upper bound of explicitly voided history
    /// (inclusive): births naming a cut below it refuse, so a key
    /// created after a void cannot certify the voided interval.
    /// Monotone; every fence-voiding seal advances it.
    voided_through: Tracked<u64>,
    /// Exact native invocations the most recent `void_staged` wiped,
    /// with the consumed ordinal each was wiped at. Replaced at every
    /// void (an admission from an older wipe falls to the cause-neutral
    /// unretained route), bounded by the open table
    /// (`limits.open_calls`) and never identity authority by itself.
    /// The wiped ordinal scopes taint evidence: a contradiction on a
    /// wiped invocation evidences voided history, never fresh proof.
    void_wiped: Tracked<BTreeMap<JournalNativeKey, u64>>,
    /// Last sealed checked-fault epoch: the cumulative chain. Each
    /// seal's collection must open at this epoch and the seal-time
    /// re-read must still show the audited one; a post-collection move
    /// absorbs and re-baselines without voiding, while an in-bracket
    /// move or a regressed cell still voids.
    last_fault: Option<u64>,
    /// The Session drains this adapter serves, one EVENTS-map identity
    /// per attested native domain, bound exclusively by Session
    /// authority ([`JournalAdapter::bind_session_drain`]) before any
    /// collection. Presentation never pins: a drain whose EVENTS-map
    /// identity is not bound to an attested domain consumes nothing
    /// even when presented first, and a seal under a key whose domain
    /// binds another EVENTS identity refuses. Bounded by the attested
    /// domains (a subset of the key table).
    drain_pins: BTreeMap<u64, u64>,
    invalidated: bool,
    stopped: bool,
    closure_generation: u64,
    /// The one shared reservation owner (N1c): H8 open begins,
    /// model pending calls, staged H9 payloads and prospective key
    /// associations all take tickets from this ledger. H9 borrows
    /// it per call through [`ledger`](Self::ledger_mut).
    ledger: StagingLedger,
    /// Frozen resource-custody Session pair. This binds no semantic drain,
    /// closure, key, birth or H0 authority; those retain their real minters.
    resource_producers: Option<crate::attach::SessionDrainProducers>,
}

impl JournalAdapter {
    #[cfg(test)]
    pub(crate) fn new(limits: JournalLimits) -> Self {
        Self::with_ledger(limits, StagingLedger::new())
    }

    pub(crate) fn with_ledger(limits: JournalLimits, ledger: StagingLedger) -> Self {
        Self {
            seal_wait: std::cell::Cell::new(SealWait::None),
            seal_awaits_terminal: std::cell::Cell::new(false),
            seal_unbound_in_flight: std::cell::Cell::new(None),
            unbound_grace_through: std::cell::Cell::new(0),
            limits,
            consumed_through: 0,
            stream_boundary: None,
            stream_broken: false,
            scoped_break: None,
            scoped_recovery: None,
            rejection_queue: VecDeque::new(),
            rejection_active: None,
            rejection_done: Vec::new(),
            rejection_seq: 0,
            raw_rejection: None,
            s1only_open: BTreeSet::new(),
            #[cfg(test)]
            test_leaf_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            awaits_terminal_checks: std::cell::Cell::new(0),
            #[cfg(test)]
            barrier_row_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_scan_units: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_apply_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            test_recovery_units: std::cell::Cell::new(0),
            inline_credit: SCOPED_RECOVERY_SLICE,
            inline_spent: 0,
            barrier_scan: None,
            break_dispose: 0,
            break_ingest: 0,
            void_audit: 0,
            void_resync: 0,
            seal_below_fence: 0,
            audit_fault_changed_chain: 0,
            audit_fault_changed_reread: 0,
            audit_h3_loss: 0,
            audit_discarded: 0,
            audit_malformed: 0,
            audit_counter_unprovable: 0,
            audit_fault_unreadable: 0,
            audit_resource_unavailable: 0,
            audit_fault_absorbed_chain: 0,
            audit_fault_absorbed_reread: 0,
            voids_ended_joint_feed: 0,
            reentry_sibling_binds: 0,
            reentry_incarnations: 0,
            reentry_taint_lifts: 0,
            reentry_quarantine_ends: 0,
            seal_bootstrap: SealBootstrapCounts::default(),
            seal_stages: SealStageCounts::default(),
            open: OpenTable::default(),
            floors: BTreeMap::new(),
            physical_return_floors: BTreeMap::new(),
            refused: Tracked::new(Vec::new()),
            keys: Tracked::new(BTreeMap::new()),
            death_marks: BTreeMap::new(),
            fallback_pass: 0,
            image_keys: Tracked::new(BTreeMap::new()),
            binding_latest: BTreeMap::new(),
            #[cfg(test)]
            binding_resolutions: std::cell::Cell::new(0),
            #[cfg(test)]
            replay_resource_failure_once: false,
            tainted_images: Tracked::new(BTreeSet::new()),
            taint_evidence: Tracked::new(BTreeMap::new()),
            taint_overflow: Tracked::new(false),
            taint_overflow_pending: BTreeMap::new(),
            taint_overflow_after: None,
            shed_only_taints: BTreeSet::new(),
            derived_absent: BTreeMap::new(),
            lifted_images: BTreeSet::new(),
            contradictions: JournalContradictionDiagnosis::default(),
            sightings: Tracked::new(BTreeMap::new()),
            claims: Tracked::new(BTreeMap::new()),
            claim_counts: 0,
            retained_counts: BTreeMap::new(),
            retained_census_drift: false,
            claims_prune_dirty: false,
            #[cfg(test)]
            test_claim_scan_visits: 0,
            #[cfg(test)]
            test_claim_calls: 0,
            #[cfg(test)]
            test_prune_runs: 0,
            #[cfg(test)]
            #[cfg(test)]
            test_phase_trace: None,
            #[cfg(test)]
            test_prune_oracle: false,
            last_audit_failure: None,
            h3_voided_below: 0,
            voided_through: Tracked::new(0),
            void_wiped: Tracked::new(BTreeMap::new()),
            last_fault: None,
            drain_pins: BTreeMap::new(),
            invalidated: false,
            stopped: false,
            closure_generation: 0,
            ledger,
            resource_producers: None,
        }
    }

    /// The shared reservation ledger (read side).
    pub(crate) fn ledger(&self) -> &StagingLedger {
        &self.ledger
    }

    /// The shared reservation ledger (charge side): H9 staging and
    /// the key-use reducer borrow it per call.
    pub(crate) fn ledger_mut(&mut self) -> &mut StagingLedger {
        &mut self.ledger
    }

    /// Remove actual retained values before refunding their physical role.
    /// The fixed ledger bounds this scan; collecting keys never allocates.
    fn remove_open_where(&mut self, mut remove: impl FnMut(&JournalNativeKey, &OpenEntry) -> bool) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let mut keys = [(0, 0); MAX_UNSETTLED_STAGED];
        let mut count = 0;
        for (key, entry) in &self.open {
            if remove(key, entry) {
                keys[count] = *key;
                count += 1;
            }
        }
        for key in &keys[..count] {
            let removed = self.take_open(*key).expect("retained key");
            if removed.converted_ticket.is_none() {
                self.retained_member_dec(
                    identity_of_begin(&removed.begin),
                    RetainedMember::Open(*key),
                );
            }
            self.ledger.release_h8open(removed.begin_ordinal);
        }
    }

    fn bind_resource_producers(
        &mut self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        match &self.resource_producers {
            Some(retained) => retained.same_producers(producers),
            None => {
                self.resource_producers = Some(producers.clone());
                true
            }
        }
    }

    /// The current consumption frontier: the highest ordinal consumed, in
    /// any form. The only source of seal frontiers besides older held
    /// values, so a seal can never claim unconsumed history.
    /// Test-only read of the consumed ordinal: H9 scenes mirror the
    /// seal's H3 coverage claim against it. Production passes the
    /// opaque frontier through, never minting from raw cuts.
    #[cfg(test)]
    pub(crate) fn consumed_through_for_test(&self) -> u64 {
        self.consumed_through
    }

    /// Whether history through `ordinal` is voided: births naming a cut
    /// strictly below the voided ordinal refuse (`BelowVoidFence`).
    #[cfg(test)]
    pub(crate) fn voids_through_for_test(&self, ordinal: ConsumptionOrdinal) -> bool {
        *self.voided_through >= ordinal.0
    }

    /// Test-only read of the exact void fence.
    #[cfg(test)]
    pub(crate) fn voided_through_for_test(&self) -> u64 {
        *self.voided_through
    }

    /// Test-only route to the production image taint, for a stashed
    /// admission whose retained original a taint (not a void) removed.
    #[cfg(test)]
    pub(crate) fn taint_image_for_test(&mut self, image: (u64, u64)) {
        self.taint_image(image, TaintCause::SightingFailure);
    }

    /// Test-only read of the stream break flag: the re-sync
    /// positives pin the broken stream after the malformed quantum
    /// and its clearing on the next unlinked collect. Production
    /// resolves and clears this only through `resolve_birth_cut`.
    #[cfg(test)]
    pub(crate) fn stream_broken_for_test(&self) -> bool {
        self.stream_broken
    }

    /// Break the linked stream while ingesting, as a non-contiguous cut
    /// does in `IngestedRaw` ingestion (no raw disposal, custody held).
    #[cfg(test)]
    pub(crate) fn break_stream_for_test(&mut self) {
        self.stream_broken = true;
    }

    /// Record a watchdog scoped break for one stuck session: each
    /// member is (caller, domain tag, image cookie/exec, router). A
    /// pending break unions with the new members (both still need
    /// voiding); a stream break subsumes any pending scoped break at
    /// consume time. Members name bindings; the scope covers each
    /// binding's current incarnation.
    pub(crate) fn break_scoped_for_watchdog(&mut self, members: &[(u32, u64, (u64, u64), u64)]) {
        let scoped: Vec<(JournalDomainKey, (u64, u64))> = members
            .iter()
            .map(|(caller, tag, image, router)| {
                let base = JournalDomainKey {
                    domain_tag: *tag,
                    caller: *caller,
                    cookie: image.0,
                    exec: image.1,
                    router: *router,
                    incarnation: 0,
                };
                (self.binding_scoped_key(base), *image)
            })
            .collect();
        let entry = self
            .scoped_break
            .get_or_insert_with(ScopedWatchdogBreak::default);
        for (key, image) in scoped {
            if !entry.domains.contains(&key) {
                entry.domains.push(key);
            }
            if !entry.images.contains(&image) {
                entry.images.push(image);
            }
        }
    }

    /// Take the pending watchdog scoped break for the Idle void, if one
    /// stands.
    pub(crate) fn take_scoped_break(&mut self) -> Option<ScopedWatchdogBreak> {
        self.scoped_break.take()
    }

    /// Whether a watchdog scoped break pends: the Idle void observes
    /// this while prepaying and takes the break only once its lease
    /// exists, so a temporary pool refusal keeps the scope for retry.
    pub(crate) fn scoped_break_pending(&self) -> bool {
        self.scoped_break.is_some()
    }

    /// Drop a pending watchdog scoped break unconsumed: a stream void
    /// already wiped its whole scope.
    pub(crate) fn drop_scoped_break(&mut self) {
        self.scoped_break = None;
    }

    /// Test-only read of the scoped recovery progress: (phase label,
    /// wiped-open members, wiped-refused members), or None when no
    /// recovery stands.
    #[cfg(test)]
    pub(crate) fn scoped_recovery_progress_for_test(&self) -> Option<(&'static str, usize, usize)> {
        let recovery = self.scoped_recovery.as_ref()?;
        let phase = match recovery.phase {
            ScopedRecoveryPhase::ClassifyOpen { .. } => "classify-open",
            ScopedRecoveryPhase::ClassifyRefused { .. } => "classify-refused",
            ScopedRecoveryPhase::Preserve { .. } => "preserve",
            ScopedRecoveryPhase::PreserveTaint { .. } => "preserve-taint",
            ScopedRecoveryPhase::PreserveDoom { .. } => "preserve-doom",
            ScopedRecoveryPhase::OverflowDrain => "overflow-drain",
            ScopedRecoveryPhase::TaintDrainOpen { .. } => "taint-drain-open",
            ScopedRecoveryPhase::TaintDrainRefused { .. } => "taint-drain-refused",
            ScopedRecoveryPhase::Fence { .. } => "fence",
            ScopedRecoveryPhase::FenceAll { .. } => "fence-all",
            ScopedRecoveryPhase::WipeOpen { .. } => "wipe-open",
            ScopedRecoveryPhase::WipeRefused { .. } => "wipe-refused",
            ScopedRecoveryPhase::StopOpen { .. } => "stop-open",
            ScopedRecoveryPhase::StopRefused { .. } => "stop-refused",
            ScopedRecoveryPhase::StopKeys { .. } => "stop-keys",
            ScopedRecoveryPhase::StopClear => "stop-clear",
            ScopedRecoveryPhase::ScopeAll { .. } => "scope-all",
            ScopedRecoveryPhase::DoomOpen { .. } => "doom-open",
            ScopedRecoveryPhase::DoomRefused { .. } => "doom-refused",
            ScopedRecoveryPhase::RawKeys { .. } => "raw-keys",
            ScopedRecoveryPhase::RawOpen { .. } => "raw-open",
            ScopedRecoveryPhase::RawRefused { .. } => "raw-refused",
            ScopedRecoveryPhase::RawClaims { .. } => "raw-claims",
            ScopedRecoveryPhase::S1Subjects { .. } => "s1-subjects",
            ScopedRecoveryPhase::S1Tainted { .. } => "s1-tainted",
            ScopedRecoveryPhase::S1Refuse { .. } => "s1-refuse",
            ScopedRecoveryPhase::S1Dispose { .. } => "s1-dispose",
            ScopedRecoveryPhase::Retire => "retire",
            ScopedRecoveryPhase::Done => "done",
        };
        Some((
            phase,
            recovery.wiped_open.len(),
            recovery.wiped_refused.len(),
        ))
    }

    /// Test-only count of journal leaves visited by recovery and
    /// rejection work so far.
    #[cfg(test)]
    pub(crate) fn leaf_visits_for_test(&self) -> usize {
        self.test_leaf_visits.get()
    }

    /// Test-only cumulative paid units through adapter recovery slices
    /// so far: every unit a void, deferred rejection or taint drain
    /// debited, harvested per slice. Journal leaves and model retire
    /// units are subsets; claim-probe deposits, doom decisions and
    /// empty-table probes make up the rest.
    #[cfg(test)]
    pub(crate) fn recovery_units_for_test(&self) -> usize {
        self.test_recovery_units.get()
    }

    /// Test-only: void work outstanding on the next Idle tick. Deferred
    /// rejections always drain first (even on a terminal adapter); past
    /// them, a terminal adapter (invalidated, stopped, consumed through)
    /// reports no void, while a healthy one works while a stream break,
    /// a scoped break, a recovery, or taint-overflow marks stand. The
    /// Idle void path spends the tick's budget while this holds (or
    /// reports no void once it clears), so a budget-1 driver asserts
    /// exactly one spent unit per outstanding poll.
    #[cfg(test)]
    pub(crate) fn void_outstanding_for_test(&self) -> bool {
        if self.rejection_pending() {
            return true;
        }
        if self.invalidated || self.stopped || self.consumed_through == u64::MAX {
            return false;
        }
        self.stream_broken
            || self.scoped_break.is_some()
            || self.scoped_recovery.is_some()
            || self.has_taint_overflow_pending()
    }

    /// Test-only maximum queued claims on one staged identity. A claim
    /// probe over an identity (no image) prices exactly its queued
    /// claims, so this bounds every classify/wipe probe in a void.
    #[cfg(test)]
    pub(crate) fn max_queued_claims_for_test(&self) -> usize {
        self.claims
            .values()
            .map(|claimants| claimants.values().map(VecDeque::len).sum::<usize>())
            .max()
            .unwrap_or(0)
    }

    /// Test-only count of staged open entries carrying an unbounded
    /// abandonment (the same predicate the preservation read uses).
    /// Only these rows can need a preservation basis, a doom decision
    /// or a wipe excuse probe; settled rows cost their reads alone.
    #[cfg(test)]
    pub(crate) fn unbounded_open_for_test(&self) -> usize {
        self.open
            .values()
            .filter(|entry| {
                entry.abandon.as_ref().is_some_and(|staged| {
                    abandon_disposition(staged.abandon.reason())
                        == Some(AbandonDisposition::UnboundedInvalidation)
                })
            })
            .count()
    }

    /// Test-only deferred-rejection backlog: queued plans plus whether a
    /// recovery cursor is active. The void drains these before its own
    /// recovery under the same budget, so a void bound samples this.
    #[cfg(test)]
    pub(crate) fn rejections_for_test(&self) -> (usize, bool) {
        (self.rejection_queue.len(), self.rejection_active.is_some())
    }

    /// Test-only pending void scope: stuck domain keys and stuck images
    /// from the active recovery, else the pending scoped break, plus
    /// whether the active recovery voids the whole stream (a stream
    /// recovery carries an empty scope and fences every key instead);
    /// `None` when no void stands. A scoped fence visits each stuck
    /// domain once.
    #[cfg(test)]
    pub(crate) fn void_scope_for_test(&self) -> Option<(usize, usize, bool)> {
        if let Some(recovery) = self.scoped_recovery.as_ref() {
            return Some((
                recovery.scope.domains.len(),
                recovery.scope.images.len(),
                recovery.stream,
            ));
        }
        let scope = self.scoped_break.as_ref()?;
        Some((scope.domains.len(), scope.images.len(), false))
    }

    /// Test-only harvest of one finished recovery slice's debited units
    /// into the cumulative counter.
    #[cfg(test)]
    fn harvest_recovery_units(&self, credit: &Credit<'_>) {
        let spent = credit.spent();
        self.test_recovery_units
            .set(self.test_recovery_units.get() + spent);
    }

    /// Test-only count of terminal-input checks so far.
    #[cfg(test)]
    pub(crate) fn awaits_terminal_checks_for_test(&self) -> usize {
        self.awaits_terminal_checks.get()
    }

    /// Test-only count of staging rows examined by seal barrier checks
    /// so far (open plus refused, in scan order, short-circuiting on
    /// the first barrier when one stands).
    #[cfg(test)]
    pub(crate) fn barrier_row_visits_for_test(&self) -> usize {
        self.barrier_row_visits.get()
    }

    /// Test-only count of paid production-seal scan units so far: every
    /// row, identity and prepaid decision unit.
    #[cfg(test)]
    pub(crate) fn seal_scan_units_for_test(&self) -> usize {
        self.seal_scan_units.get()
    }

    /// Test-only upper bound on the paid units one production seal of
    /// `key`'s image can charge, from the charge model over the live
    /// tables: one unit per staged row, at most one per identity (each
    /// identity comes from a staged row), the largest prepaid decision
    /// (conversion), plus the one settlement credit. Tests derive their
    /// poll bounds from this, never from a bare constant.
    #[cfg(test)]
    pub(crate) fn seal_charge_bound_for_test(&self, image: (u64, u64)) -> usize {
        let rows = self.open.len() + self.refused.len();
        let keys = self.image_keys.get(&image).map_or(0, Vec::len);
        seal_advance_units_bound(rows, keys)
    }

    /// Test-only count of bound keys (every image), for derived seal
    /// poll bounds.
    #[cfg(test)]
    pub(crate) fn key_count_for_test(&self) -> usize {
        self.keys.len()
    }

    /// Test-only count of rows decided seals' applications visited after
    /// their prepay so far.
    #[cfg(test)]
    pub(crate) fn seal_apply_visits_for_test(&self) -> usize {
        self.seal_apply_visits.get()
    }

    /// Test-only: stage `rows` synthetic unconverted open entries cloned
    /// from a retained one onto an unkeyed foreign image, above every cut
    /// (so they bar nothing), each with its census membership and custody
    /// charge, so bounded recovery work has many journal rows to visit.
    #[cfg(test)]
    pub(crate) fn populate_foreign_open_rows_for_test(&mut self, rows: usize) {
        let template = *self.open.values().next().expect("a retained open entry");
        for index in 0..rows as u64 {
            let native = (u64::MAX - 1, index);
            let mut entry = template;
            entry.image = (template.image.0 ^ 0x5eed_0000, template.image.1);
            entry.begin_ordinal = u64::MAX / 2 + index;
            entry.end = None;
            entry.abandon = None;
            entry.converted_ticket = None;
            entry.converted_for = None;
            entry.end_converted = false;
            entry.raw_resource = None;
            entry.collected_origin = None;
            entry.s1only_subject = None;
            self.ledger
                .charge_h8open(entry.begin_ordinal, 1)
                .expect("synthetic custody charges");
            self.retained_member_inc(
                identity_of_begin(&entry.begin),
                RetainedMember::Open(native),
            );
            assert!(self.open.insert(native, entry).is_none());
        }
    }

    /// Test-only: stage foreign refused rows above every cut (clear,
    /// barring nothing), each with its census membership, so a bounded
    /// seal scan ends in its refused phase. The barrier visits opens by
    /// key then refused by index, so these rows are always the scan's
    /// tail: a final refused row spending the last credit pins the
    /// exact-fit boundary (clear at zero must yield before settlement).
    #[cfg(test)]
    pub(crate) fn populate_foreign_refused_rows_for_test(&mut self, rows: usize) {
        let template = *self.open.values().next().expect("a retained open entry");
        let foreign = (
            template.image.0 ^ 0x5eed_0001,
            template.image.1 ^ 0x5eed_0001,
        );
        assert!(
            !self.image_keys.contains_key(&foreign),
            "foreign refused image stays unbound"
        );
        for index in 0..rows as u64 {
            let refused = RefusedBegin {
                cut: u64::MAX / 2 + index,
                image: foreign,
                pid_tgid: 0x0100_0001,
                function: 0,
                slot: 0,
                session: 0,
                mechanism: 0,
                slot_id: 0,
                user_type: 0,
                capture: 0,
                flags: 0,
                entry_ns: u64::MAX / 2 + 10_000 + index,
                session_status: 0,
                layout: 0,
                corroborated_return: None,
            };
            self.retained_refused_inc(&refused);
            self.refused.edit().push(refused);
        }
    }

    /// Test-only: stage one unbound refused barrier row at the end of the
    /// refused table, on a foreign image at `frontier` so it bars every
    /// seal past it. A bounded scan must visit every clear before it;
    /// unlike a clear exact-fit, a barrier exact-fit decides at zero
    /// (a retry advances nothing, so no settlement credit is owed).
    #[cfg(test)]
    pub(crate) fn populate_unbound_refused_barrier_row_for_test(&mut self, frontier: u64) {
        let template = *self.open.values().next().expect("a retained open entry");
        let foreign = (
            template.image.0 ^ 0x5eed_0002,
            template.image.1 ^ 0x5eed_0002,
        );
        assert!(
            !self.image_keys.contains_key(&foreign),
            "unbound refused image stays unbound"
        );
        let refused = RefusedBegin {
            cut: frontier,
            image: foreign,
            pid_tgid: 0x0100_0002,
            function: 0,
            slot: 0,
            session: 0,
            mechanism: 0,
            slot_id: 0,
            user_type: 0,
            capture: 0,
            flags: 0,
            entry_ns: u64::MAX / 2 + 20_000,
            session_status: 0,
            layout: 0,
            corroborated_return: None,
        };
        self.retained_refused_inc(&refused);
        self.refused.edit().push(refused);
    }

    /// Test-only: [`Self::populate_unbound_barrier_row_for_test`] whose
    /// BEGIN already has its END at `frontier`: settled unbound history
    /// the frame holds, which only a void or a refusal disposal sheds,
    /// so the seal retries instead of advancing as future input.
    #[cfg(test)]
    pub(crate) fn populate_unbound_settled_barrier_row_for_test(&mut self, frontier: u64) {
        let end = self
            .open
            .values()
            .find_map(|entry| entry.end)
            .expect("a retained open entry with an END");
        self.populate_unbound_barrier_row_for_test(frontier);
        let mut entry = self.open.get_mut(&(u64::MAX, 0)).expect("staged barrier");
        entry.end = Some(StagedEnd {
            ordinal: frontier,
            end: end.end,
        });
    }

    /// Test-only: stage one unbound barrier row at the end of the open
    /// table (native `(u64::MAX, 0)`, past every
    /// [`Self::populate_foreign_open_rows_for_test`] clear), on the same
    /// foreign image but at `frontier` so it bars every seal past it. A
    /// bounded scan must visit every clear before it; a cached decision
    /// must spare every same-frame retry the rescan. Its BEGIN is still
    /// in flight at the cut (no terminal), like a live caller's call
    /// whose return lands in the next quantum.
    #[cfg(test)]
    pub(crate) fn populate_unbound_barrier_row_for_test(&mut self, frontier: u64) {
        self.populate_unbound_in_flight_row_at_for_test((u64::MAX, 0), frontier);
    }

    /// Test-only: [`Self::populate_unbound_barrier_row_for_test`] at an
    /// explicit native key and begin ordinal (several in-flight rows).
    #[cfg(test)]
    pub(crate) fn populate_unbound_in_flight_row_at_for_test(
        &mut self,
        native: JournalNativeKey,
        ordinal: u64,
    ) {
        let template = *self.open.values().next().expect("a retained open entry");
        let mut entry = template;
        entry.image = (template.image.0 ^ 0x5eed_0000, template.image.1);
        entry.begin_ordinal = ordinal;
        entry.end = None;
        entry.abandon = None;
        entry.converted_ticket = None;
        entry.converted_for = None;
        entry.end_converted = false;
        entry.raw_resource = None;
        entry.collected_origin = None;
        entry.s1only_subject = None;
        // The barrier's begin ordinal sits at the sealed frontier, which
        // real history already charges; custody needs a unique ticket, so
        // charge a synthetic one past every clear instead of colliding.
        let custody = u64::MAX / 2 + self.open.len() as u64 + 1_000_000;
        self.ledger
            .charge_h8open(custody, 1)
            .expect("synthetic custody charges");
        self.retained_member_inc(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        assert!(self.open.insert(native, entry).is_none());
    }

    /// Test-only read of the adapter invalidation flag; see above.
    #[cfg(test)]
    pub(crate) fn invalidated_for_test(&self) -> bool {
        self.invalidated
    }

    /// Test-only read of one image's preservation basis progress:
    /// (live keys collected so far, whether the basis is complete),
    /// or (0, false) when no recovery stands or the image is
    /// untouched. One-credit machine twins assert the built count
    /// grows by at most one leaf per poll.
    #[cfg(test)]
    pub(crate) fn preserve_basis_progress_for_test(&self, image: (u64, u64)) -> (usize, bool) {
        match self
            .scoped_recovery
            .as_ref()
            .and_then(|recovery| recovery.preserve_basis.get(&image))
        {
            Some(basis) => (basis.live.len(), basis.done),
            None => (0, false),
        }
    }

    /// Whether a lost-quantum fence can resync the next collection: the
    /// post-flag mirror of the fail-closed arms in `resolve_birth_cut`. A
    /// stopped adapter never resyncs; on a linked lane a spent consumption
    /// frontier (`MAX`) leaves no frontier to fence. The running re-arm
    /// checks this before abandoning: when no resync is possible the
    /// recovery cannot land, so the machine keeps the latched stop
    /// instead of spending re-arms on it.
    pub(crate) fn lost_quantum_can_resync(&self, linked: bool) -> bool {
        !self.stopped && (!linked || self.consumed_through != u64::MAX)
    }

    /// Stop the adapter (tests: the stopped twin poses the lane the
    /// re-arm pre-check refuses).
    #[cfg(test)]
    pub(crate) fn stop_for_test(&mut self) {
        self.stopped = true;
    }

    /// Read-only allocation identity check; this never binds a new producer.
    pub(crate) fn retains_producers(
        &self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        self.resource_producers
            .as_ref()
            .is_some_and(|held| held.same_producers(producers))
    }

    #[cfg(test)]
    pub(crate) fn image_tainted_for_test(&self, image: (u64, u64)) -> bool {
        self.is_tainted(image)
    }

    #[cfg(test)]
    pub(crate) fn image_sighted_for_test(&self, image: (u64, u64)) -> bool {
        self.sightings.contains_key(&image)
    }

    /// Tests-only disagreement: replace one open original's collected
    /// origin so predicates that require it to equal the admission's
    /// origin can be exercised.
    #[cfg(test)]
    pub(crate) fn replace_collected_origin_for_test(
        &mut self,
        native: JournalNativeKey,
        origin: Option<joint_driver::CollectedCallOrigin>,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.collected_origin = origin;
        true
    }

    /// Tests-only disagreement: change one open original's function so
    /// the entry-versus-admission function checks can be exercised.
    #[cfg(test)]
    pub(crate) fn replace_open_function_for_test(
        &mut self,
        native: JournalNativeKey,
        function: u32,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.function = function;
        true
    }

    /// Tests-only missing terminal: drop one open original's staged END
    /// so the disposal path's expected-absent branch can be exercised.
    #[cfg(test)]
    pub(crate) fn clear_open_end_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.end = None;
        true
    }

    /// Tests-only post-frontier END: move one open original's staged END
    /// ordinal past the frame frontier, keeping its bytes. Only the
    /// END-ordinal check changes, so the stop-loss twin isolates it.
    #[cfg(test)]
    pub(crate) fn shift_open_end_past_frontier_for_test(
        &mut self,
        native: JournalNativeKey,
        frontier: u64,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        let Some(end) = entry.end.as_mut() else {
            return false;
        };
        end.ordinal = frontier.saturating_add(1);
        true
    }

    /// Tests-only post-frontier BEGIN: move one open original's BEGIN
    /// ordinal past the frame frontier. The H8Open ledger charge stays
    /// keyed at the original ordinal (re-keying is impossible: one
    /// H8Open row per operation), so on the END path the ledger link
    /// breaks too and custody refuses first; the incomplete and
    /// unclaimed paths check no ledger and isolate the ordinal alone.
    #[cfg(test)]
    pub(crate) fn shift_open_begin_past_frontier_for_test(
        &mut self,
        native: JournalNativeKey,
        frontier: u64,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.begin_ordinal = frontier.saturating_add(1);
        true
    }

    /// Tests-only staged abandon: attach a forged (but validator-clean)
    /// ABANDON terminal to one open original, so the stop-loss twin
    /// exercises the abandon arm with every other check passing.
    #[cfg(test)]
    pub(crate) fn pose_open_abandon_for_test(
        &mut self,
        native: JournalNativeKey,
        ordinal: u64,
    ) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_ABANDON_BYTES, JOURNAL_KIND_ABANDON, JOURNAL_REASON_STOP_CLEANUP,
            JOURNAL_VERSION,
        };
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let mut bytes = [0u8; JOURNAL_ABANDON_BYTES];
        bytes[0..2].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
        bytes[2..4].copy_from_slice(&(JOURNAL_ABANDON_BYTES as u16).to_le_bytes());
        bytes[4] = JOURNAL_KIND_ABANDON;
        bytes[8..16].copy_from_slice(&native.0.to_le_bytes());
        bytes[16..24].copy_from_slice(&native.1.to_le_bytes());
        bytes[24..32].copy_from_slice(&entry.begin.pid_tgid().to_le_bytes());
        bytes[32..40].copy_from_slice(&entry.image.0.to_le_bytes());
        bytes[40..48].copy_from_slice(&entry.image.1.to_le_bytes());
        bytes[48..52].copy_from_slice(&entry.begin.slot().to_le_bytes());
        bytes[52..56].copy_from_slice(&JOURNAL_REASON_STOP_CLEANUP.to_le_bytes());
        let Some(abandon) = p11scope_ebpf_common::object_journal::validate_abandon(&bytes) else {
            return false;
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.abandon = Some(StagedAbandon { ordinal, abandon });
        true
    }

    /// Tests-only corroborated return: mark one open original's return
    /// corroborated, so the stop-loss twin isolates that predicate.
    #[cfg(test)]
    pub(crate) fn pose_open_corroborated_for_test(
        &mut self,
        native: JournalNativeKey,
        value: u64,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.corroborated_return = Some(value);
        true
    }

    /// Tests-only dropped lineage: clear one open original's resource
    /// reservation, so the stop-loss twin isolates that predicate.
    #[cfg(test)]
    pub(crate) fn clear_open_raw_resource_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.raw_resource = None;
        true
    }

    /// Tests-only late delivery: drop one open original's staged END,
    /// so the delayed-END twin isolates that predicate (BEGIN
    /// retained, ordinary return admitted, END not yet ingested).
    /// False unless the entry exists with a staged END to drop.
    #[cfg(test)]
    pub(crate) fn pose_drop_staged_end_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        if entry.end.is_none() {
            return false;
        }
        entry.end = None;
        true
    }

    /// Tests-only read of the physical return fence: the reserved
    /// namespaces and their fenced return timestamps, so the
    /// orphan-release twin pins the fence advance.
    #[cfg(test)]
    pub(crate) fn physical_return_floors_for_test(&self) -> BTreeMap<u64, u64> {
        self.physical_return_floors.clone()
    }

    /// Tests-only image disagreement: change one open original's image
    /// link without touching its BEGIN bytes (so its identity and every
    /// claim lookup still resolve), isolating the image checks.
    #[cfg(test)]
    pub(crate) fn replace_open_image_for_test(
        &mut self,
        native: JournalNativeKey,
        image: (u64, u64),
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.image = image;
        true
    }

    /// Tests-only S1-only mark: flag one open original as S1-owned
    /// under its sole claimant (else its sole bound key), so the
    /// stop-loss twin exercises the other-owner skip arm.
    #[cfg(test)]
    pub(crate) fn pose_open_s1only_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let image = entry.image;
        let soles: Vec<JournalDomainKey> = self
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let key = if let [key] = soles.as_slice() {
            *key
        } else {
            let bound = self.image_keys.get(&image).cloned().unwrap_or_default();
            let [key] = bound.as_slice() else {
                return false;
            };
            *key
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.s1only_subject = Some(key);
        true
    }

    /// Tests-only broken ledger link: release one open original's H8Open
    /// charge, so the completed-staging ledger check fails while every
    /// other predicate passes.
    #[cfg(test)]
    pub(crate) fn release_open_ledger_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Tests-only dropped return floor: forget one open original's
    /// physical-return namespace floor, so the custody twin exercises
    /// the floor invariant without consuming any claim.
    #[cfg(test)]
    pub(crate) fn drop_open_return_floor_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        self.physical_return_floors.remove(&entry.begin.pid_tgid());
        true
    }

    /// Tests-only claim corruption: flip the sole claimant's return
    /// value for one open original, so the claim-shape check fails
    /// while identity, fingerprint and every END-derived predicate
    /// still pass. Refuses ambiguous shapes.
    #[cfg(test)]
    pub(crate) fn corrupt_claim_rv_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let soles: Vec<JournalDomainKey> = self
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let [key] = soles.as_slice() else {
            return false;
        };
        let Some(claim) = self
            .claims
            .edit()
            .get_mut(&identity)
            .and_then(|claimants| claimants.get_mut(key))
            .and_then(|mine| mine.front_mut())
        else {
            return false;
        };
        claim.rv ^= 0x00ff_00ff_00ff_00ff;
        true
    }

    /// Tests-only ambiguity: queue one more claim under the identity's
    /// sole claimant for one open original, cloning the front claim at
    /// `admission`. Unlike production admission this poses no image
    /// taint: the twin drives the ambiguity into the stop classifier
    /// instead. Refuses ambiguous shapes (use the keyed form to add a
    /// second key's claim).
    #[cfg(test)]
    pub(crate) fn pose_extra_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let soles: Vec<JournalDomainKey> = self
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let [key] = soles.as_slice() else {
            return false;
        };
        self.pose_extra_claim_for_key_for_test(native, *key, admission)
    }

    /// Tests-only keyed ambiguity: queue one more claim under `key`
    /// for one open original's identity, cloning the front claim at
    /// `admission` (taint-free, like the sole form).
    #[cfg(test)]
    fn pose_extra_claim_for_key_for_test(
        &mut self,
        native: JournalNativeKey,
        key: JournalDomainKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let Some(front) = self
            .claims
            .get(&identity)
            .and_then(|claimants| claimants.values().next())
            .and_then(|mine| mine.front().copied())
        else {
            return false;
        };
        self.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default()
            .push_back(AdmittedJournalClaim { admission, ..front });
        self.claim_counts += 1;
        true
    }

    /// Tests-only capable doom: the exact state a void's negative
    /// evidence leaves on one tracked key grounded in a capable frame
    /// (the void-doom arm of the recovery: refused, its capable death
    /// mark recorded, the global and the key's own fence at the
    /// consumed upper). The death rule never mints past it; only
    /// quarantine-end does.
    #[cfg(test)]
    pub(crate) fn pose_capable_doom_for_test(&mut self, proof: JournalDomainProof) -> bool {
        let lived = self.key_is_live(proof.key);
        if !self.keys.contains_key(&proof.key) {
            return false;
        }
        self.keys
            .edit()
            .get_mut(&proof.key)
            .expect("posed key")
            .refused = true;
        self.note_refused_mark(proof.key, true);
        self.claims_prune_dirty |= lived;
        let fenced = (*self.voided_through).max(self.consumed_through);
        *self.voided_through.edit() = fenced;
        let key_fence = self.keys[&proof.key].void_fence.max(fenced);
        self.keys
            .edit()
            .get_mut(&proof.key)
            .expect("posed key")
            .void_fence = key_fence;
        true
    }

    /// Tests-only sibling key: bind one more live key to one open
    /// original's image (the p11-kit/two-instance shape), mirroring the
    /// production mint without any birth.
    #[cfg(test)]
    pub(crate) fn pose_sibling_key_for_test(&mut self, native: JournalNativeKey) -> bool {
        self.sibling_key_for_test(native).is_some()
    }

    /// Tests-only two-key claim: bind the sibling key (like
    /// [`Self::pose_sibling_key_for_test`]) and queue one claim under
    /// it for the open original's identity at `admission`.
    #[cfg(test)]
    pub(crate) fn pose_sibling_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(sibling) = self.sibling_key_for_test(native) else {
            return false;
        };
        self.pose_extra_claim_for_key_for_test(native, sibling, admission)
    }

    #[cfg(test)]
    fn sibling_key_for_test(&mut self, native: JournalNativeKey) -> Option<JournalDomainKey> {
        let entry = self.open.get(&native)?;
        let image = entry.image;
        let sibling = JournalDomainKey {
            domain_tag: u64::MAX,
            caller: u32::MAX,
            cookie: image.0,
            exec: image.1,
            router: u64::MAX,
            incarnation: u32::MAX,
        };
        if self.keys.contains_key(&sibling) {
            return None;
        }
        self.keys
            .edit()
            .insert(sibling, JournalDomainState::default());
        self.image_keys
            .edit()
            .entry(image)
            .or_default()
            .push(sibling);
        Some(sibling)
    }

    /// Tests-only END clock surgery: rewrite one open original's staged
    /// END event clock (timestamp and duration independently) through
    /// the real record validator, so the twin isolates the fingerprint
    /// (duration-only shift), timestamp (joint shift) and END-agreement
    /// (rewound timestamp) predicates. Full-form ENDs only.
    #[cfg(test)]
    pub(crate) fn shift_open_end_clock_for_test(
        &mut self,
        native: JournalNativeKey,
        ts_ns: u64,
        duration_ns: u64,
    ) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_COMMON_BYTES, JOURNAL_END_FULL_BYTES, decode_journal_record,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let Some(staged) = entry.end else {
            return false;
        };
        let raw = staged.end.raw_bytes();
        if raw.len() != JOURNAL_END_FULL_BYTES {
            return false;
        }
        let mut patched = [0u8; JOURNAL_END_FULL_BYTES];
        patched.copy_from_slice(raw);
        patched[JOURNAL_COMMON_BYTES..JOURNAL_COMMON_BYTES + 8]
            .copy_from_slice(&ts_ns.to_le_bytes());
        patched[JOURNAL_COMMON_BYTES + 8..JOURNAL_COMMON_BYTES + 16]
            .copy_from_slice(&duration_ns.to_le_bytes());
        let rows = publish_object_descriptors();
        let Some(p11scope_ebpf_common::object_journal::JournalRecord::End(end)) =
            decode_journal_record(&patched, &rows)
        else {
            return false;
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.end = Some(StagedEnd {
            ordinal: staged.ordinal,
            end,
        });
        true
    }

    /// Tests-only END stamp surgery: flip one byte of one open
    /// original's staged END continuity entry stamp through the real
    /// record validator, so the twin isolates the END-agreement
    /// predicate (the stamp feeds nothing else on the path).
    /// Full-form ENDs only.
    #[cfg(test)]
    pub(crate) fn patch_open_end_stamp_for_test(&mut self, native: JournalNativeKey) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_COMMON_BYTES, JOURNAL_END_FULL_BYTES, decode_journal_record,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let Some(staged) = entry.end else {
            return false;
        };
        let raw = staged.end.raw_bytes();
        if raw.len() != JOURNAL_END_FULL_BYTES {
            return false;
        }
        // Event (328) + continuity first word (8): the entry
        // stamp's first byte. Continuity is private helper data, so
        // the validator takes the patched record.
        const STAMP_AT: usize = JOURNAL_COMMON_BYTES + 328 + 8;
        let mut patched = [0u8; JOURNAL_END_FULL_BYTES];
        patched.copy_from_slice(raw);
        patched[STAMP_AT] ^= 0xff;
        let rows = publish_object_descriptors();
        let Some(p11scope_ebpf_common::object_journal::JournalRecord::End(end)) =
            decode_journal_record(&patched, &rows)
        else {
            return false;
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.end = Some(StagedEnd {
            ordinal: staged.ordinal,
            end,
        });
        true
    }

    /// Tests-only END clock read: one open original's staged END
    /// (ordinal, event timestamp, event duration).
    #[cfg(test)]
    pub(crate) fn open_end_clock_for_test(
        &self,
        native: JournalNativeKey,
    ) -> Option<(u64, u64, u64)> {
        let entry = self.open.get(&native)?;
        let staged = entry.end?;
        let event = staged.end.payload_base().event;
        Some((staged.ordinal, event.ts_ns, event.duration_ns))
    }

    /// Tests-only vanished open: drop one open original's retained entry
    /// (with its ledger charge and census member) while keeping its
    /// claims, so the twin drives a staged head with no open entry.
    #[cfg(test)]
    pub(crate) fn drop_open_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.take_open(native) else {
            return false;
        };
        self.retained_member_dec(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Tests-only slot read: one open original's attested slot, so the
    /// twin pins which call each counted loss consumed.
    #[cfg(test)]
    pub(crate) fn retained_start_slot_for_test(&self, native: JournalNativeKey) -> Option<u32> {
        self.open.get(&native).map(|entry| entry.begin.slot())
    }

    /// Tests-only image read: one open original's linked image, so the
    /// twin pins unattributed rows to their exact image.
    #[cfg(test)]
    pub(crate) fn retained_start_image_for_test(
        &self,
        native: JournalNativeKey,
    ) -> Option<(u64, u64)> {
        self.open.get(&native).map(|entry| entry.image)
    }

    /// Tests-only census size: total retained members (N6 pin: every
    /// `take_open` pairs with its `retained_member_dec`).
    #[cfg(test)]
    pub(crate) fn retained_census_len_for_test(&self) -> usize {
        self.retained_counts.values().map(Vec::len).sum()
    }

    /// Tests-only stale claim: file one unstaged claim under the
    /// image's sole bound key for one open original's identity,
    /// cloning the shape's front claim when one exists, else the
    /// adapter's first claim. The twin builds deterministic
    /// claimed-but-unstaged opens from unclaimed ones. Refuses
    /// multi-bound images and already-claimed shapes.
    #[cfg(test)]
    pub(crate) fn forge_stale_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let image = entry.image;
        if self.claims.get(&identity).is_some() {
            return false;
        }
        let bound = self.image_keys.get(&image).cloned().unwrap_or_default();
        let [key] = bound.as_slice() else {
            return false;
        };
        let key = *key;
        let template = self
            .claims
            .get(&identity)
            .and_then(|claimants| claimants.values().next())
            .and_then(|mine| mine.front().copied())
            .or_else(|| {
                self.claims
                    .values()
                    .flat_map(|claimants| claimants.values())
                    .flat_map(|mine| mine.front().copied())
                    .next()
            });
        let Some(template) = template else {
            return false;
        };
        self.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default()
            .push_back(AdmittedJournalClaim {
                admission,
                ..template
            });
        self.claim_counts += 1;
        true
    }

    /// Images with unconverted staging (open or refused) that no bound
    /// key accounts for: the input `has_unbound_staging` refuses on.
    #[cfg(test)]
    pub(crate) fn unbound_staging_images_for_test(&self) -> BTreeSet<(u64, u64)> {
        self.open
            .values()
            .filter(|entry| entry.converted_ticket.is_none())
            .map(|entry| entry.image)
            .chain(self.refused.iter().map(|refused| refused.image))
            .filter(|image| !self.image_keys.contains_key(image))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn retained_starts_for_test(&self) -> Vec<(u64, u64, u64)> {
        self.open
            .iter()
            .map(|(native, entry)| (native.0, native.1, entry.begin_ordinal))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn retained_start_bytes_for_test(
        &self,
        native: (u64, u64),
    ) -> Option<[u8; p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_BYTES]> {
        self.open.get(&native).map(|entry| *entry.begin.bytes())
    }

    /// Read the canonical invocation store and its independent census.
    /// This inspection neither claims nor consumes an original admission.
    #[cfg(test)]
    pub(crate) fn invocation_claims_for_test(&self) -> (usize, Vec<(u64, JournalDomainProof)>) {
        let mut originals = Vec::new();
        for claimants in self.claims.values() {
            for (key, claims) in claimants {
                let proof = JournalDomainProof {
                    key: *key,
                    era: self.keys[key].era,
                };
                originals.extend(claims.iter().map(|claim| (claim.admission, proof)));
            }
        }
        originals.sort_unstable_by_key(|(admission, _)| *admission);
        (self.claim_counts, originals)
    }

    /// Test-only read of the per-claim cost counters: claim calls,
    /// retained-scan visits and prune runs.
    #[cfg(test)]
    pub(crate) fn test_claim_costs_for_test(&self) -> (u64, usize, u64) {
        (
            self.test_claim_calls,
            self.test_claim_scan_visits,
            self.test_prune_runs,
        )
    }

    /// Test-only reset of the per-claim cost counters.
    #[cfg(test)]
    pub(crate) fn reset_test_claim_costs_for_test(&mut self) {
        self.test_claim_calls = 0;
        self.test_claim_scan_visits = 0;
        self.test_prune_runs = 0;
    }

    /// Test-only phase-trace switch: off by default; while on, every
    /// claim records one duration sample.
    #[cfg(test)]
    pub(crate) fn set_phase_trace_for_test(&mut self, on: bool) {
        self.test_phase_trace = on.then(Vec::new);
    }

    /// Test-only drain of the recorded phase-trace samples.
    #[cfg(test)]
    pub(crate) fn take_phase_trace_for_test(&mut self) -> Vec<TestPhaseSample> {
        self.test_phase_trace.take().unwrap_or_default()
    }

    /// Test-only prune-skip oracle switch: off by default; while on,
    /// every skipped prune re-scans all claims to prove it would
    /// drop nothing.
    #[cfg(test)]
    pub(crate) fn set_prune_oracle_for_test(&mut self, on: bool) {
        self.test_prune_oracle = on;
    }

    /// Test-only record of one claim sample; a no-op while tracing is off.
    #[cfg(test)]
    fn record_claim_trace_for_test(&mut self, start: std::time::Instant) {
        if let Some(trace) = self.test_phase_trace.as_mut() {
            trace.push(TestPhaseSample {
                phase: TestCostPhase::Claim,
                duration_ns: start.elapsed().as_nanos() as u64,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn fault_baseline_for_test(&self) -> Option<u64> {
        self.last_fault
    }

    #[cfg(test)]
    pub(crate) fn open_entry_size_for_test() -> usize {
        size_of::<OpenEntry>()
    }

    #[cfg(test)]
    pub(crate) fn retained_open_charges_for_test(&self) -> Vec<usize> {
        self.open
            .values()
            .map(|entry| {
                self.ledger
                    .h8_open_bytes_for_test(entry.begin_ordinal)
                    .expect("retained actual H8 charge")
            })
            .collect()
    }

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
    fn note_disposed_without_sighting(&mut self) {
        let Some(next) = self.consumed_through.checked_add(1) else {
            self.invalidated = true;
            return;
        };
        self.consumed_through = next;
    }

    /// Assign the next original consumed position and record its actual
    /// sightings. Negative raw disposal uses this same accounting without
    /// interpreting a BEGIN/END as admitted H8 input.
    fn note_consumed_item(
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
            if !self.note_sighting(*image, affecting, next) {
                self.taint_image_at(*image, TaintCause::SightingFailure, Some(next));
                return None;
            }
        }
        Some(ordinal)
    }

    fn ingest_any_from_raw(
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

    /// Record one image observation: first-sighting and first-affecting
    /// ordinals only move earlier-or-equal, never later. A new image past
    /// the sighting bound is untrackable: report false so the caller
    /// taints it and refuses the record. Past taint saturation every
    /// untracked image is untrackable even when the sighting table has
    /// room: a taint that cannot be retained must still refuse.
    fn note_sighting(&mut self, image: (u64, u64), affecting: bool, ordinal: u64) -> bool {
        if let Some(sighting) = self.sightings.edit().get_mut(&image) {
            sighting.first_seen = sighting.first_seen.min(ordinal);
            if affecting {
                sighting.first_affecting = Some(
                    sighting
                        .first_affecting
                        .map_or(ordinal, |at| at.min(ordinal)),
                );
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

    fn image_of_begin(begin: &ValidatedJournalBegin) -> (u64, u64) {
        (begin.image_cookie(), begin.image_exec())
    }

    fn ingest_begin(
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
        if !self.floors.contains_key(&begin.thread())
            && self.floors.len() >= self.limits.thread_floors
        {
            let evidence = self.contradiction_evidence(key);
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
            let evidence = self.contradiction_evidence(key);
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

    fn refuse_begin(
        &mut self,
        ordinal: u64,
        begin: &ValidatedJournalBegin,
        image: (u64, u64),
    ) -> JournalDisposition {
        if self.refused.len() >= self.limits.refused_begins {
            let key = (begin.thread(), begin.sequence());
            let evidence = self.contradiction_evidence(key);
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

    fn ingest_end(&mut self, ordinal: u64, end: ValidatedJournalEnd) -> JournalDisposition {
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

    fn ingest_abandon(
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
    fn ingest_ordinary(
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
    fn is_tainted(&self, image: (u64, u64)) -> bool {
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
    fn note_break_dispose(&mut self) {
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
    fn note_break_ingest(&mut self) {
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
    fn note_void_ended_joint_feed(&mut self) {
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
    pub(crate) fn joint_reentry_counts(&self) -> JointReentryCounts {
        JointReentryCounts {
            sibling_binds: self.reentry_sibling_binds,
            incarnations: self.reentry_incarnations,
            taint_lifts: self.reentry_taint_lifts,
            quarantine_ends: self.reentry_quarantine_ends,
        }
    }

    pub(crate) fn carry_joint_reentry_counts(&mut self, carried: &JointReentryCounts) {
        self.reentry_sibling_binds = carried.sibling_binds;
        self.reentry_incarnations = carried.incarnations;
        self.reentry_taint_lifts = carried.taint_lifts;
        self.reentry_quarantine_ends = carried.quarantine_ends;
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
    fn note_bootstrap_arm(&mut self, arm: SealBootstrapArm) {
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

    /// Record one image taint irreversibly (provenance plus the
    /// mark), without dropping anything: returns whether the mark
    /// is new. A later seal already refuses the image once the mark
    /// lands; entry removal follows through a bounded drain. The
    /// synchronous [`Self::taint_image`] below marks then drains
    /// inline for its existing callers. `evidence` is `Some` wiped
    /// ordinal for contradictions on void-released invocations and
    /// `None` for unknown effects (permanent); re-taints combine
    /// (permanent sticks, ordinals take the maximum).
    fn taint_image_mark(
        &mut self,
        image: (u64, u64),
        cause: TaintCause,
        evidence: Option<u64>,
    ) -> bool {
        self.contradictions.note(cause);
        if cause == TaintCause::OtherCallerRefused {
            // A shed-taint is lift-eligible only when it lands on a
            // never-tainted image: a shed after a contradiction must
            // not gain eligibility. Past the provenance cap the taint
            // lands but never lifts (fail closed).
            if self.is_tainted(image) {
                self.note_image_taint_at(image, evidence);
                return false;
            }
            if self.shed_only_taints.len() < self.limits.image_sightings {
                self.shed_only_taints.insert(image);
            }
        } else {
            // Any non-shed taint promotes to permanent, including a
            // re-taint of a shed-tainted image still inside its grace.
            self.shed_only_taints.remove(&image);
            if self.is_tainted(image) {
                self.note_image_taint_at(image, evidence);
                return false;
            }
        }
        self.note_image_taint_at(image, evidence);
        true
    }

    /// Taint one image for unknown effects (permanent: never lifts).
    /// Callers evidencing explicitly voided history (a contradiction
    /// on a void-released invocation) use [`Self::taint_image_at`].
    fn taint_image(&mut self, image: (u64, u64), cause: TaintCause) {
        self.taint_image_at(image, cause, None);
    }

    /// Taint one image: `Some` wiped ordinal for contradictions on
    /// void-released invocations (lifts once fenced), `None` for
    /// unknown effects (permanent).
    fn taint_image_at(&mut self, image: (u64, u64), cause: TaintCause, evidence: Option<u64>) {
        if !self.taint_image_mark(image, cause, evidence) {
            return;
        }
        self.taint_image_drain(image);
    }

    /// Evidence for a contradiction on one native invocation: the
    /// wiped ordinal when the latest void released it (re-presented
    /// voided history evidences the explicitly voided window),
    /// `None` (permanent) otherwise.
    fn contradiction_evidence(&self, native: JournalNativeKey) -> Option<u64> {
        self.void_wiped.get(&native).copied()
    }

    /// Drop one tainted image's staged rows (the synchronous drain for
    /// [`Self::taint_image_at`]).
    fn taint_image_drain(&mut self, image: (u64, u64)) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        // Opens dropped by this taint leave their terminals
        // expected-absent: record their keys so the unmatched
        // terminals do not promote a shed-taint to permanent. The
        // stored function lets a later lift purge state-changing
        // absences (their terminals must still taint).
        let dropped_keys: Vec<(JournalNativeKey, u32)> = self
            .open
            .iter()
            .filter(|(_, entry)| entry.image == image)
            .map(|(key, entry)| (*key, entry.function))
            .collect();
        #[cfg(test)]
        self.note_seal_apply_visits(dropped_keys.len());
        for (key, function) in dropped_keys {
            self.note_derived_absence(image, key, function);
        }
        self.remove_open_where(|_, entry| entry.image == image);
        #[cfg(test)]
        self.note_seal_apply_visits(self.refused.len().saturating_mul(2));
        let dropped: Vec<RefusedBegin> = self
            .refused
            .iter()
            .filter(|refused| refused.image == image)
            .copied()
            .collect();
        self.refused.edit().retain(|refused| refused.image != image);
        #[cfg(test)]
        self.note_seal_apply_visits(dropped.len());
        for refused in &dropped {
            self.retained_refused_dec(refused);
        }
    }

    /// Lift a shed-taint for an image that bound within grace (JK-19b):
    /// its pre-bind sheds were sighted below any future birth cut and
    /// stay first-observed / not attributed, while post-bind history
    /// births normally above them. Only the finalizer calls this, and
    /// only for images it recorded as freshly shed-tainted; taint
    /// overflow states never lift (fail closed). Only shed-only
    /// provenance lifts: a contradiction before or during grace made
    /// the taint permanent, and an old finalizer entry must not
    /// override that. Past the lifted cap the taint stays too (fail
    /// closed). A lifted image is recorded for the Exec-to-attach
    /// birth fallback.
    pub(crate) fn untaint_shed_image(&mut self, image: (u64, u64)) {
        if *self.taint_overflow || !self.tainted_images.contains(&image) {
            return;
        }
        if !self.shed_only_taints.contains(&image) {
            return;
        }
        if !self.lifted_images.contains(&image)
            && self.lifted_images.len() >= self.limits.image_sightings
        {
            return;
        }
        self.tainted_images.edit().remove(&image);
        self.taint_evidence.edit().remove(&image);
        self.shed_only_taints.remove(&image);
        self.lifted_images.insert(image);
        // The lift keeps neutral absences but purges state-changing
        // ones: a destroy that outlived the taint is unattributed
        // state change, so its terminal must still taint (fail
        // closed) instead of riding the lift into a clean image.
        self.derived_absent.retain(|(absent_image, _), function| {
            *absent_image != image || disposes_unclaimable_original(*function)
        });
        self.claims_prune_dirty = true;
    }

    /// Whether this image's shed-taint lifted on timely binding, so a
    /// novelty-broken Exec birth may fall back to attach-observed
    /// above its unattributed pre-bind sheds. Only `untaint_shed_image`
    /// grants this; voids, absences and contradiction taints never do.
    pub(crate) fn shed_taint_lifted(&self, image: (u64, u64)) -> bool {
        self.lifted_images.contains(&image)
    }

    /// Record one (image, key) whose terminal is expected-absent
    /// because the journal deliberately released its BEGIN (a taint
    /// refusal/drop, an unclaimable-original disposal, or a void
    /// wipe), with the released call's function ordinal. The arrival
    /// gate checks a descriptor-bearing END's carried function against
    /// it (mismatch taints with EndBeginMismatch); descriptor-less
    /// terminals dispose. The lift purge also keys on function.
    /// Capped at the open-table bound; past the cap the key is not
    /// recorded and its terminal promotes (fail closed).
    fn note_derived_absence(&mut self, image: (u64, u64), key: JournalNativeKey, function: u32) {
        if self.derived_absent.len() < self.limits.open_calls {
            self.derived_absent.insert((image, key), function);
        }
    }

    /// Consume one expected-absent terminal: the released call's
    /// function when this image's key was recorded derived-absent.
    /// A second terminal for one key finds nothing and promotes
    /// (genuinely duplicative).
    fn take_derived_absence(&mut self, image: (u64, u64), key: JournalNativeKey) -> Option<u32> {
        self.derived_absent.remove(&(image, key))
    }

    /// Refuse an image S1 proved to be another caller's (its calls shed
    /// unrouted while every bound key has a different image): its staged
    /// entries drop, its later records refuse, and a later birth or
    /// attestation for it refuses as tainted, so it never enters Joint
    /// with a hole. An image the journal already keys is left alone (fail
    /// closed: its staging keeps holding the seal). Returns whether the
    /// image is refused.
    pub(crate) fn refuse_other_caller_image(&mut self, image: (u64, u64)) -> bool {
        if self.image_keys.contains_key(&image) {
            return false;
        }
        // Shed history is observed-but-unattributed
        // (attach-observed-like), so a void fencing it lifts the
        // quarantine for fresh births above; timely binding still
        // lifts through `untaint_shed_image`.
        let evidence = self.consumed_through;
        self.taint_image_at(image, TaintCause::OtherCallerRefused, Some(evidence));
        true
    }

    /// Whether the journal refuses future proof for this image (tainted,
    /// or untracked past taint saturation).
    pub(crate) fn image_refused(&self, image: (u64, u64)) -> bool {
        self.is_tainted(image)
    }

    /// Whether a novelty-broken birth for this image may fall back to
    /// attach-observed for a reseed: the image is clean (never tainted)
    /// and its pre-cut affecting history is fenced (at/below the void
    /// watermark) or absent. Unfenced pre-cut history (no void yet)
    /// never reseeds — the shed-then-bind refusal without a lift stays.
    /// Untracked images never reseed.
    pub(crate) fn novelty_broken_reseed_eligible(&self, image: (u64, u64)) -> bool {
        if self.image_taint_blocks(image, *self.voided_through) {
            return false;
        }
        let Some(sighting) = self.sightings.get(&image) else {
            return false;
        };
        sighting
            .first_affecting
            .is_none_or(|at| at <= *self.voided_through)
    }

    /// Promote one image's taint to permanent for independent
    /// raw/original-refusal evidence: shed-only lift eligibility is
    /// revoked first, including for an already shed-tainted image,
    /// then permanent evidence is recorded even when the image already
    /// carries fenced evidence (the combine rule makes it permanent), so
    /// no later void can lift it. Telemetry, bounds and per-key effects
    /// match `note_image_taint_at`, which is idempotent for an image
    /// already tainted. Every refusal path that bypasses `taint_image`
    /// must route through this. Disposed raw content and unowned S1-only
    /// subjects are unknown effects: the taint never lifts.
    fn promote_image_taint(&mut self, image: (u64, u64)) {
        self.shed_only_taints.remove(&image);
        self.note_image_taint_at(image, None);
    }

    /// Record only the irreversible image evidence. A raw batch marks
    /// its images together, then disposes the existing bounded staging
    /// once. Past the retention cap this publishes the refusal
    /// (overflow latch plus dropped sighting, so seals refuse at once)
    /// and enqueues the image's key marks for the bounded drain: no
    /// per-key scan runs here. Re-taints combine: permanent sticks,
    /// wiped ordinals take the maximum.
    fn note_image_taint_at(&mut self, image: (u64, u64), evidence: Option<u64>) {
        if !self.tainted_images.contains(&image)
            && self.tainted_images.len() >= self.limits.image_sightings
        {
            if !*self.taint_overflow {
                *self.taint_overflow.edit() = true;
                self.claims_prune_dirty = true;
            }
            if self.sightings.edit().remove(&image).is_some() {
                self.claims_prune_dirty = true;
            }
            if self.image_keys.contains_key(&image) {
                self.taint_overflow_pending.entry(image).or_insert(0);
            }
            return;
        }
        if self.tainted_images.edit().insert(image) {
            self.claims_prune_dirty = true;
        }
        self.taint_evidence
            .edit()
            .entry(image)
            .and_modify(|kept| {
                *kept = match (*kept, evidence) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None,
                }
            })
            .or_insert(evidence);
    }

    /// Whether the image's taint blocks proof fenced at `fence`: the
    /// image is tainted and its evidence is permanent (unknown
    /// effects) or sits past the fence. A taint evidencing only
    /// fenced voided history lifts: re-presented voided records
    /// contradict only the explicitly lost window, so a birth
    /// at/above the fence proves independent history. Untracked
    /// overflow images always block, as does every taint when no void
    /// ever fenced anything.
    fn image_taint_blocks(&self, image: (u64, u64), fence: u64) -> bool {
        if !self.tainted_images.contains(&image) {
            return *self.taint_overflow && !self.sightings.contains_key(&image);
        }
        if fence == 0 {
            return true;
        }
        !self
            .taint_evidence
            .get(&image)
            .is_some_and(|evidence| evidence.is_some_and(|at| at <= fence))
    }

    /// Drop a taint quarantine whose voided-history evidence the
    /// global void fence covers, counting the lift. Idempotent.
    /// Permanent taints never remove, and only a globally fenced
    /// taint removes: per-key fences scope the read-only predicate
    /// above, never removal, so one key's fence cannot lift another
    /// key's block.
    fn lift_fenced_image_taint(&mut self, image: (u64, u64)) -> bool {
        if !self.tainted_images.contains(&image) {
            return false;
        }
        let lifts = *self.voided_through > 0
            && self
                .taint_evidence
                .get(&image)
                .is_some_and(|evidence| evidence.is_some_and(|at| at <= *self.voided_through));
        if !lifts {
            return false;
        }
        self.tainted_images.edit().remove(&image);
        self.taint_evidence.edit().remove(&image);
        self.shed_only_taints.remove(&image);
        self.purge_state_changing_absences(image);
        self.reentry_taint_lifts = self.reentry_taint_lifts.saturating_add(1);
        self.claims_prune_dirty = true;
        true
    }

    /// Every lift to a clean image keeps only neutral absences: a
    /// tainted image excuses any released terminal, but on a clean one
    /// an excused ABANDON consumes blindly, so a state-changing absence
    /// (a dropped or pre-grant-released open that outlived the taint)
    /// must still promote instead of riding the lift.
    fn purge_state_changing_absences(&mut self, image: (u64, u64)) {
        self.derived_absent.retain(|(absent_image, _), function| {
            *absent_image != image || disposes_unclaimable_original(*function)
        });
    }

    /// Whether taint-overflow key marks are still owed.
    pub(crate) fn has_taint_overflow_pending(&self) -> bool {
        !self.taint_overflow_pending.is_empty()
    }

    /// Mark one slice of owed taint-overflow keys past the adapter
    /// cursor: each marked key charges one unit, the image cursor
    /// and per-image indices persist across yields, and completed
    /// images leave the pending set. Marks are idempotent (tainted
    /// sticks) and the refusal already published at enqueue, so
    /// yielding and resuming never double-applies and seals refuse
    /// throughout the drain. Returns true when nothing is owed.
    pub(crate) fn drain_taint_overflow_slice(&mut self, budget: &mut usize) -> bool {
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        while !self.taint_overflow_pending.is_empty() {
            let Some(paid) = credit.pay() else {
                #[cfg(test)]
                self.harvest_recovery_units(&credit);
                return false;
            };
            self.taint_overflow_step(paid);
        }
        self.taint_overflow_after = None;
        #[cfg(test)]
        self.harvest_recovery_units(&credit);
        true
    }

    /// Test-only synchronous raw refusal: the production refusal plus
    /// its deferred rejection run to completion and filled in.
    #[cfg(test)]
    fn refuse_disposed_raw(
        &mut self,
        model: &mut ObjectSemantics,
        images: impl Iterator<Item = (u64, u64)>,
        unlocalized: bool,
        gap: JournalGap,
    ) -> SealFailure {
        let mark = self.rejection_mark();
        let failure = self.refuse_disposed_raw_deferred(model, images, unlocalized, gap);
        self.complete_rejection_now(model, mark, failure)
    }

    /// Negative-only transition for original raw records lacking object
    /// admission. Snapshot retained domains before model loss/key refusal;
    /// never infer completion or a finite provider-effects upper bound.
    /// An unlocalized refusal publishes its stream invalidation at once
    /// and defers its per-row work (preserve, refuse every key, wipe,
    /// the all-key scope) to one rejection the negative audit frame (or
    /// the next Idle void) drives through its budget.
    fn refuse_disposed_raw_deferred(
        &mut self,
        model: &mut ObjectSemantics,
        images: impl Iterator<Item = (u64, u64)>,
        unlocalized: bool,
        gap: JournalGap,
    ) -> SealFailure {
        if unlocalized {
            self.invalidated = true;
            let ticket = self.issue_rejection(RecoveryMode::RefuseAll, true, None);
            let mut failure = SealFailure {
                take_failed: None,
                scope: SealFailure::deferred_scope(),
                gap,
                effects: ObjectEffects::default(),
                h3_voided: None,
                fence: None,
            };
            if !self.settle_inline(model, ticket, &mut failure) {
                self.raw_rejection = Some(ticket);
            }
            return failure;
        }
        for image in images {
            self.promote_image_taint(image);
        }
        // Image taint changes no key identity or era. The affected
        // domains (every key on a tainted image, in key order) are
        // collected by the cursor as it refuses them; the tainted
        // images' staged rows and claims then drop, one row per unit.
        let ticket = self.issue_rejection(RecoveryMode::LocalRaw, true, None);
        let mut failure = SealFailure {
            take_failed: None,
            scope: SealFailure::deferred_scope(),
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
        };
        if !self.settle_inline(model, ticket, &mut failure) {
            self.raw_rejection = Some(ticket);
        }
        failure
    }

    /// Ruling O6-2b: dispose a pre-key quantum's still-open calls as
    /// counted loss instead of a permanent taint. Each open call's
    /// terminal becomes expected-absent (excused while its image is
    /// quarantined, and only for neutral clean returns once it is
    /// clean), and each image with an open call is quarantined with
    /// `evidence` (the disposal's own fence) instead of permanently, so
    /// the next admission that binds above the fence lifts it and the
    /// image re-enters Joint on fresh proof. The exact per-image counts
    /// ride the disposition for the typed disclosure.
    fn refuse_pregrant_disposed_raw(
        &mut self,
        model: &mut ObjectSemantics,
        open: &[((u64, u64), JournalNativeKey, u32)],
        evidence: u64,
        gap: JournalGap,
    ) -> SealFailure {
        for &(image, key, function) in open {
            self.note_derived_absence(image, key, function);
            self.note_image_taint_at(image, Some(evidence));
        }
        let ticket = self.issue_rejection(RecoveryMode::LocalRaw, true, None);
        let mut failure = SealFailure {
            take_failed: None,
            scope: SealFailure::deferred_scope(),
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
        };
        if !self.settle_inline(model, ticket, &mut failure) {
            self.raw_rejection = Some(ticket);
        }
        failure
    }

    /// Test-only: whether the image's quarantine lifts at the current
    /// void fence (clean, or evidence at or below it).
    #[cfg(test)]
    /// Test-only: mark one retained open original as an S1-only subject
    /// of its image's unminted base key (the pre-grant shape the scoped
    /// recovery meets: `binding_scoped_key` falls back to incarnation 0
    /// when the binding never minted a key). Returns that key's image.
    #[cfg(test)]
    pub(crate) fn pose_unminted_s1only_subject_for_test(
        &mut self,
        native: JournalNativeKey,
    ) -> (u64, u64) {
        let tag = self
            .resource_producers
            .as_ref()
            .map_or(0, |producers| producers.native_domain().journal_tag());
        let mut entry = self.open.get_mut(&native).expect("retained original");
        let key = JournalDomainKey {
            domain_tag: tag,
            caller: 0,
            cookie: entry.image.0,
            exec: entry.image.1,
            router: 0,
            incarnation: 0,
        };
        entry.s1only_subject = Some(key);
        self.s1only_open.insert(native);
        assert!(!self.keys.contains_key(&key), "the subject key is unminted");
        key.image()
    }

    /// Test-only: the image taint's recorded evidence (None: no taint
    /// entry; Some(None): permanent).
    #[cfg(test)]
    pub(crate) fn taint_evidence_for_test(&self, image: (u64, u64)) -> Option<Option<u64>> {
        self.taint_evidence.get(&image).copied()
    }

    pub(crate) fn taint_lifts_at_fence_for_test(&self, image: (u64, u64)) -> bool {
        !self.image_taint_blocks(image, *self.voided_through)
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
    fn has_healthy_claimant(&self, shape: &StagedShape, stuck: &[JournalDomainKey]) -> bool {
        self.claimants_naming(shape)
            .is_some_and(|claimants| claimants.keys().any(|key| !stuck.contains(key)))
    }

    fn has_s1only_subjects(&self) -> bool {
        !self.s1only_open.is_empty()
    }

    /// Remove one open entry, keeping the S1-only subject index exact.
    fn take_open(&mut self, native: JournalNativeKey) -> Option<OpenEntry> {
        let removed = self.open.remove(&native)?;
        if removed.s1only_subject.is_some() {
            self.s1only_open.remove(&native);
        }
        Some(removed)
    }

    /// Drop every open entry (a bulk free) and the S1-only subject index.
    fn clear_open(&mut self) {
        self.open.clear();
        self.s1only_open.clear();
    }

    /// Whether every queued claim on this identity reports a return that
    /// leaves no lifecycle effect for `function` (the claim half of
    /// [`Self::abandonment_disposes_here`]).
    fn queued_returns_neutral(&self, identity: &CallIdentity, function: u32) -> bool {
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
    fn taint_overflow_step(&mut self, _paid: Paid) {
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
    fn dispose_s1only_original(&mut self, native: JournalNativeKey, with_claim: bool) {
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
    fn disposed_has_only_future_input(&self, frontier: ConsumptionOrdinal) -> bool {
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
    fn s1only_subjects_are_owned(&self, frontier: ConsumptionOrdinal) -> bool {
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
    fn refuse_s1only_subjects(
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
}

/// Image evidence of an END payload (reconstructed identically for both
/// forms), for taint localization before any key matches.
fn end_image(end: &ValidatedJournalEnd) -> (u64, u64) {
    let base = end.payload_base();
    (base.event.image.task_cookie, base.event.image.exec_id)
}

/// One staged BEGIN's entry-invariant identity, read from wire scalars.
fn identity_of_begin(begin: &ValidatedJournalBegin) -> CallIdentity {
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
fn shape_of_entry(entry: &OpenEntry) -> StagedShape {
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
fn is_pending_rv(rv: u64) -> bool {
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
fn async_get_id_capture_gain(descriptor: u32, rv: u64, before: u32, after: u32) -> bool {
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
fn ordinary_matches_begin(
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
fn ordinary_matches_refused(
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

fn returned_word_fits_layout(word: u64, layout: u8) -> bool {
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
fn returned_fields_agree(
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
fn returned_words_agree(entry: &EntryWords, event: &ReturnedWords) -> bool {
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
fn end_agrees_with_begin(begin: &ValidatedJournalBegin, end: &ValidatedJournalEnd) -> bool {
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

fn stamp_agrees(stamp: &p11scope_ebpf_common::InstanceStamp, bytes: &[u8; 16]) -> bool {
    u32::from_le_bytes(bytes[0..4].try_into().expect("stamp epoch")) == stamp.epoch
        && u32::from_le_bytes(bytes[4..8].try_into().expect("stamp global")) == stamp.global
        && u32::from_le_bytes(bytes[8..12].try_into().expect("stamp fault")) == stamp.fault
        && u16::from_le_bytes(bytes[12..14].try_into().expect("stamp slot"))
            == stamp.file_slot_plus1
        && u16::from_le_bytes(bytes[14..16].try_into().expect("stamp flags")) == stamp.flags
}

fn tail_u32(tail: &[u8; 240], offset: usize) -> u32 {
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
fn end_tail_function(end: &ValidatedJournalEnd) -> Option<u32> {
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
fn handle_input<T>(status: u8, word: u64, make: impl Fn(u64) -> Option<T>) -> HandleInput<T> {
    match status {
        0 => HandleInput::Absent,
        1 => make(word).map_or(HandleInput::Unreadable, HandleInput::Value),
        _ => HandleInput::Unreadable,
    }
}

/// One validated result slot to a model result: absent and never-authorized
/// (protocol-unavailable, suppressed) stay uncaptured; a value carries its
/// nonzero handle; every other finite status is explicitly unreadable.
fn result_slot(status: u8, word: u64) -> ResultSlot {
    match status {
        0 | 7 | 8 => ResultSlot::NotCaptured,
        1 => super::ObjectHandle::new(word).map_or(ResultSlot::Unreadable, ResultSlot::Handle),
        _ => ResultSlot::Unreadable,
    }
}

/// Captured mechanism evidence from a finite capture word plus its
/// mechanism word. The capture bits select the variant; only VALUE reads
/// the word.
fn mechanism_evidence(capture_word: u32, mechanism: u64) -> MechanismEvidence {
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
fn attribute_list(list: &[u8; 36]) -> Option<AttributeList> {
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
fn attribute_cell(kind: u8, status: u8, value: u16) -> AttrObservation {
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
fn origin_of(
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
fn output_evidence(capture_word: u32) -> super::OutputEvidence {
    match capture_word & capture::OUTPUT_MASK {
        x if x == capture::OUTPUT_NONE => super::OutputEvidence::NotCaptured,
        x if x == capture::OUTPUT_NULL => super::OutputEvidence::Null,
        x if x == capture::OUTPUT_UNREADABLE => super::OutputEvidence::Unreadable,
        _ => super::OutputEvidence::NonNull,
    }
}

/// One staged BEGIN to its H9 correlation fingerprint: the sealed
/// session and mechanism class, mirroring [`origin_of`] exactly.
fn sealed_fingerprint(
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
fn sealed_length(end: Option<StagedEnd>) -> Option<crate::keymeta::LengthOutcome> {
    use crate::keymeta::LengthOutcome;
    let trailer = end?.end.length_trailer()?;
    if trailer.status == p11scope_ebpf_common::evidence_table::LENGTH_STATUS_OK {
        Some(LengthOutcome::Value(trailer.value))
    } else {
        Some(LengthOutcome::Unavailable)
    }
}

fn completed_of(end_ordinal: u64, function: u32, end: &ValidatedJournalEnd) -> CompletedFact {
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

fn tail_u64(tail: &[u8; 240], offset: usize) -> u64 {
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
fn session_output_of(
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
fn find_of(action: u8, tail: &[u8; 240], absent: bool) -> FindResult {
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
fn attributes_of(action: u8, tail: &[u8; 240], absent: bool) -> Option<AttributeList> {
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
    producers: crate::attach::SessionDrainProducers,
    voided_below: u64,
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

/// Tests-only single-shot birth source: yields its evidence once, then
/// panics — a second take would reuse evidence, the exact failure the
/// take pattern forbids. Tests build one source per seal.
#[cfg(test)]
pub(crate) struct ScriptedBirthSource(Option<SessionBirthEvidence>);

#[cfg(test)]
impl ScriptedBirthSource {
    pub(crate) fn once(evidence: SessionBirthEvidence) -> Self {
        Self(Some(evidence))
    }
}

#[cfg(test)]
impl BirthEvidenceSource for ScriptedBirthSource {
    fn take_birth_evidence(
        &mut self,
    ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
        Ok(self
            .0
            .take()
            .expect("birth evidence is single-shot: one source per seal"))
    }
}

/// Test-only H3 evidence source: yields one scripted disposition, then
/// genesis (the seal then waits for coverage), mirroring the
/// finalizer's take semantics.
#[cfg(test)]
pub(crate) struct ScriptedH3Source(Option<H3DispositionEvidence>);

#[cfg(test)]
impl ScriptedH3Source {
    pub(crate) fn once(evidence: H3DispositionEvidence) -> Self {
        Self(Some(evidence))
    }
}

#[cfg(test)]
impl H3EvidenceSource for ScriptedH3Source {
    fn take_h3_disposition(&mut self) -> H3DispositionEvidence {
        self.0.take().unwrap_or_else(H3DispositionEvidence::genesis)
    }
}

/// One seal's post-consumption audit: the fault pair bracketing the tick,
/// the drain's malformed delta, H3's disposition and the closure
/// generation the bootstrap must match. Validity is established by
/// [`JournalAuditReceipt::check`]; possession alone proves nothing, so the
/// fields stay private and every constructor funnels through the check.
#[derive(Debug, Clone)]
pub(crate) struct JournalAuditReceipt {
    fault_before: u64,
    fault_after: u64,
    fault_error: Option<FaultReadError>,
    malformed_delta: u64,
    discarded_delta: u64,
    counter_error: bool,
    resource_refused: bool,
    h3: H3DispositionEvidence,
    h0_below: u64,
    closure_generation: u64,
    drain_domain: Option<u64>,
}

/// One collection's audit evidence: per-form counts, the drain's
/// malformed delta, the checked-fault pair bracketing the tick, the
/// Session drain the quantum was collected through (read from the
/// drain itself, never a caller label), and H0's allocation watermark
/// below which every position was minted for this quantum.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JournalCollection {
    pub(crate) ingested: u64,
    pub(crate) ordinary: u64,
    pub(crate) malformed_delta: u64,
    pub(crate) discarded_delta: u64,
    pub(crate) counter_error: bool,
    pub(crate) resource_refused: bool,
    pub(crate) fault_before: u64,
    pub(crate) fault_after: u64,
    pub(crate) fault_error: Option<FaultReadError>,
    pub(crate) drain_domain: u64,
    pub(crate) h0_allocated_below: u64,
}

impl JournalAuditReceipt {
    #[cfg(test)]
    pub(crate) fn h3_for_test(&self) -> &H3DispositionEvidence {
        &self.h3
    }

    #[cfg(test)]
    pub(crate) fn resource_refused_for_test(&self) -> bool {
        self.resource_refused
    }

    /// Production audit from one collection plus the actual H3
    /// finalizer's latest disposition (taken through
    /// [`H3EvidenceSource`], never caller-supplied) and the live
    /// closure generation. The seal's check rules decide; this only
    /// binds the evidence.
    pub(crate) fn collect(
        collection: &JournalCollection,
        source: &mut impl H3EvidenceSource,
        closure_generation: u64,
    ) -> Self {
        Self {
            fault_before: collection.fault_before,
            fault_after: collection.fault_after,
            fault_error: collection.fault_error,
            malformed_delta: collection.malformed_delta,
            discarded_delta: collection.discarded_delta,
            counter_error: collection.counter_error,
            resource_refused: collection.resource_refused,
            h3: source.take_h3_disposition(),
            h0_below: collection.h0_allocated_below,
            closure_generation,
            drain_domain: Some(collection.drain_domain),
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        fault_before: u64,
        fault_after: u64,
        fault_error: Option<FaultReadError>,
        malformed_delta: u64,
        h3: H3DispositionEvidence,
        closure_generation: u64,
    ) -> Self {
        Self::scripted_h0(
            fault_before,
            fault_after,
            fault_error,
            malformed_delta,
            h3,
            closure_generation,
            0,
        )
    }

    /// Scripted audit with an explicit H0 allocation watermark: the H3
    /// rules compare evidence to `h0_below`, never to the frontier. The
    /// plain scripted form watermarks zero, which passes any staged
    /// maximum; use this form to pin H3 strictness.
    #[cfg(test)]
    pub(crate) fn scripted_h0(
        fault_before: u64,
        fault_after: u64,
        fault_error: Option<FaultReadError>,
        malformed_delta: u64,
        h3: H3DispositionEvidence,
        closure_generation: u64,
        h0_below: u64,
    ) -> Self {
        Self {
            fault_before,
            fault_after,
            fault_error,
            malformed_delta,
            discarded_delta: 0,
            counter_error: false,
            resource_refused: false,
            h3,
            h0_below,
            closure_generation,
            drain_domain: None,
        }
    }

    /// The audit rules: an unreadable or changed fault, a break in
    /// the cumulative fault chain, any malformed record, any
    /// reader-consumed discard, a seal-time fault move, undisposed or
    /// lost H3 history below the collection's H0 allocation watermark
    /// (compared in H0's own position space, never against the journal
    /// frontier), or a stale closure each refuse the seal. The caller
    /// voids staged proof on fault/malformed/discard/loss and stops on
    /// exhaustion; pending, forgiven or above-watermark loss, and stale
    /// closures refuse without voiding.
    fn check(
        &self,
        last_fault: Option<u64>,
        h3_voided_below: u64,
        current_closure: u64,
        seal_epoch: &Result<u64, FaultReadError>,
    ) -> Result<(), JournalGap> {
        match self.fault_error {
            Some(FaultReadError::Unreadable) => return Err(JournalGap::FaultUnreadable),
            Some(FaultReadError::Saturated) => return Err(JournalGap::FaultSaturated),
            None => {}
        }
        if self.fault_before != self.fault_after {
            return Err(JournalGap::FaultChanged);
        }
        // Cumulative chain: this collection must open where the last
        // seal closed. A move between collections absorbs when the
        // bracket is clean and the cell is sane (re-baselining without
        // voiding); a move within one still voids.
        if last_fault.is_some_and(|last| self.fault_before != last) {
            return Err(JournalGap::FaultChanged);
        }
        if self.counter_error {
            return Err(JournalGap::CounterUnprovable);
        }
        if self.malformed_delta != 0 {
            return Err(JournalGap::Malformed);
        }
        // Reader-consumed discards are lost history: the seal voids
        // rather than certifying across them.
        if self.discarded_delta != 0 {
            return Err(JournalGap::Discarded);
        }
        // Seal-time native re-read: the cell must still show the
        // audited epoch when the seal runs. A reading above the u32
        // domain is a broken reader (production maps it to Saturated),
        // never a post-collection move for the absorb: reject it here
        // like the domain leg does, so both choke points agree.
        match seal_epoch {
            Ok(epoch) if *epoch == self.fault_after => {}
            Ok(epoch) if *epoch > u64::from(u32::MAX) => {
                return Err(JournalGap::FaultSaturated);
            }
            Ok(_) => return Err(JournalGap::FaultChanged),
            Err(FaultReadError::Unreadable) => return Err(JournalGap::FaultUnreadable),
            Err(FaultReadError::Saturated) => return Err(JournalGap::FaultSaturated),
        }
        match &self.h3 {
            H3DispositionEvidence::Exhausted => return Err(JournalGap::H3Exhausted),
            H3DispositionEvidence::StagedLoss { barrier } => {
                // A loss below the watermark voids unless already
                // voided; at or above the watermark it waits for clean
                // evidence without voiding.
                if *barrier < h3_voided_below || *barrier >= self.h0_below {
                    return Err(JournalGap::H3Pending);
                }
                return Err(JournalGap::H3Loss);
            }
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                // Every H0 position below the watermark is disposed:
                // staging reaches it and nothing pends below it.
                if *staged_max < self.h0_below.saturating_sub(1)
                    || pending_floor.is_some_and(|floor| floor < self.h0_below)
                {
                    return Err(JournalGap::H3Pending);
                }
            }
        }
        // Original audit resource refusal voids H8 custody in reject_audit;
        // canonical delivery classifies that same original/audit as loss.
        // Seal-time resource refusal with retained custody may still fall
        // back. Neither may downgrade native/H3 loss or complete pending H3.
        if self.resource_refused {
            return Err(JournalGap::ResourceUnavailable);
        }
        if self.closure_generation != current_closure {
            return Err(JournalGap::ClosureStale);
        }
        Ok(())
    }

    /// Seal-time fault reliability: a broken reader (unreadable,
    /// saturated, or above the u32 domain) never absorbs. Returns the
    /// fatal gap when unreliable, None when the reading is sane.
    fn seal_reliability_gap(seal_epoch: &Result<u64, FaultReadError>) -> Option<JournalGap> {
        match seal_epoch {
            Ok(epoch) if *epoch > u64::from(u32::MAX) => Some(JournalGap::FaultSaturated),
            Ok(_) => None,
            Err(FaultReadError::Unreadable) => Some(JournalGap::FaultUnreadable),
            Err(FaultReadError::Saturated) => Some(JournalGap::FaultSaturated),
        }
    }

    /// Every independent audit gate (counters, malformed, discards, H3,
    /// resource, closure) in check order. Returns the first failing gap,
    /// None when all pass. A post-collection fault absorb must deny when
    /// this returns Some, reporting the independent gap instead of Ok.
    /// Mirrors [`Self::check`]'s independent arms; the fault-change arms
    /// (within-bracket, chain, reread) stay in check only.
    fn independent_gap(&self, h3_voided_below: u64, current_closure: u64) -> Option<JournalGap> {
        if self.counter_error {
            return Some(JournalGap::CounterUnprovable);
        }
        if self.malformed_delta != 0 {
            return Some(JournalGap::Malformed);
        }
        if self.discarded_delta != 0 {
            return Some(JournalGap::Discarded);
        }
        match &self.h3 {
            H3DispositionEvidence::Exhausted => return Some(JournalGap::H3Exhausted),
            H3DispositionEvidence::StagedLoss { barrier } => {
                if *barrier < h3_voided_below || *barrier >= self.h0_below {
                    return Some(JournalGap::H3Pending);
                }
                return Some(JournalGap::H3Loss);
            }
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                if *staged_max < self.h0_below.saturating_sub(1)
                    || pending_floor.is_some_and(|floor| floor < self.h0_below)
                {
                    return Some(JournalGap::H3Pending);
                }
            }
        }
        if self.resource_refused {
            return Some(JournalGap::ResourceUnavailable);
        }
        if self.closure_generation != current_closure {
            return Some(JournalGap::ClosureStale);
        }
        None
    }
}

/// The genuine birth-witness kind behind a bootstrap: a real post-attach
/// exec-marker publication or a complete absence-then-appearance proof,
/// both Session-observed and carried by the birth grant. The kind is
/// grant-determined at [`BootstrapReceipt::attest`], backstopped against
/// retained sightings/audit truth, and re-verified by the seal; tests
/// script the grant to pin the seal's structural rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BirthKind {
    ExecMarker,
    AbsenceAppearance,
    /// Late attach (DEMO-4): the image already existed (and may
    /// already have affected provider state) when the observer
    /// attached. The birth proves custody, image and closure at
    /// the attach cut only; it claims nothing about history at or
    /// below the cut, which the object model treats as
    /// first-observed / not attributed.
    AttachObserved,
}

/// Finite birth-attestation refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BirthRefusal {
    /// The image is tainted: no birth is verifiable for it.
    ImageTainted,
    /// The image was never sighted: a birth with zero observed history
    /// proves nothing.
    ImageUnknown,
    /// The receipt was attested under a different closure generation.
    ClosureStale,
    /// Exec-marker birth with the image sighted at or below the cut: the
    /// image predates its claimed birth.
    NoveltyBroken,
    /// Absence-appearance birth without complete absence: the image is
    /// unseen at the cut, unfenced affecting evidence sits at or below
    /// it, or an audit failure broke the clean chain since the fence.
    AbsenceUnproven,
    /// The Session birth evidence does not authorize this claim: wrong
    /// observed image, zero custody, a tripped admission latch, or a
    /// marker word inconsistent with the claimed kind and exec id.
    /// The seal reports the same refusal when fresh evidence moved
    /// since attestation.
    EvidenceMismatch,
    /// The birth cut is below explicitly voided history: the
    /// claimed-complete interval includes loss, so the birth refuses
    /// even when its key did not exist at the void.
    BelowVoidFence,
    /// Attach-observed birth whose retained chain broke after the
    /// attach cut (an audit failure above the cut and above the
    /// void fence): history the birth would certify is not clean.
    AttachHistoryBroken,
}

/// Session-observed native evidence behind a birth claim: the image
/// bound by the same held-custody proof, the `journal_bootstrap`
/// marker word read back with it, the admission-latch failure count,
/// the observed attach generation (the row's `exec_attach_gen` for an
/// exec birth, the negative scan's attach cell for absence), and the
/// held-custody generation. Private fields: production observation
/// mints only through the Session issuance capability; attestation
/// checks the grant's evidence and the seal re-checks FRESH evidence,
/// so native truth that moved between the two (a scope-dirtied
/// marker, a tripped latch, lost custody, a generation that moved
/// past the closure) refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionBirthEvidence {
    image: (u64, u64),
    marker_word: u64,
    admission_failed: u64,
    attach_generation: u64,
    custody: u64,
}

impl SessionBirthEvidence {
    /// Production observation: only Session-owned attach code holds the
    /// native-evidence issuance token. Observation sites call this with words
    /// they read or derived from genuine Session producers. This evidence does
    /// not authorize a grant without the validated H0/absence association.
    #[allow(dead_code)] // No production caller until the joint seal tick lands.
    pub(crate) fn issue(
        _token: &crate::attach::SessionGrantToken,
        image: (u64, u64),
        marker_word: u64,
        admission_failed: u64,
        attach_generation: u64,
        custody: u64,
    ) -> Self {
        Self {
            image,
            marker_word,
            admission_failed,
            attach_generation,
            custody,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        image: (u64, u64),
        marker_word: u64,
        admission_failed: u64,
        attach_generation: u64,
        custody: u64,
    ) -> Self {
        Self {
            image,
            marker_word,
            admission_failed,
            attach_generation,
            custody,
        }
    }

    /// Observed words, read back by tests pinning that observation
    /// carries the producers' words rather than supplied ones.
    #[cfg(test)]
    pub(crate) fn image(&self) -> (u64, u64) {
        self.image
    }

    #[cfg(test)]
    pub(crate) fn marker_word(&self) -> u64 {
        self.marker_word
    }

    #[cfg(test)]
    pub(crate) fn admission_failed(&self) -> u64 {
        self.admission_failed
    }

    #[cfg(test)]
    pub(crate) fn attach_generation(&self) -> u64 {
        self.attach_generation
    }

    #[cfg(test)]
    pub(crate) fn custody(&self) -> u64 {
        self.custody
    }

    /// Canonical valid evidence for one sealed receipt: the READY
    /// marker naming the proof image's exec id, or the unmarked word
    /// for absence; a clean latch, the receipt's closure generation,
    /// and live custody.
    #[cfg(test)]
    pub(crate) fn scripted_for_receipt(receipt: &BootstrapReceipt) -> Self {
        let proof = receipt.proof();
        Self::scripted_canonical(
            (proof.key.cookie, proof.key.exec),
            receipt.birth(),
            receipt.closure_generation(),
        )
    }

    /// Canonical valid evidence for one image, birth kind and closure
    /// generation: the READY marker naming the image's exec id (real
    /// native encoding), or the unmarked word for absence; a clean
    /// latch, the closure's generation, and live custody.
    #[cfg(test)]
    pub(crate) fn scripted_canonical(
        image: (u64, u64),
        birth: BirthKind,
        closure_generation: u64,
    ) -> Self {
        let marker_word = match birth {
            BirthKind::ExecMarker => p11scope_ebpf_common::journal_marker::ready_word(image.1),
            BirthKind::AbsenceAppearance | BirthKind::AttachObserved => 0,
        };
        Self {
            image,
            marker_word,
            admission_failed: 0,
            attach_generation: closure_generation,
            custody: 1,
        }
    }

    /// Canonical evidence with one substituted marker word: the seal
    /// re-check reads fresh words, so tests pin non-canonical words
    /// (a DIRTY word under attach-observed) through the same gate.
    #[cfg(test)]
    pub(crate) fn scripted_with_marker_word(
        image: (u64, u64),
        _birth: BirthKind,
        closure_generation: u64,
        marker_word: u64,
    ) -> Self {
        Self {
            image,
            marker_word,
            admission_failed: 0,
            attach_generation: closure_generation,
            custody: 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct BirthStreamBinding {
    native: NativeDomainId,
    events: u64,
    cursor: u64,
    ledger: ledger::LedgerGeneration,
}
impl std::fmt::Debug for BirthStreamBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BirthStreamBinding(<private>)")
    }
}

/// Only the owning adapter resolves an actual original cursor boundary.
#[derive(Clone, Debug)]
pub(crate) struct JournalBirthCut {
    binding: BirthStreamBinding,
    ordinal: ConsumptionOrdinal,
}

impl JournalBirthCut {
    /// Test-only birth cut: birth-bearing receipt twins need a present
    /// cut the deferral twins never examine (only `birth_quantum`'s
    /// presence matters there). No wire meaning; never adapter-checked.
    #[cfg(test)]
    pub(crate) fn for_test(native: NativeDomainId, ledger: u64, ordinal: u64) -> Self {
        Self {
            binding: BirthStreamBinding {
                native,
                events: 0,
                cursor: 0,
                ledger: ledger::LedgerGeneration::for_test(ledger),
            },
            ordinal: ConsumptionOrdinal::for_test(ordinal),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BirthCutRefusal {
    Foreign,
    Prefix,
    Gap,
    Ledger,
}

impl JournalAdapter {
    pub(crate) fn resolve_birth_cut(
        &mut self,
        cut: &crate::events::EventsConsumptionCut,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<JournalBirthCut, BirthCutRefusal> {
        let ledger = self.ledger.generation().ok_or(BirthCutRefusal::Ledger)?;
        if !producers.matches_events(cut.events())
            || !self
                .resource_producers
                .as_ref()
                .is_some_and(|retained| retained.same_producers(producers))
        {
            return Err(BirthCutRefusal::Foreign);
        }
        if self.stream_broken || self.invalidated || self.stopped {
            // OD33/R-50 (v0.5.0): an S1-only lane links no
            // object-journal producer, so no Joint certification
            // depends on this stream. The disposal that broke it
            // already disclosed the loss; refusing every future
            // quantum would strand the run for one discarded
            // reservation. Re-sync the next quantum on a fresh
            // stream instead.
            //
            // A linked lane re-syncs only after an unlocalized raw
            // disposal (`invalidated`), whatever its cause: a malformed
            // record, a changed or unreadable fault counter, a
            // non-contiguous cut, a failed collection or an image-0
            // record. The dispose-side disposal already refused every
            // key (their Joint output stays lossy, never recovered),
            // while the ingest-break void fenced the consumed history
            // without refusing; both voided all staged custody and
            // disclosed their named gap. Fencing the
            // consumed interval makes every later birth name a cut at
            // or above it (births strictly below refuse), so nothing in
            // the lost window is ever certified. A break without that
            // disposal (staged custody still held across the hole) keeps
            // the fail-closed refusal here; the Joint machine first ends
            // it through `JointCaptureOwner::void_ingest_break`, which
            // performs that disposal, so S1 continues. A spent
            // consumption ordinal (`consumed_through == MAX`, which
            // leaves no frontier to fence) and a stopped adapter keep
            // the fail-closed refusal.
            let linked = producers.journal_linked();
            let resyncs = !self.stopped
                && (!linked || (self.invalidated && self.consumed_through != u64::MAX));
            if !resyncs {
                return Err(BirthCutRefusal::Gap);
            }
            if linked {
                let fenced = (*self.voided_through).max(self.consumed_through);
                *self.voided_through.edit() = fenced;
                // Diagnostic-only (Task 0): the re-sync above fenced
                // one void. The fence is unchanged.
                self.void_resync = self.void_resync.saturating_add(1);
            }
            self.stream_broken = false;
            self.invalidated = false;
            self.stream_boundary = Some(cut.clone());
        }
        match &self.stream_boundary {
            Some(boundary) if boundary.same_boundary(cut) => {}
            None if self.consumed_through == 0 && cut.is_initial() => {
                self.stream_boundary = Some(cut.clone());
            }
            _ => return Err(BirthCutRefusal::Prefix),
        }
        Ok(JournalBirthCut {
            binding: BirthStreamBinding {
                native: producers.native_domain(),
                events: producers.events_id(),
                cursor: cut.cursor(),
                ledger,
            },
            ordinal: self.consumed_frontier(),
        })
    }

    pub(crate) fn accepts_birth_cut(&self, cut: &JournalBirthCut) -> bool {
        !self.stream_broken
            && !self.invalidated
            && !self.stopped
            && self.ledger.generation() == Some(cut.binding.ledger)
            && cut.ordinal.0 <= self.consumed_through
            && self.stream_boundary.as_ref().is_some_and(|boundary| {
                boundary.cursor() == cut.binding.cursor
                    && boundary.events().id() == cut.binding.events
            })
            && self.resource_producers.as_ref().is_some_and(|producers| {
                producers.native_domain() == cut.binding.native
                    && producers.events_id() == cut.binding.events
            })
    }

    pub(crate) fn quiet_sighting_at(&self, image: ImageIdentity, cut: &JournalBirthCut) -> bool {
        self.accepts_birth_cut(cut)
            && self
                .sightings
                .get(&(image.task_cookie, image.exec_id))
                .is_some_and(|sighting| {
                    sighting.first_seen <= cut.ordinal.0
                        && sighting.first_affecting.is_none_or(|at| at > cut.ordinal.0)
                })
    }
}

impl JournalBirthCut {
    pub(crate) fn same_stream(&self, other: &Self) -> bool {
        self.binding == other.binding
    }
}

/// A Session-owned birth grant: the claimed proof, birth kind, cut and
/// closure generation, plus the Session-observed native evidence the
/// claim was attested under (exec marker publication/readback or
/// held-custody absence/appearance). Production mint requires the
/// original validated H0/absence association, so native freshness and stream
/// inference alone can never birth; the fields stay private, attestation checks
/// the bundled evidence, and the seal re-checks fresh evidence against retained
/// truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionBirthGrant {
    proof: JournalDomainProof,
    birth: BirthKind,
    birth_cut: u64,
    closure_generation: u64,
    evidence: SessionBirthEvidence,
    stream: Option<BirthStreamBinding>,
}

impl SessionBirthGrant {
    /// Production mint consumes the H0 owner's opaque authorization. Its exact
    /// proof, birth kind, stream cut, closure and native evidence were checked
    /// together; callers cannot replace one word or mint from a freshness probe.
    #[allow(dead_code)] // No production caller until the joint seal tick lands.
    pub(crate) fn issue(authorization: crate::semantic_capture::ValidatedH0Birth) -> Self {
        let (proof, birth, birth_cut, closure_generation, evidence) = authorization.into_parts();
        Self {
            proof,
            birth,
            birth_cut: birth_cut.ordinal.0,
            closure_generation,
            evidence,
            stream: Some(birth_cut.binding),
        }
    }

    #[cfg(test)]
    pub(crate) fn issue_for_native_row_test(
        _token: &crate::attach::SessionGrantToken,
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
        evidence: SessionBirthEvidence,
    ) -> Self {
        Self::scripted_with_evidence(proof, birth, birth_cut, closure_generation, evidence)
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
    ) -> Self {
        let image = (proof.key.cookie, proof.key.exec);
        Self {
            proof,
            birth,
            birth_cut,
            closure_generation,
            evidence: SessionBirthEvidence::scripted_canonical(image, birth, closure_generation),
            stream: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_with_evidence(
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
        evidence: SessionBirthEvidence,
    ) -> Self {
        Self {
            proof,
            birth,
            birth_cut,
            closure_generation,
            evidence,
            stream: None,
        }
    }
}

/// A Session-owned closure grant: the live endpoint-set generation just
/// installed by successful attachment/readback. Observed from the
/// sealed attachment, never supplied: only a real sealing mints a
/// generation, so a supplied integer cannot advance the closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionClosureGrant {
    generation: u64,
}

impl SessionClosureGrant {
    /// Observe the sealed attachment's generation: the joint tick
    /// installs this per quantum, so the installed closure always
    /// names a real sealed endpoint set.
    pub(crate) fn observe(attachment: &crate::attach::AttachedSemanticSet) -> Self {
        Self {
            generation: attachment.generation(),
        }
    }
}

/// A Session-owned drain↔domain association: the native domain tag
/// from an admission the Session's authority minted, bound to the
/// EVENTS-map identity of the Session's own retained EVENTS domain.
/// Mints only through [`SessionDrainGrant::observe`] from the
/// Session's retained producer pair — there is deliberately no
/// scripted seam, so a bare integer, a presented drain's claim, or a
/// spliced foreign admission can never become binding authority. The
/// joint tick mints this from its retained producers per Session and
/// binds it before collecting; tests traverse the same mint with
/// their retained test producers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionDrainGrant {
    domain_tag: u64,
    events_id: u64,
}

/// Finite Session-drain-mint refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DrainMintRefusal {
    /// The admission names another native domain than the Session
    /// retaining the EVENTS identity: a spliced foreign pair mints
    /// nothing.
    ForeignAdmission,
}

impl SessionDrainGrant {
    /// Read-only association metadata, not allocation or cursor authority.
    /// Q must separately retain the Session's real producers and cursor cut.
    pub(crate) fn matches_producers(
        &self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        self.domain_tag == producers.native_domain().journal_tag()
            && self.events_id == producers.events_id()
    }

    /// Mint the association through the Session retaining both the
    /// native and EVENTS identities: the admission is checked against
    /// THAT Session (its native domain must equal the retained one),
    /// and the EVENTS identity always comes from the retained domain
    /// — never from a presented drain, never from an independently
    /// supplied half. A spliced foreign pair refuses at mint.
    pub(crate) fn observe(
        producers: &crate::attach::SessionDrainProducers,
        admitted: &AdmittedInstanceCall,
    ) -> Result<Self, DrainMintRefusal> {
        let (domain, _image, _router, _caller) = admitted.journal_binding();
        // Common ownership: the admission must name the retained
        // native domain — the Session that retains the EVENTS
        // identity it binds. A spliced foreign admission mints
        // nothing.
        if domain != producers.native_domain() {
            return Err(DrainMintRefusal::ForeignAdmission);
        }
        Ok(Self {
            domain_tag: domain.journal_tag(),
            events_id: producers.events_id(),
        })
    }

    /// The associated native domain tag, from the admission.
    #[cfg(test)]
    pub(crate) fn domain_tag(&self) -> u64 {
        self.domain_tag
    }

    /// The associated EVENTS-map identity, from the retained domain.
    #[cfg(test)]
    pub(crate) fn events_id(&self) -> u64 {
        self.events_id
    }
}

/// One domain's bootstrap: its Session-issued birth grant, verified at
/// attestation and re-verified by the seal, so a chain break between
/// attestation and seal still refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BootstrapReceipt {
    grant: SessionBirthGrant,
}

impl BootstrapReceipt {
    /// Production birth attestation: the Session grant is the birth
    /// authority; the adapter checks its bundled native evidence plus
    /// the live closure generation and its retained sightings/audit
    /// chain as a backstop (an inconsistent grant refuses). The seal
    /// re-verifies with fresh evidence before converting.
    pub(crate) fn attest(
        adapter: &JournalAdapter,
        grant: &SessionBirthGrant,
    ) -> Result<Self, BirthRefusal> {
        if grant.closure_generation != adapter.closure_generation {
            return Err(BirthRefusal::ClosureStale);
        }
        if let Some(stream) = grant.stream
            && (stream.native.journal_tag() != grant.proof.key.domain_tag
                || !adapter.accepts_birth_cut(&JournalBirthCut {
                    binding: stream,
                    ordinal: ConsumptionOrdinal(grant.birth_cut),
                }))
        {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        let fenced_through = adapter.key_resume_fence(grant.proof.key);
        if grant.birth_cut < fenced_through {
            return Err(BirthRefusal::BelowVoidFence);
        }
        adapter.verify_birth(
            &grant.proof,
            grant.birth,
            grant.birth_cut,
            fenced_through,
            &grant.evidence,
            grant.closure_generation,
        )?;
        Ok(Self { grant: *grant })
    }

    pub(crate) fn proof(&self) -> JournalDomainProof {
        self.grant.proof
    }

    /// The immutable qualified incarnation already proven by this receipt.
    pub(crate) fn domain(&self) -> ObjectDomain {
        self.grant.proof.domain()
    }

    pub(crate) fn birth(&self) -> BirthKind {
        self.grant.birth
    }

    pub(crate) fn birth_cut(&self) -> u64 {
        self.grant.birth_cut
    }

    pub(crate) fn closure_generation(&self) -> u64 {
        self.grant.closure_generation
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
    ) -> Self {
        Self {
            grant: SessionBirthGrant::scripted(proof, birth, birth_cut, closure_generation),
        }
    }
}

/// One settled call for H9: its model ticket, function and cuts. Read-only
/// output; H9 orders by these cuts but mints nothing from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealedCall {
    pub(crate) ticket: CallToken,
    pub(crate) key: CallKey,
    pub(crate) function: u32,
    pub(crate) begin_cut: u64,
    pub(crate) end_cut: Option<u64>,
    pub(crate) abandoned: bool,
    /// Correlation fingerprint (H9 exact binding): the sealed
    /// session and mechanism class, mirroring the call's origin
    /// fact. The staged head must match exactly (see
    /// [`SealedCall::matches_head`]).
    pub(crate) session: super::HandleInput<super::SessionHandle>,
    pub(crate) mechanism: super::state::MechClass,
    /// The settled END's validated length outcome (keymeta §9):
    /// `Some` only for 648-byte END+length forms (a read value or an
    /// unavailable trailer). Never part of correlation
    /// ([`SealedCall::matches_head`]); the Joint replay binds it to
    /// the operation it measured.
    pub(crate) length: Option<crate::keymeta::LengthOutcome>,
}

impl SealedCall {
    /// Whether this sealed call IS the staged head's call (H9 exact
    /// correlation): FIRST the same admitted invocation — the sealed
    /// key's admission ordinal IS the head's H0 position (C2
    /// identity: conversion mints tickets from queued admissions, so
    /// value-equal shapes from different invocations never match) —
    /// then the same catalog function, the same session, and the same
    /// mechanism capture shape up to the producer's return rewrites
    /// (below). Value words are never compared (only
    /// the finite class crosses); an unreadable sealed session never
    /// matches; a session-less staged head matches only a
    /// session-less sealed call.
    pub(crate) fn matches_head(
        &self,
        function: u32,
        session: u64,
        mechanism_capture: u32,
        head_position: u64,
    ) -> bool {
        if self.key.admission() != head_position {
            return false;
        }
        if self.function != function {
            return false;
        }
        use super::state::MechClass;
        use p11scope_ebpf_common::{ARG_NONE, lifecycle};
        // The sealed fingerprint is the BEGIN's entry-time class; the
        // staged head carries the return-time S1 words. The admission
        // bound above was already checked against this BEGIN under the
        // producer's rewrite rules (`returned_words_agree`) before
        // conversion, so only those class-level rewrites are allowed
        // here: an absent session may read `SESSION_NONE` (or the
        // returned `C_OpenSession` handle), and a not-captured or
        // unreadable entry mechanism may read VALUE or UNREADABLE for a
        // mechanism-bearing function.
        let semantics = crate::kinds::DESCRIPTORS.get(function as usize + 1);
        let session_ok = match self.session {
            super::HandleInput::Value(handle) => handle.0 == session,
            super::HandleInput::Absent => {
                session == p11scope_ebpf_common::SESSION_NONE
                    || semantics.is_some_and(|semantics| {
                        semantics.session_arg == ARG_NONE
                            && semantics.lifecycle == lifecycle::OPEN_SESSION
                    })
            }
            super::HandleInput::Unreadable => false,
        };
        if !session_ok {
            return false;
        }
        let bits = mechanism_capture & capture::MECHANISM_MASK;
        let class = if bits == capture::MECHANISM_VALUE {
            MechClass::Value
        } else if bits == capture::MECHANISM_NULL {
            MechClass::Null
        } else if bits == capture::MECHANISM_UNREADABLE {
            MechClass::Unreadable
        } else {
            MechClass::NotCaptured
        };
        self.mechanism == class
            || (semantics.is_some_and(|semantics| semantics.mechanism_arg != ARG_NONE)
                && matches!(
                    self.mechanism,
                    MechClass::NotCaptured | MechClass::Unreadable
                )
                && matches!(class, MechClass::Value | MechClass::Unreadable))
    }
}

/// The sealed prefix H9 consumes: the proven domain, frontier, birth
/// and bootstrap cuts, the settled calls and the still-open keys. Built
/// only by a passing seal; the only path to a production
/// [`CompleteInputPrefix`].
#[derive(Debug)]
pub(crate) struct SealedObjectPrefix {
    domain: ObjectDomain,
    frontier: u64,
    birth_cut: u64,
    bootstrap: Option<u64>,
    settled: Vec<SealedCall>,
    // Existing single-call H9 consumes only the current begin-ordered delta.
    // Replay steps may additionally name retained prior conversions appended
    // to this SAME table; they do not widen legacy replay permission.
    settled_len: usize,
    replay_steps: Vec<SealReplayStep>,
    // The original paid conversion locator follows the same table/steps.
    // No consumer can construct an index or substitute its allocation.
    replay_index: Option<seal_replay::ReplayIndex>,
    open: Vec<CallKey>,
}

#[allow(dead_code)] // H9's frozen read interface; H8 seals through it.
impl SealedObjectPrefix {
    /// The proven incarnation this prefix settles.
    pub(crate) fn domain(&self) -> ObjectDomain {
        self.domain
    }

    /// The sealed frontier cut (H9 orders S1 replay at or below it).
    pub(crate) fn frontier_cut(&self) -> u64 {
        self.frontier
    }

    /// The genuine birth cut this prefix was sealed under: proven
    /// history starts above it.
    pub(crate) fn birth_cut(&self) -> u64 {
        self.birth_cut
    }

    /// The model's bootstrap authority for this seal, when the seal
    /// claims any: strictly above the birth, the last sealed frontier,
    /// the void fence and every recorded or pending loss bound. A seal
    /// whose held calls pin below those floors claims nothing (`None`):
    /// it continues under the model's existing floor instead of
    /// presenting a bootstrap the model must refuse. The model input,
    /// not the birth.
    pub(crate) fn bootstrap_cut(&self) -> Option<u64> {
        self.bootstrap
    }

    /// The calls settled by this seal, in begin-cut order.
    pub(crate) fn settled(&self) -> &[SealedCall] {
        &self.settled[..self.settled_len]
    }

    /// The still-open keys at the frontier, for H9's pending alignment.
    pub(crate) fn open_keys(&self) -> &[CallKey] {
        &self.open
    }

    pub(in crate::semantics_objects) fn prefix(&self) -> CompleteInputPrefix {
        CompleteInputPrefix::from_sealed_parts(
            self.domain,
            self.frontier,
            &self.open,
            self.bootstrap,
        )
    }
}

/// A passing seal: the sealed prefix plus the conversion and settlement
/// effects that produced it.
#[derive(Debug)]
pub(crate) struct SealSuccess {
    pub(crate) prefix: SealedObjectPrefix,
    pub(crate) effects: ObjectEffects,
}

/// A refused seal: the finite gap plus any effects the refusal itself
/// applied (abandonment invalidations are reported, never swallowed).
#[derive(Debug)]
pub(crate) struct SealFailure {
    scope: SealFailureScope,
    pub(crate) gap: JournalGap,
    pub(crate) effects: ObjectEffects,
    /// H3-loss acknowledgement: H0 positions below this watermark were
    /// voided by this seal. The joint tick forwards it to the H3
    /// finalizer (`acknowledge_h3_void`); `None` when this seal voided
    /// no H3 loss.
    pub(crate) h3_voided: Option<u64>,
    /// The void's recorded fence: the consumed-history upper cut the
    /// void fenced, when this failure IS a void. Feeds store it at
    /// their loss close and refuse below-fence receipts; `None` for
    /// every non-void refusal.
    pub(crate) fence: Option<u64>,
    /// The seal never observed fresh birth evidence: its evidence
    /// take failed with this refusal. `None` when the take
    /// succeeded or never ran. Only the take-failure arm sets this;
    /// every other constructor leaves it `None`.
    pub(crate) take_failed: Option<crate::attach::BirthObservationRefusal>,
}

/// Identity of an existing adapter refusal, never positive authority.
/// Rare global losses retain at most JournalLimits::domain_keys domains.
#[derive(Debug)]
enum SealFailureScope {
    Unqualified,
    Domain(ObjectDomain),
    AffectedDomains(Vec<ObjectDomain>),
}

impl SealFailure {
    /// Fill a deferred rejection's finished work into the failure that
    /// decided it: the effects its cursor applied and, for all-key
    /// rejections, the scope it accumulated (in key order).
    pub(crate) fn fill_rejection(&mut self, done: CompletedRejection) {
        if self.effects.effects.is_empty() {
            self.effects = done.effects;
        } else {
            self.effects.effects.extend(done.effects.effects);
        }
        if let Some(scope) = done.scope {
            self.scope = SealFailureScope::AffectedDomains(scope);
        }
        if let Some(gap) = done.gap {
            self.gap = gap;
        }
    }

    /// The scope a deferred all-key rejection carries until its cursor
    /// fills it (never `Unqualified`, so no domain narrowing rewrites it).
    fn deferred_scope() -> SealFailureScope {
        SealFailureScope::AffectedDomains(Vec::new())
    }

    #[cfg(test)]
    pub(crate) fn affects_proof_for_test(&self, proof: &JournalDomainProof) -> bool {
        self.affects_domain(proof.domain())
    }

    pub(crate) fn affects_domain(&self, domain: ObjectDomain) -> bool {
        match &self.scope {
            SealFailureScope::Unqualified => false,
            SealFailureScope::Domain(owned) => *owned == domain,
            SealFailureScope::AffectedDomains(owned) => owned.contains(&domain),
        }
    }

    /// Delivery disposition for one seal failure: a take failed
    /// on contention, deadline or a live race is unknown, not
    /// negative, so it retries with staging intact (the next tick
    /// takes again) instead of ending the session; every other
    /// failure keeps its gap's disposition. Only the transient
    /// refusals retry: every other take refusal names a permanent
    /// fact (an unreadable row the recheck will never see again, a
    /// poisoned or wrong marker, lost custody, a mismatched binding,
    /// a rejected witness, a witness whose truth broke), so it
    /// keeps the prompt fallback. A take that stays failed degrades
    /// via the watchdog park, like any stuck retry. Failure
    /// selection, the audited disposition and the feed paths share
    /// this mapping.
    pub(crate) fn delivery_disposition(&self) -> crate::semantics_key_use::SealFailureDisposition {
        use crate::attach::BirthObservationRefusal as Refusal;
        use crate::semantics_key_use::SealFailureDisposition as Disposition;
        match self.take_failed {
            Some(
                Refusal::CurrentPartition
                | Refusal::EpochDrift
                | Refusal::TakeDeadline
                | Refusal::SessionBorrowed,
            ) => Disposition::Retry,
            _ => crate::semantics_key_use::disposition_of(self.gap),
        }
    }

    /// Union another failure's scope into this one (pending-void
    /// merge): domain sets unite; an unqualified side widens the
    /// union to unqualified.
    pub(crate) fn merge_scope_from(&mut self, other: &SealFailure) {
        let joined = match (&self.scope, &other.scope) {
            (
                SealFailureScope::AffectedDomains(mine),
                SealFailureScope::AffectedDomains(theirs),
            ) => {
                let mut domains = mine.clone();
                domains.extend(theirs.iter().cloned());
                domains.sort();
                domains.dedup();
                SealFailureScope::AffectedDomains(domains)
            }
            _ => SealFailureScope::Unqualified,
        };
        self.scope = joined;
    }
}

/// Finite attestation refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttestationRefusal {
    /// Original physical invocation is already below its irreversible
    /// return fence and no unique unconsumed retained START owns it.
    InvocationStale,
    ImageTainted,
    KeysExhausted,
    Stopped,
    /// Another live key for this image already converted: calls
    /// attributed under sole-key authority cannot be re-examined once
    /// a sibling instance appears.
    ImageSealed,
    /// The per-call claim store is full: conversion must dispose
    /// staged calls (or a void must clear them) before new admissions
    /// claim authority.
    ClaimsExhausted,
}

/// Finite Session-drain-bind refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DrainBindRefusal {
    /// The admission's native domain attested no key on this adapter:
    /// only attested domains bind drains.
    DomainUnattested,
    /// The domain already binds another EVENTS-map identity: the first
    /// Session binding wins, never a rebind.
    DrainConflict,
}

/// What accounting one predecessor-claimed original needed: retired
/// under its own sole claim, already gone, or orphaned (retained but
/// the strict retirement refused, so the caller must release it or fail
/// the step).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PredecessorRetireOutcome {
    /// The exact original retired under the predecessor: its own sole
    /// claim left the store with it and custody released.
    Retired,
    /// No exact retained original exists (a taint, void or disposal
    /// already released it, or it converted), and no delayed-END open
    /// entry either: nothing for any seal to wait on.
    NothingRetained,
    /// The exact original is retained but the strict sole-claim
    /// retirement refused (pruned or ambiguous claims, a subject mark,
    /// or a ledger mismatch): the caller must release it or fail the
    /// step, or the successor's seal waits on a call it can never
    /// attribute.
    Orphaned,
}

impl JournalAdapter {
    /// Verify one Session-granted birth claim: its native evidence
    /// first, then the retained sightings/audit backstop. Shared by
    /// production attestation (grant-bundled evidence) and the seal's
    /// re-verification (fresh evidence), so native truth that moved
    /// between the two still refuses. The evidence is the birth
    /// authority; the backstop only refuses grants inconsistent with
    /// retained truth — it never births on its own. `fenced_through`
    /// is the key's void fence: absence requires zero UNFENCED
    /// affecting evidence at or below the cut and a chain unbroken
    /// since the fence. Exec-marker novelty stays strict: a fenced
    /// past is still a past. `closure_generation` is the live closure
    /// the birth is claimed under: the observed attach generation —
    /// the row's `exec_attach_gen` for an exec birth, the negative
    /// scan's attach cell for absence — must equal it (the witness
    /// ran under this closure).
    fn verify_birth(
        &self,
        proof: &JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        fenced_through: u64,
        evidence: &SessionBirthEvidence,
        closure_generation: u64,
    ) -> Result<(), BirthRefusal> {
        let image = (proof.key.cookie, proof.key.exec);
        // Native evidence first: the observed image must be this one,
        // custody must bind a live held proof, the admission latch must
        // be clean, the observed attach generation must be the live
        // closure's, and the marker word must authorize the claimed
        // kind under the real native encoding: READY naming the
        // image's full exec id for an exec birth, or the exactly
        // unmarked word for absence. Invalid or mismatched states
        // refuse; DIRTY is consistent only with attach-observed
        // (lost prefix, counted); zero custody binds nothing.
        if evidence.image != image || evidence.custody == 0 || evidence.admission_failed != 0 {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if evidence.attach_generation != closure_generation {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        let marker_ok = match birth {
            BirthKind::ExecMarker => {
                p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                    == p11scope_ebpf_common::journal_marker::MarkerRead::Ready(image.1)
            }
            BirthKind::AbsenceAppearance => evidence.marker_word == 0,
            // Attach claims no exec publication: the unmarked word,
            // this image's own READY word, or a DIRTY word are the
            // states consistent with it. DIRTY proves a lost prefix,
            // which attach-observed accounts as not-attributed; it
            // never authorizes exec or absence. Invalid or another
            // exec's READY refuse — the marker proves a different
            // story.
            BirthKind::AttachObserved => {
                evidence.marker_word == 0
                    || p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                        == p11scope_ebpf_common::journal_marker::MarkerRead::Ready(image.1)
                    || p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                        == p11scope_ebpf_common::journal_marker::MarkerRead::Dirty
            }
        };
        if !marker_ok {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if self.image_taint_blocks(image, fenced_through) {
            return Err(BirthRefusal::ImageTainted);
        }
        let Some(sighting) = self.sightings.get(&image) else {
            return Err(BirthRefusal::ImageUnknown);
        };
        match birth {
            BirthKind::ExecMarker => {
                if sighting.first_seen <= birth_cut {
                    return Err(BirthRefusal::NoveltyBroken);
                }
            }
            BirthKind::AbsenceAppearance => {
                if sighting.first_seen > birth_cut
                    || sighting
                        .first_affecting
                        .is_some_and(|at| at <= birth_cut && at > fenced_through)
                    || self
                        .last_audit_failure
                        .is_some_and(|at| at >= sighting.first_seen && at > fenced_through)
                {
                    return Err(BirthRefusal::AbsenceUnproven);
                }
            }
            BirthKind::AttachObserved => {
                // Pre-cut sightings and affecting history are the
                // point of this kind (they are disclosed as
                // first-observed / not attributed downstream); only
                // a chain break above the cut refuses.
                if self
                    .last_audit_failure
                    .is_some_and(|at| at > birth_cut && at > fenced_through)
                {
                    return Err(BirthRefusal::AttachHistoryBroken);
                }
            }
        }
        Ok(())
    }

    /// Install the closure generation from a Session-owned grant after
    /// an attachment change alters the retained endpoint set. Monotonic:
    /// a regression is refused and the generation stays. Existing
    /// receipts and audits under older generations refuse as stale; only
    /// fresh Session-granted attestation under the live generation
    /// seals. A supplied integer never advances the closure: production
    /// grants mint only through the H0 owner's validated association.
    pub(crate) fn install_closure_grant(&mut self, grant: &SessionClosureGrant) -> bool {
        if grant.generation < self.closure_generation {
            return false;
        }
        self.closure_generation = grant.generation;
        true
    }

    /// Read-only twin of the key-binding refusal checks: which refusal
    /// one admission's Joint bind would hit, without inserting a key.
    /// The pre-grant staging pass discloses through this; production
    /// binding shares it so the disclosure can never drift from the
    /// bind it names.
    pub(crate) fn probe_admitted_key(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<(), AttestationRefusal> {
        if self.stopped || self.invalidated {
            return Err(AttestationRefusal::Stopped);
        }
        let key = self.resolve_binding_key(admitted);
        let fresh = !self.keys.contains_key(&key);
        let fenced_through = self.key_resume_fence(key);
        if self.image_taint_blocks((key.cookie, key.exec), fenced_through)
            && self.quarantine_end_applies(admitted).is_none()
        {
            return Err(AttestationRefusal::ImageTainted);
        }
        if fresh
            && let Some(siblings) = self.image_keys.get(&(key.cookie, key.exec))
            && siblings.iter().any(|sibling| {
                // A second live key refuses only beside a live,
                // registered sibling whose conversion still blocks
                // rebirth (actively converting, or fenced by no
                // global void: scoped fences never exempt). Dead,
                // tainted, ended and unregistered siblings hold no
                // live conversion to re-examine, so the liveness and
                // registration gates come first; with them, this
                // covers the re-entry rule too.
                sibling != &key
                    && self.key_is_live(*sibling)
                    && self.keys[sibling].model_registered
                    && self.sibling_blocks_rebirth(*sibling)
            })
        {
            return Err(AttestationRefusal::ImageSealed);
        }
        if fresh && self.keys.len() >= self.limits.domain_keys {
            return Err(AttestationRefusal::KeysExhausted);
        }
        Ok(())
    }

    /// Resolve one admission binding to its effective journal key: the
    /// live incarnation when one is live; else a fresh incarnation when
    /// every retained incarnation is permanently dead
    /// (refused/tainted/ended, never merely image-quarantined) and the
    /// latest is void-fenced past everything it sealed with every
    /// recorded death inside the fence, or when the admission ends the
    /// binding's quarantine with new post-fence object proof; else the
    /// latest retained incarnation (dead: binds keep returning it and
    /// its seals keep refusing). At most one incarnation per binding
    /// is ever live.
    /// Retained incarnations of one admission binding: the live one
    /// when any is live, and the latest minted. One indexed lookup
    /// (`binding_latest`, kept at mint) finds both, since only the
    /// latest incarnation can be live; the image key list is never
    /// walked per bind (INV-2).
    fn binding_incarnations(
        &self,
        base: JournalDomainKey,
    ) -> (Option<JournalDomainKey>, Option<JournalDomainKey>) {
        #[cfg(test)]
        self.binding_resolutions
            .set(self.binding_resolutions.get().saturating_add(1));
        let latest = self
            .binding_latest
            .get(&JournalDomainKey {
                incarnation: 0,
                ..base
            })
            .copied();
        let live = latest.filter(|key| self.key_is_live(*key));
        #[cfg(test)]
        debug_assert_eq!(
            (live, latest),
            self.binding_incarnations_by_scan(base),
            "the binding index matches the image key list"
        );
        (live, latest)
    }

    /// Test oracle: the former full walk of the image's key list.
    #[cfg(test)]
    fn binding_incarnations_by_scan(
        &self,
        base: JournalDomainKey,
    ) -> (Option<JournalDomainKey>, Option<JournalDomainKey>) {
        let mut live = None;
        let mut latest = None;
        if let Some(siblings) = self.image_keys.get(&(base.cookie, base.exec)) {
            for sibling in siblings {
                if !sibling.same_binding(&base) {
                    continue;
                }
                if live.is_none() && self.key_is_live(*sibling) {
                    live = Some(*sibling);
                }
                latest = Some(*sibling);
            }
        }
        (live, latest)
    }

    fn resolve_binding_key(&self, admitted: &AdmittedInstanceCall) -> JournalDomainKey {
        let (domain, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: domain.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        let (live, latest) = self.binding_incarnations(base);
        if let Some(key) = live {
            return key;
        }
        let Some(last) = latest else {
            return base;
        };
        let permanently_dead = self
            .keys
            .get(&last)
            .is_some_and(|state| state.refused || state.tainted || state.era_ended);
        // No live incarnation exists here, so quarantine-end needs no
        // separate liveness check: the death rule mints for recorded
        // dead-frame dooms, and quarantine-end mints for anything
        // blocked (image-tainted or dead with recorded grounding)
        // when this admission carries new post-fence object proof.
        if self
            .successor_mint_rule(admitted, last, permanently_dead)
            .is_some()
        {
            JournalDomainKey {
                incarnation: last.incarnation.saturating_add(1),
                ..last
            }
        } else {
            last
        }
    }

    /// Whether an abandonment reason proves its provider frame dead
    /// (an exec or exit teardown): only a dead frame's doom mints a
    /// fresh incarnation under the death rule. Every other unbounded
    /// reason leaves a capable frame whose unknown effects could
    /// interact with any future history, so its doom mints only on
    /// new post-fence object proof (quarantine-end).
    fn abandon_proves_frame_dead(reason: u32) -> bool {
        reason == p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT
    }

    /// Whether a fresh incarnation may mint for a permanently dead
    /// key: some void fenced it, every death is recorded, and no
    /// refusal grounds in a capable frame. Unlike the sibling rule
    /// (a live sibling keeps sealing, so its fence must cover its
    /// sealed history), a dead key never seals again, so neither the
    /// fence position relative to its sealed history nor the death
    /// position relative to the fence matters: births cut at the
    /// current frontier and claims gate conversion.
    fn incarnation_mint_eligible(&self, latest: JournalDomainKey) -> bool {
        self.keys.get(&latest).is_some_and(|state| {
            state.void_fence > 0
                && (!state.refused
                    || self
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.refused_capable == Some(false)))
                && (!state.tainted
                    || self
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.tainted))
                && (!state.era_ended
                    || self
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.ended))
        })
    }

    /// The one owner of the doom/successor decision: which rule, if
    /// any, mints a fresh incarnation past the binding's latest key
    /// (no live incarnation exists). The death rule mints for a fenced
    /// dead key with recorded dead-frame grounding — fenced by a void
    /// ([`Self::fence_void`]) or by a proof-destroying fallback close
    /// ([`Self::fence_destroyed_proof`]); quarantine-end mints on new
    /// post-fence object proof. A key whose fallback close still serves
    /// its successor backoff mints under neither rule until the backoff
    /// ends ([`Self::tick_fallback_backoff`]). Every mint in
    /// [`Self::resolve_binding_key`] decides through this function. The
    /// other callers consult parts of it: the fallback close only sets
    /// the fence and backoff the rule reads
    /// ([`Self::fence_destroyed_proof`]); the birth probe reads the
    /// backoff clause alone ([`Self::successor_backoff_for`]); and
    /// [`Self::probe_admitted_key`]'s taint bypass reads quarantine-end
    /// eligibility without the backoff gate, so during a backoff it may
    /// bind the dead key (whose proof then refuses at birth and seal;
    /// nothing mints or lifts there).
    fn successor_mint_rule(
        &self,
        admitted: &AdmittedInstanceCall,
        last: JournalDomainKey,
        permanently_dead: bool,
    ) -> Option<SuccessorRule> {
        if self.successor_backoff(last).is_some() {
            return None;
        }
        if permanently_dead && self.incarnation_mint_eligible(last) {
            return Some(SuccessorRule::Death);
        }
        let blocked = permanently_dead
            || self.image_taint_blocks((last.cookie, last.exec), *self.voided_through);
        (blocked && self.quarantine_end_eligible(admitted, last))
            .then_some(SuccessorRule::QuarantineEnd)
    }

    /// Passes left before a successor may mint past this key's
    /// proof-destroying fallback close (`None`: no backoff stands).
    fn successor_backoff(&self, key: JournalDomainKey) -> Option<u32> {
        self.death_marks
            .get(&key)
            .and_then(|marks| marks.fallback)
            .map(|mark| self.fallback_wait(mark))
            .filter(|wait| *wait > 0)
    }

    /// Passes left on one stored fallback fence at the current clock.
    fn fallback_wait(&self, mark: FallbackFenceMark) -> u32 {
        u32::try_from(mark.expires_at.saturating_sub(self.fallback_pass)).unwrap_or(u32::MAX)
    }

    /// The birth probe's view of [`Self::successor_mint_rule`]: passes
    /// left before the dead key behind this proof may mint a successor
    /// (`None`: no backoff withholds it). A doomed same-proof birth is
    /// named as backoff while this stands.
    pub(crate) fn successor_backoff_for(&self, proof: &JournalDomainProof) -> Option<u32> {
        self.successor_backoff(proof.key)
    }

    /// The fence a key's births and seals resume at: its own fence,
    /// the global void fence, and — for a successor minted past a
    /// proof-destroying fallback close — that close's frontier, so no
    /// successor birth certifies history at or below the close.
    fn key_resume_fence(&self, key: JournalDomainKey) -> u64 {
        let own = self.keys.get(&key).map_or(0, |state| state.void_fence);
        let inherited = self.inherited_fallback_fence(key).unwrap_or(0);
        own.max(*self.voided_through).max(inherited)
    }

    /// The predecessor's fallback fence when `key` is a successor
    /// minted past a proof-destroying fallback close.
    fn inherited_fallback_fence(&self, key: JournalDomainKey) -> Option<u64> {
        key.incarnation
            .checked_sub(1)
            .and_then(|incarnation| {
                self.death_marks
                    .get(&JournalDomainKey { incarnation, ..key })
            })
            .and_then(|marks| marks.fallback)
            .map(|fence| fence.fence)
    }

    /// Fence a key whose segment a fallback close just ended with its
    /// proof destroyed (ruling R10): the close creates the successor
    /// at its own frontier instead of waiting for a later void. The key
    /// fences at `frontier` through the void's own per-key fence, so
    /// the death rule (in [`Self::successor_mint_rule`]) mints the next
    /// incarnation on the next resolution once the key is dead with
    /// recorded dead-frame grounding. A key still live-flagged at the
    /// close is never retired here: its feed is S1Only, so its next
    /// calls are refused S1-only subjects and it dies through that
    /// recorded refusal first. The successor births only at or above
    /// the fence ([`Self::key_resume_fence`]) with fresh proof through
    /// normal admission, and inherits nothing. Progress bounds the
    /// cycle: when this key was itself such a successor and never
    /// sealed (no validated birth), the next successor waits an
    /// exponential backoff in
    /// [`crate::semantics_key_use::RESEED_COOLDOWN_PASSES`] units. Any
    /// seal counts as progress, an empty one included (`sealed_through`
    /// moves on every successful seal): the chain grows only for a
    /// successor that never sealed at all. The wait counts passes only
    /// ([`Self::tick_fallback_backoff`]); a later void neither clears
    /// nor shortens it, so a void during a backoff pacing an
    /// unproductive chain still waits it out (bounded by the cap in
    /// [`fallback_backoff_passes`]). Once per key (`None` on a repeat or
    /// an unknown key).
    pub(crate) fn fence_destroyed_proof(
        &mut self,
        proof: &JournalDomainProof,
        frontier: u64,
    ) -> Option<FallbackFenceDecision> {
        let key = proof.key;
        let state = self.keys.get(&key)?;
        if self
            .death_marks
            .get(&key)
            .is_some_and(|marks| marks.fallback.is_some())
        {
            return None;
        }
        let progressed = state.sealed_through > 0;
        let predecessor_chain = key
            .incarnation
            .checked_sub(1)
            .and_then(|incarnation| {
                self.death_marks
                    .get(&JournalDomainKey { incarnation, ..key })
            })
            .and_then(|marks| marks.fallback)
            .map(|fence| fence.chain);
        let chain = match (progressed, predecessor_chain) {
            (false, Some(chain)) => chain.saturating_add(1),
            _ => 0,
        };
        let wait = fallback_backoff_passes(chain);
        {
            let state = self.keys.edit().get_mut(&key).expect("closed key");
            state.void_fence = state.void_fence.max(frontier);
        }
        let expires_at = self.fallback_pass.saturating_add(u64::from(wait));
        let marks = self.death_marks.entry(key).or_default();
        marks.fallback = Some(FallbackFenceMark {
            fence: frontier,
            chain,
            expires_at,
        });
        // The close consumes this key's straddler tally: it names them
        // once, and a later close never re-reports them.
        let straddler = marks.straddler.take();
        let straddlers_at_least = std::mem::take(&mut marks.straddlers_unscanned);
        Some(FallbackFenceDecision {
            fence: frontier,
            chain,
            backoff_passes: wait,
            successor_allowed: !self
                .death_marks
                .get(&key)
                .is_some_and(|marks| marks.refused_capable == Some(true)),
            straddlers: u32::from(straddler.is_some()),
            straddlers_at_least,
        })
    }

    /// The fallback fence recorded on `key`, if any.
    #[cfg(test)]
    pub(crate) fn fallback_fence_for_test(
        &self,
        proof: &JournalDomainProof,
    ) -> Option<FallbackFence> {
        self.death_marks
            .get(&proof.key)
            .and_then(|marks| marks.fallback)
            .map(|mark| FallbackFence {
                fence: mark.fence,
                chain: mark.chain,
                wait: self.fallback_wait(mark),
            })
    }

    /// Keys carrying a fallback fence (frame cells: a close that must
    /// not fence leaves this unchanged).
    #[cfg(test)]
    pub(crate) fn fallback_fence_count_for_test(&self) -> usize {
        self.death_marks
            .values()
            .filter(|marks| marks.fallback.is_some())
            .count()
    }

    /// Pose a fallback fence on `key` (machine/probe cells that need a
    /// standing backoff without driving an unproductive chain).
    #[cfg(test)]
    pub(crate) fn pose_fallback_fence_for_test(
        &mut self,
        proof: &JournalDomainProof,
        fence: FallbackFence,
    ) {
        let expires_at = self.fallback_pass.saturating_add(u64::from(fence.wait));
        self.death_marks.entry(proof.key).or_default().fallback = Some(FallbackFenceMark {
            fence: fence.fence,
            chain: fence.chain,
            expires_at,
        });
    }

    /// Serve one pass of every fallback successor backoff: one step of
    /// the Births-pass clock each wait counts against, so the pass
    /// costs one unit whatever the number of retained fences (no mark
    /// is visited or rewritten). The only writer that drains a wait;
    /// its sole production caller is the machine's Births arm, beside
    /// the reseed cooldown tick.
    pub(crate) fn tick_fallback_backoff(&mut self) {
        self.fallback_pass = self.fallback_pass.saturating_add(1);
    }

    /// Arm the one-shot replay resource failure (see the field).
    #[cfg(test)]
    pub(crate) fn inject_replay_resource_failure_for_test(&mut self) {
        self.replay_resource_failure_once = true;
    }

    /// Take the one-shot replay resource failure.
    #[cfg(test)]
    pub(crate) fn take_replay_resource_failure_for_test(&mut self) -> bool {
        std::mem::take(&mut self.replay_resource_failure_once)
    }

    /// Whether a dead key's deaths are all recorded (capable
    /// grounding allowed): the recording rule quarantine-end shares
    /// with the death rule. Unrecorded (test-posed) deaths never
    /// mint under either rule.
    fn quarantine_death_recorded(&self, key: JournalDomainKey) -> bool {
        let Some(state) = self.keys.get(&key) else {
            return false;
        };
        (!state.refused
            || self
                .death_marks
                .get(&key)
                .is_some_and(|marks| marks.refused_capable.is_some()))
            && (!state.tainted
                || self
                    .death_marks
                    .get(&key)
                    .is_some_and(|marks| marks.tainted))
            && (!state.era_ended || self.death_marks.get(&key).is_some_and(|marks| marks.ended))
    }

    /// Whether one image holds a key a quarantine-end mint could
    /// recover: some void fenced history this run, and a key that is
    /// image-blocked but live-flagged, or dead with recorded
    /// (possibly capable) grounding. Ingest admits establishing
    /// calls for such images so their proof can stage; every other
    /// tainted image keeps refusing. Shed-tainted images hold no
    /// keys by construction (the shed refusal no-ops once any key
    /// binds), so they never offer a candidate; their own lift owns
    /// them.
    fn quarantine_recovery_candidate(&self, image: (u64, u64)) -> bool {
        if !self.tainted_images.contains(&image) {
            return false;
        }
        if *self.voided_through == 0 {
            return false;
        }
        self.image_keys.get(&image).is_some_and(|siblings| {
            siblings.iter().any(|key| {
                self.keys.get(key).is_some_and(|state| {
                    (state.refused || state.tainted || state.era_ended)
                        && self.quarantine_death_recorded(*key)
                        || (!state.refused
                            && !state.tainted
                            && !state.era_ended
                            && self.image_taint_blocks(image, *self.voided_through))
                })
            })
        })
    }

    /// Whether one admission ends its binding's quarantine: some
    /// void fenced history this run (the global fence), the
    /// binding's latest incarnation is blocked (image-tainted with
    /// live flags, or dead with recorded grounding, capable
    /// allowed), and this admission carries new object proof
    /// entirely after the void fence — an establishing call whose
    /// retained staged original sits above the global fence. The
    /// caller has already established that no live incarnation
    /// exists. The fence is deliberately global, not per-key: a key
    /// minted after the last void never earns a per-key fence, and
    /// requiring one strands its capable dooms (seen live); the
    /// proof itself is current (admissions are current-quantum and
    /// the staged original matches them physically), so it always
    /// postdates the doom, and establishing calls are rare enough
    /// to bound mints. The mint itself certifies nothing: the fresh
    /// incarnation converts only its own claimed post-fence calls
    /// in a fresh model domain, while seals keep refusing the old
    /// proof and births keep refusing below the fence.
    fn quarantine_end_eligible(
        &self,
        admitted: &AdmittedInstanceCall,
        latest: JournalDomainKey,
    ) -> bool {
        let Some(state) = self.keys.get(&latest) else {
            return false;
        };
        if *self.voided_through == 0 {
            return false;
        }
        let image = (latest.cookie, latest.exec);
        if state.refused || state.tainted || state.era_ended {
            if !self.quarantine_death_recorded(latest) {
                return false;
            }
        } else if !self.image_taint_blocks(image, *self.voided_through) {
            return false;
        }
        let Some(fingerprint) = admitted.journal_call_fingerprint() else {
            return false;
        };
        if !call_establishes_object_proof(fingerprint.function) {
            return false;
        }
        self.post_fence_claimable_proof(admitted)
    }

    /// Whether this admission's own staged proof sits retained above
    /// the void fence: a completed, unconverted staged original this
    /// admission's claim names (the production claim predicate),
    /// with its BEGIN above the global fence. The exact retained
    /// match needs the production origin transfer, which test
    /// ingress and pre-ingest bind phases never stamp; claims gate
    /// conversion anyway, so naming under the claim this admission
    /// is about to file is the binding's proof.
    fn post_fence_claimable_proof(&self, admitted: &AdmittedInstanceCall) -> bool {
        let Some(fingerprint) = admitted.journal_call_fingerprint() else {
            return false;
        };
        let Some(return_ns) = admitted.journal_return_ns() else {
            return false;
        };
        let claim = AdmittedJournalClaim {
            admission: admitted.h0_ordinal(),
            return_ns,
            returned: fingerprint,
            rv: admitted.s1_facts().rv,
        };
        self.open.values().any(|entry| {
            entry.begin_ordinal > *self.voided_through
                && entry.end.is_some()
                && entry.abandon.is_none()
                && entry.converted_ticket.is_none()
                && entry.converted_for.is_none()
                && !entry.end_converted
                && entry.call_key.is_none()
                && claim_names_shape(&shape_of_entry(entry), &claim)
        })
    }

    /// The latest retained incarnation when this admission ends its
    /// binding's quarantine (no live incarnation exists and
    /// [`Self::quarantine_end_eligible`] holds), else `None`. The
    /// single source for resolve/probe/bind agreement: resolve mints
    /// on it, probe bypasses the taint refusal on it, bind ends the
    /// old incarnation and lifts the taint on it.
    fn quarantine_end_applies(&self, admitted: &AdmittedInstanceCall) -> Option<JournalDomainKey> {
        let (domain, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: domain.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        let (live, latest) = self.binding_incarnations(base);
        if live.is_some() {
            return None;
        }
        let last = latest?;
        self.quarantine_end_eligible(admitted, last).then_some(last)
    }

    /// Drop an image taint a quarantine-end mint supersedes (counted,
    /// idempotent): permanent taints lift here, on new object proof,
    /// because the fresh incarnation converts only its own claimed
    /// post-fence calls in a fresh model domain. The old incarnation
    /// is already ended or dead, so nothing resumes on confused
    /// history; live siblings resume same-domain under seal gating
    /// (their seals fail closed on any confusion). Shed-tainted
    /// images hold no keys and never reach this path.
    fn lift_quarantine_ended_taint(&mut self, image: (u64, u64)) -> bool {
        if !self.tainted_images.contains(&image) {
            return false;
        }
        if !self.image_taint_blocks(image, *self.voided_through) {
            return false;
        }
        self.tainted_images.edit().remove(&image);
        self.taint_evidence.edit().remove(&image);
        self.shed_only_taints.remove(&image);
        self.purge_state_changing_absences(image);
        self.reentry_taint_lifts = self.reentry_taint_lifts.saturating_add(1);
        self.claims_prune_dirty = true;
        true
    }

    /// Latest retained incarnation of one admission binding for void
    /// scoping (the live one when any is live): scoped breaks name
    /// bindings, and the scope covers the binding's current key.
    fn binding_scoped_key(&self, base: JournalDomainKey) -> JournalDomainKey {
        let (live, latest) = self.binding_incarnations(base);
        live.or(latest).unwrap_or(base)
    }

    /// Bind one H3-admitted call's incarnation to a journal key without
    /// claiming the invocation before its original START is ingested: the
    /// binding's live incarnation, or a fresh incarnation when every
    /// retained one is permanently dead and void-fenced, or when the
    /// admission ends the binding's quarantine with new post-fence
    /// object proof (the blocked incarnation retires and its image
    /// taint lifts, counted), plus the adapter-tracked era.
    /// Re-attestation after a fault-void returns the live key; a
    /// tainted image or a full key table refuses. A second live key
    /// for an image whose key already converted refuses: sole-key
    /// attributions cannot be re-examined — unless every live
    /// registered sibling's conversion is entirely fenced by a
    /// global void, in which case the new key re-enters Joint past
    /// the void (counted). Scoped fences never exempt. Birth and
    /// closure are verified on top of this binding by
    /// [`BootstrapReceipt::attest`].
    pub(crate) fn bind_admitted_key(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainProof, AttestationRefusal> {
        self.probe_admitted_key(admitted)?;
        let (_, image, _, _) = admitted.journal_binding();
        // The probe passed through any fenced quarantine: drop it
        // (counted, idempotent) so later strict reads see clean proof.
        self.lift_fenced_image_taint((image.task_cookie, image.exec_id));
        let key = self.resolve_binding_key(admitted);
        // Quarantine-end: new object proof retires the blocked
        // incarnation (when still live-flagged) and lifts its image
        // taint, so the fresh incarnation below binds clean proof.
        // The old proof keeps refusing and the voided window stays
        // fenced. Counts when quarantine mattered: the death rule
        // alone would refuse, or it could not reach past the image
        // taint. Decided before the lift clears the block.
        let quarantined = self.quarantine_end_applies(admitted);
        let quarantine_mint = quarantined.is_some_and(|last| {
            key.incarnation == last.incarnation.saturating_add(1) && !self.keys.contains_key(&key)
        });
        let quarantine_matters = quarantine_mint
            && quarantined.is_some_and(|last| {
                let dead_alone = self
                    .keys
                    .get(&last)
                    .is_some_and(|state| state.refused || state.tainted || state.era_ended)
                    && self.incarnation_mint_eligible(last);
                !dead_alone || self.image_taint_blocks((key.cookie, key.exec), *self.voided_through)
            });
        if quarantine_mint
            && let Some(last) = quarantined
            && self
                .keys
                .get(&last)
                .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
        {
            self.keys
                .edit()
                .get_mut(&last)
                .expect("quarantined key")
                .era_ended = true;
            self.note_ended_mark(last);
        }
        if quarantine_mint {
            self.lift_quarantine_ended_taint((key.cookie, key.exec));
        }
        // Re-entry mints count once: a fresh incarnation of a dead
        // fenced binding, or a fresh binding beside void-fenced live
        // registered siblings (the probe already refused unfenced
        // ones).
        let fresh = !self.keys.contains_key(&key);
        let minted_incarnation = fresh && key.incarnation > 0;
        let fenced_siblings = fresh
            && !minted_incarnation
            && self
                .image_keys
                .get(&(key.cookie, key.exec))
                .is_some_and(|siblings| {
                    siblings.iter().any(|sibling| {
                        *sibling != key
                            && self.key_is_live(*sibling)
                            && self.keys.get(sibling).is_some_and(|state| {
                                state.model_registered
                                    && state.void_fence > 0
                                    && state.void_fence >= state.sealed_through
                            })
                    })
                });
        if let std::collections::btree_map::Entry::Vacant(vacant) = self.keys.edit().entry(key) {
            if minted_incarnation {
                self.reentry_incarnations = self.reentry_incarnations.saturating_add(1);
                if quarantine_matters {
                    self.reentry_quarantine_ends = self.reentry_quarantine_ends.saturating_add(1);
                }
            } else if fenced_siblings {
                self.reentry_sibling_binds = self.reentry_sibling_binds.saturating_add(1);
            }
            // Newborn keys start unfenced: the death rule mints only
            // past a real void fence (one mint per void era per
            // binding — the brake that stops doom/mint cycles), and
            // quarantine-end scopes itself on the global fence plus
            // current post-fence proof instead.
            vacant.insert(JournalDomainState::default());
            self.image_keys
                .edit()
                .entry((key.cookie, key.exec))
                .or_default()
                .push(key);
            let latest = self
                .binding_latest
                .entry(JournalDomainKey {
                    incarnation: 0,
                    ..key
                })
                .or_insert(key);
            if key.incarnation >= latest.incarnation {
                *latest = key;
            }
        }
        let era = self.keys[&key].era;
        Ok(JournalDomainProof { key, era })
    }

    /// Whether one claim proof names a dead predecessor of its binding
    /// while a strictly later incarnation of the same binding is live:
    /// the call executed before the binding's quarantine-end proof
    /// later in the same stream, so it is the predecessor's, never the
    /// successor's. Stream order alone decides; nothing back-dates.
    /// Only a binding's latest incarnation can be live, so a strictly
    /// later live incarnation also means the claim's own key is dead.
    pub(crate) fn predecessor_claimed(&self, proof: &JournalDomainProof) -> bool {
        let base = JournalDomainKey {
            incarnation: 0,
            ..proof.key
        };
        self.binding_incarnations(base)
            .0
            .is_some_and(|live| live.incarnation > proof.key.incarnation)
    }

    /// Whether an image taint removed this admission's retained original
    /// after its claim scan: the taint blocks the image and no retained
    /// original still names the admission. Staging then reduces it as
    /// plain S1 under the cause the claim step gives a stashed admission
    /// whose original a taint removed ([`PlainS1Cause::Unretained`]),
    /// instead of refusing the whole quantum.
    pub(crate) fn original_removed_by_taint(&self, admitted: &AdmittedInstanceCall) -> bool {
        let (_, image, _, _) = admitted.journal_binding();
        self.image_taint_blocks((image.task_cookie, image.exec_id), *self.voided_through)
            && self.retained_admission_entry(admitted).is_none()
    }

    /// Account one predecessor-claimed original under the incarnation
    /// its claim holds: its own exact claim leaves the store and its
    /// retained original and custody release, so no successor seal
    /// waits on a call it can never attribute. The call itself reduces
    /// as plain S1 under a named counted gap (the caller retains it).
    /// Anything but a sole own claim naming this admission's retained
    /// original leaves the store unchanged and reports
    /// [`PredecessorRetireOutcome::Orphaned`]: without a predecessor
    /// relation at all the store likewise stays untouched (the release
    /// then refuses, so the caller fails the step instead of mis-filing
    /// the call under the predecessor).
    pub(crate) fn retire_predecessor_original(
        &mut self,
        admitted: &AdmittedInstanceCall,
        proof: &JournalDomainProof,
    ) -> PredecessorRetireOutcome {
        if !self.predecessor_claimed(proof) {
            return PredecessorRetireOutcome::Orphaned;
        }
        let Some(entry) = self.retained_admission_entry(admitted) else {
            // No exact original — but an open BEGIN whose END is merely
            // delayed (algorithm-level late delivery) is still retained:
            // its later terminal would meet an unclaimed entry and hold
            // the successor seal. Route it to release, like any orphan.
            if self
                .retained_admission_entry_pending_end(admitted)
                .is_some()
            {
                return PredecessorRetireOutcome::Orphaned;
            }
            return PredecessorRetireOutcome::NothingRetained;
        };
        if entry.s1only_subject.is_some()
            || !matches!(self.s1only_original_claim(entry, proof.key), Some(Some(_)))
            || !self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
        {
            return PredecessorRetireOutcome::Orphaned;
        }
        let native = admitted
            .joint_resource_origin()
            .expect("checked original")
            .invocation();
        let identity = identity_of_begin(&entry.begin);
        self.consume_claim(&identity, proof.key)
            .expect("checked sole own claim");
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(identity, RetainedMember::Open(native));
        self.ledger.release_h8open(entry.begin_ordinal);
        PredecessorRetireOutcome::Retired
    }

    /// Release one orphaned predecessor-claimed original: the exact
    /// retained original of a predecessor-claimed admission whose strict
    /// retirement refused. Takes the open entry and releases its custody
    /// exactly, so the successor's seal never waits on a call it can
    /// never attribute; the call itself reduces as plain S1 under the
    /// orphan gap (the caller retains it). Claims stay untouched: pruned
    /// claims are already gone, and ambiguous claims belong to the taint
    /// that owns them. A delayed-END entry releases the same way, plus
    /// a derived-absence note for its still-arrivable terminal; a
    /// completed END needs none (no later terminal can arrive). The
    /// proved physical return is consumed through the shared return
    /// fence. Returns false, leaving the store unchanged, unless every
    /// exactness guard holds: the predecessor relation, the exact
    /// unconverted original (END present or provably delayed), no
    /// subject mark (another admission's staging owns marked originals),
    /// matching ledger custody, a reserved return-fence namespace with
    /// an admitted return timestamp, and the disposal gates (an
    /// effect-neutral function with a return that leaves no lifecycle
    /// effect, as the unclaimable-original disposal).
    pub(crate) fn release_orphaned_predecessor_original(
        &mut self,
        admitted: &AdmittedInstanceCall,
        proof: &JournalDomainProof,
    ) -> bool {
        if !self.predecessor_claimed(proof) {
            return false;
        }
        let (entry, end_present) = match self.retained_admission_entry(admitted) {
            Some(entry) => (entry, true),
            None => match self.retained_admission_entry_pending_end(admitted) {
                Some(entry) => (entry, false),
                None => return false,
            },
        };
        if entry.s1only_subject.is_some() {
            return false;
        }
        if !self.ledger.matches_unconverted_original(
            entry.begin_ordinal,
            admitted
                .joint_resource_origin()
                .expect("checked original")
                .reservation(),
            None,
        ) {
            return false;
        }
        let fingerprint = admitted
            .journal_call_fingerprint()
            .expect("checked original");
        if entry.function != fingerprint.function || !disposes_unclaimable_original(entry.function)
        {
            return false;
        }
        if !super::state::return_leaves_no_lifecycle_effect(entry.function, admitted.s1_facts().rv)
        {
            return false;
        }
        let native = admitted
            .joint_resource_origin()
            .expect("checked original")
            .invocation();
        let identity = identity_of_begin(&entry.begin);
        // Consume the proved physical return through the shared fence
        // before taking the entry: without a reserved namespace (or
        // with no admitted return to fence with) the release refuses
        // and the store is untouched.
        let Some(return_ns) = admitted.journal_return_ns() else {
            return false;
        };
        if !Self::advance_physical_return_floor(
            &mut self.physical_return_floors,
            identity.pid_tgid,
            return_ns,
        ) {
            return false;
        }
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(identity, RetainedMember::Open(native));
        self.ledger.release_h8open(entry.begin_ordinal);
        if !end_present {
            // The delayed terminal is still arrievable: record its
            // expected absence so it disposes as fallout instead of
            // tainting or stranding a later seal.
            self.note_derived_absence(
                entry.image,
                (entry.begin.thread(), entry.begin.sequence()),
                entry.function,
            );
        }
        true
    }

    /// Preserve normal attestation semantics: bind the key, then claim this
    /// actual modeled invocation once its original raw history is ingested.
    pub(crate) fn attest_key(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainProof, AttestationRefusal> {
        let proof = self.bind_admitted_key(admitted)?;
        let key = proof.key;
        if let Some(fingerprint) = admitted.journal_call_fingerprint()
            && endpoint_class(fingerprint.function) == Some(EndpointClass::ModeledAffecting)
        {
            self.claim_fingerprint(
                key,
                AdmittedJournalClaim {
                    admission: admitted.h0_ordinal(),
                    return_ns: admitted
                        .journal_return_ns()
                        .expect("fingerprint retained its return"),
                    returned: fingerprint,
                    rv: admitted.s1_facts().rv,
                },
            )?;
        }
        let era = self.keys[&key].era;
        Ok(JournalDomainProof { key, era })
    }

    /// Read the actual physical original independently of claim disposition.
    /// No scalar position, resource ID or equal-shaped sibling substitutes.
    fn retained_admission_entry(&self, admitted: &AdmittedInstanceCall) -> Option<&OpenEntry> {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return None;
        };
        let entry = self.open.get(&resource.invocation())?;
        let end = entry.end?;
        (origin.position() == admitted.h0_ordinal()
            && entry.collected_origin == Some(origin)
            && entry.image == fingerprint.image
            && fingerprint_names_shape(
                &shape_of_entry(entry),
                &fingerprint,
                admitted.s1_facts().rv,
            )
            && end_agrees_with_begin(&entry.begin, &end.end)
            && admitted.journal_return_ns() == Some(end.end.payload_base().event.ts_ns)
            && fingerprint_matches_event(&fingerprint, &end.end.payload_base().event)
            && entry.converted_ticket.is_none()
            && entry.converted_for.is_none()
            && entry.call_key.is_none()
            && !entry.end_converted
            && entry.abandon.is_none()
            && entry.corroborated_return.is_none()
            && self
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers)))
        .then_some(entry)
    }

    /// The admission's open entry when it matches on everything except
    /// terminal completeness: BEGIN retained, END not yet ingested
    /// (algorithm-level late delivery), unconverted, unabandoned, and
    /// unclaimed. A corroborated ordinary return still counts: it makes
    /// the entry terminal-blocking rather than terminal-waiting, so it
    /// is the more urgent shape, never an excuse to ignore it. Unlike
    /// [`Self::retained_admission_entry`], the END-agreement checks are
    /// skipped (there is no END yet to agree with).
    fn retained_admission_entry_pending_end(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Option<&OpenEntry> {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return None;
        };
        let entry = self.open.get(&resource.invocation())?;
        if entry.end.is_some() {
            return None;
        }
        (origin.position() == admitted.h0_ordinal()
            && entry.collected_origin == Some(origin)
            && entry.image == fingerprint.image
            && fingerprint_names_shape(
                &shape_of_entry(entry),
                &fingerprint,
                admitted.s1_facts().rv,
            )
            && entry.converted_ticket.is_none()
            && entry.converted_for.is_none()
            && entry.call_key.is_none()
            && !entry.end_converted
            && entry.abandon.is_none()
            && self
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers)))
        .then_some(entry)
    }

    /// Whether a void recorded wiping this admission's exact retained H8
    /// original before its claim. The caller has already proved the
    /// admission does not match the current quantum and no retained
    /// original claims it; this reports only the exact wipe record. The
    /// H0 wire position stays in its own device domain: it is never
    /// compared with the journal consumption ordinal a fence records.
    /// Whether a void recorded wiping this admission's retained
    /// original: exact wipe evidence (the invocation left `open`
    /// under the latest void wipe), never mere absence, so
    /// not-yet-ingested admissions are unaffected.
    pub(crate) fn admission_voided(&self, admitted: &AdmittedInstanceCall) -> bool {
        self.claim_refusal_cause(admitted) == PlainS1Cause::Voided
    }

    /// Why an admission whose exact claim failed reduces as plain S1.
    /// The classification is exact about what it can observe:
    ///
    /// - `Voided`: the latest `void_staged` wiped this exact
    ///   invocation (recorded before the table cleared);
    /// - `Unretained`: the invocation is gone with no recorded
    ///   void wipe (image-taint pruning, claim-time ambiguity or the
    ///   stop path), so the reason stays cause-neutral;
    /// - `Unclaimable`: the invocation is still retained, or
    ///   the admission cannot name a consistent original (a replay, a
    ///   duplicate, a tainted present row, a foreign origin or a
    ///   resource origin whose producers do not match this adapter).
    ///
    /// The decision never depends on an unrelated earlier void: only
    /// the wipe record names a void, and that record is replaced at
    /// every void rather than accumulated.
    pub(crate) fn claim_refusal_cause(&self, admitted: &AdmittedInstanceCall) -> PlainS1Cause {
        let (Some(origin), Some(resource)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
        ) else {
            return PlainS1Cause::Unclaimable;
        };
        if origin.position() != admitted.h0_ordinal()
            || !self
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers))
        {
            return PlainS1Cause::Unclaimable;
        }
        if self.open.contains_key(&resource.invocation()) {
            return PlainS1Cause::Unclaimable;
        }
        if self.void_wiped.contains_key(&resource.invocation()) {
            PlainS1Cause::Voided
        } else {
            PlainS1Cause::Unretained
        }
    }

    /// Dispose one unclaimed retained original whose observed admission
    /// can never certify it (the claim step routed that call to plain S1
    /// under the cause-neutral `Unclaimable` cause). The call's lost
    /// per-key detail is counted by the caller-registry gap at its S1
    /// reduction; dropping the staged original here keeps the key's next
    /// seal from finding an unmatched entry and ending per-key tracking
    /// for the whole image. Only the exact unclaimed H8 original of an
    /// effect-neutral call, a key use or `GetAttributes` whose own
    /// observed return is `Ok`, `Partial` or a plain `Failed` is removed:
    /// other functions and handle/session/pending/ambiguous returns could
    /// later name the disposed identity (a reused handle, an unknown
    /// created key or a stale session), so they keep the named
    /// fail-closed path. The admission and the removed entry must name
    /// the same function; a disagreement refuses disposal. A claim,
    /// conversion, refusal marker, S1Only subject, mismatched collected
    /// origin or ledger mismatch also refuses disposal. A terminal that
    /// arrives after the BEGIN was disposed is recorded as an
    /// expected-absent one, so it cannot taint a stream whose original
    /// this path deliberately released.
    pub(crate) fn dispose_unclaimable_original(&mut self, admitted: &AdmittedInstanceCall) -> bool {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return false;
        };
        if !self
            .resource_producers
            .as_ref()
            .is_some_and(|producers| resource.matches_producers(producers))
        {
            return false;
        }
        let native = resource.invocation();
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        if entry.function != fingerprint.function || !disposes_unclaimable_original(entry.function)
        {
            return false;
        }
        if !super::state::return_leaves_no_lifecycle_effect(entry.function, admitted.s1_facts().rv)
        {
            return false;
        }
        let (_, image, _, _) = admitted.journal_binding();
        if entry.image != (image.task_cookie, image.exec_id)
            || entry.collected_origin != Some(origin)
        {
            return false;
        }
        if entry.converted_ticket.is_some()
            || entry.converted_for.is_some()
            || entry.end_converted
            || entry.call_key.is_some()
            || entry.s1only_subject.is_some()
            || entry.abandon.is_some()
        {
            return false;
        }
        if self.identity_claimed(&identity_of_begin(&entry.begin)) {
            return false;
        }
        if !self.ledger.matches_unconverted_original(
            entry.begin_ordinal,
            resource.reservation(),
            None,
        ) {
            return false;
        }
        let missing_terminal = entry.end.is_none();
        if missing_terminal {
            self.note_derived_absence(entry.image, native, entry.function);
        }
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Continued admission authority still requires an unclaimed original.
    /// Exact own-claim disposal below grants only a negative, never a claim.
    fn matches_retained_admission(&self, admitted: &AdmittedInstanceCall) -> bool {
        let Some(entry) = self.retained_admission_entry(admitted) else {
            return false;
        };
        !self.identity_claimed(&identity_of_begin(&entry.begin))
            && self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
    }

    /// An absent claim or exactly this original's one claim. Two same-shaped
    /// physical rows, another key, a repeated claim or another return refuses.
    fn s1only_original_claim(
        &self,
        entry: &OpenEntry,
        key: JournalDomainKey,
    ) -> Option<Option<AdmittedJournalClaim>> {
        let end = entry.end?;
        let origin = entry.collected_origin?;
        if entry.image != (key.cookie, key.exec)
            || self
                .resource_producers
                .as_ref()?
                .native_domain()
                .journal_tag()
                != key.domain_tag
        {
            return None;
        }
        let shape = shape_of_entry(entry);
        let mut originals = self
            .claims
            .get(&shape.identity)
            .into_iter()
            .flat_map(|claimants| {
                claimants
                    .iter()
                    .flat_map(|(key, claims)| claims.iter().map(move |claim| (key, claim)))
            });
        let Some((claimant, claim)) = originals.next() else {
            return Some(None);
        };
        (originals.next().is_none()
            && *claimant == key
            && claim_names_shape(&shape, claim)
            && claim.admission == origin.position()
            && claim.return_ns == end.end.payload_base().event.ts_ns)
            .then_some(Some(*claim))
    }

    /// One strict READ-ONLY validator for mint and consumption. An unused
    /// or refused bookkeeping token must leave the original unmarked so its
    /// actual registry cursor can retry it without changing custody.
    fn preflight_s1only_subject(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainKey, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        let (native, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: native.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        // Retained incarnations only: subjects mark onto the binding's
        // current key, never a hypothetical mint.
        let key = self.binding_scoped_key(base);
        let entry = self
            .retained_admission_entry(admitted)
            .ok_or(RawQuantumRefusal::Admission)?;
        if self.s1only_original_claim(entry, key).is_none()
            || !self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
        {
            return Err(RawQuantumRefusal::Admission);
        }
        if entry.s1only_subject.is_some() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        Ok(key)
    }

    /// Commit the marker only after the exact immutable cursor input has
    /// consumed its token, while the adapter is still exclusively borrowed.
    /// No image taint, model transition or membership release occurs here.
    fn retain_s1only_subject(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<(), joint_driver::RawQuantumRefusal> {
        let key = self.preflight_s1only_subject(admitted)?;
        let resource = admitted
            .joint_resource_origin()
            .expect("checked original END");
        let mut entry = self
            .open
            .get_mut(&resource.invocation())
            .expect("checked physical original");
        entry.s1only_subject = Some(key);
        self.s1only_open.insert(resource.invocation());
        Ok(())
    }

    /// Always-negative PRESENT state for one constructor-bound decoded
    /// original whose operation has completely left the resource table.
    /// Nothing here proves that ingest refused it, clears held custody, or
    /// permits a seal. The exact immutable admission/RV remains borrowed by
    /// the caller until the same registry stage-cursor original consumes it.
    fn released_tainted_s1_original(
        &self,
        admitted: &AdmittedInstanceCall,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        let (native, image, _, _) = admitted.journal_binding();
        let (Some(origin), Some(resource), Some(fingerprint), Some(return_ns)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
            admitted.journal_return_ns(),
        ) else {
            return false;
        };
        if native != producers.native_domain()
            || !resource.matches_producers(producers)
            || origin.position() != admitted.h0_ordinal()
            || fingerprint.image != (image.task_cookie, image.exec_id)
            || fingerprint.pid_tgid as u32 == 0
            || fingerprint.pid_tgid >> 32 == 0
            || fingerprint.entry_ns >= return_ns
            || return_ns != admitted.s1_facts().ts_ns
            || endpoint_class(fingerprint.function) != Some(EndpointClass::ModeledAffecting)
            || !self.is_tainted(fingerprint.image)
            || !self.ledger.original_is_released(resource.reservation())
        {
            return false;
        }
        // An invocation collision, retained/converted original, marked row,
        // refused begin or claim (even an own claim) must stay on the strict
        // retained path. In particular no per-image/global empty-ledger test
        // can replace this original's complete alias/role release above.
        // Identity, not enrichment, decides "the same invocation" here:
        // any same-identity BEGIN, refused BEGIN or claim refuses.
        let identity = fingerprint.identity();
        if self.open.contains_key(&resource.invocation())
            || self.open.values().any(|entry| {
                entry.collected_origin == Some(origin)
                    || identity_of_begin(&entry.begin) == identity
            })
            || self
                .refused
                .iter()
                .any(|entry| entry.identity() == identity)
            || self.claims.iter().any(|(claimed, claimants)| {
                claimants.iter().any(|(key, claims)| {
                    !claims.is_empty()
                        && (*claimed == identity
                            || (key.domain_tag == native.journal_tag()
                                && claims
                                    .iter()
                                    .any(|claim| claim.admission == admitted.h0_ordinal())))
                })
            })
        {
            return false;
        }
        true
    }

    /// Bind the Session drain serving one attested native domain from
    /// the Session-minted association: the grant's EVENTS-map identity
    /// (minted from the Session's retained EVENTS domain) to its native
    /// domain tag (minted from the Session's admission). No drain
    /// object is read here at all — a presented drain is only ever
    /// CHECKED against the pin at collection, so a foreign drain
    /// presented first refuses instead of becoming authority. The joint
    /// seal tick calls this once per Session from its own producers
    /// before the first collection. The domain must have attested
    /// (pins stay within the key table), and the first binding wins: a
    /// conflicting rebind refuses loudly. Repeating the same grant is
    /// idempotent.
    pub(crate) fn bind_session_drain(
        &mut self,
        grant: &SessionDrainGrant,
    ) -> Result<(), DrainBindRefusal> {
        if !self
            .keys
            .keys()
            .any(|key| key.domain_tag == grant.domain_tag)
        {
            return Err(DrainBindRefusal::DomainUnattested);
        }
        // A single adapter has one ordered EVENTS/clock namespace;
        // native domains may share that drain, never independent drains.
        if self
            .drain_pins
            .values()
            .any(|pinned| *pinned != grant.events_id)
        {
            return Err(DrainBindRefusal::DrainConflict);
        }
        match self.drain_pins.get(&grant.domain_tag) {
            Some(pinned) if *pinned == grant.events_id => Ok(()),
            Some(_) => Err(DrainBindRefusal::DrainConflict),
            None => {
                self.drain_pins.insert(grant.domain_tag, grant.events_id);
                Ok(())
            }
        }
    }

    /// Whether one key can still seal: bound, unrefused, untainted,
    /// unterminated, on an image whose taint (if any) quarantines only
    /// fenced history.
    fn key_is_live(&self, key: JournalDomainKey) -> bool {
        self.keys
            .get(&key)
            .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
            && !self.image_taint_blocks((key.cookie, key.exec), *self.voided_through)
    }

    /// Whether a converted sibling still blocks a new key for its
    /// image: its conversion extends past its void fence (actively
    /// converting), or no global void fenced it. A sibling whose
    /// conversion is entirely fenced by a global void (staged claims
    /// wiped, global cut advanced past the conversion) holds nothing
    /// left to re-examine, so a post-void rebirth binds above the
    /// fence. Scoped fences never exempt: a watchdog scoped void wipes
    /// only its slice while the global cut stays put.
    fn sibling_blocks_rebirth(&self, sibling: JournalDomainKey) -> bool {
        self.keys.get(&sibling).is_none_or(|state| {
            state.void_fence == 0
                || state.sealed_through > state.void_fence
                || state.sealed_through > *self.voided_through
        })
    }

    /// Live keys bound for one image: the attribution set a seal
    /// partitions staged calls over.
    fn live_keys_for_image(&self, image: (u64, u64)) -> Vec<JournalDomainKey> {
        #[cfg(test)]
        self.note_seal_apply_visits(self.image_keys.get(&image).map_or(0, Vec::len));
        self.image_keys
            .get(&image)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|key| self.key_is_live(*key))
            .collect()
    }

    /// Count one staged BEGIN into the retained census under its
    /// entry-invariant identity.
    fn retained_member_inc(&mut self, identity: CallIdentity, member: RetainedMember) {
        self.retained_counts
            .entry(identity)
            .or_default()
            .push(member);
    }

    fn retained_refused_inc(&mut self, refused: &RefusedBegin) {
        self.retained_member_inc(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    fn retained_refused_dec(&mut self, refused: &RefusedBegin) {
        self.retained_member_dec(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    /// Drop one staged BEGIN from the retained census: the entry left
    /// the counted set (removed or converted). Every counted entry was
    /// added exactly once, so a missing member is census drift: debug
    /// builds stop on it; release builds mark the census for a rebuild
    /// before the next claim reads it, never panicking mid-capture.
    fn retained_member_dec(&mut self, identity: CallIdentity, member: RetainedMember) {
        let removed = match self.retained_counts.get_mut(&identity) {
            Some(members) => match members.iter().position(|held| *held == member) {
                Some(at) => {
                    members.swap_remove(at);
                    if members.is_empty() {
                        self.retained_counts.remove(&identity);
                    }
                    true
                }
                None => false,
            },
            None => false,
        };
        if !removed {
            debug_assert!(removed, "retained census drift: member never counted");
            self.retained_census_drift = true;
        }
    }

    /// Rebuild the retained census from the staged entries themselves:
    /// unconverted opens plus refused begins.
    fn rebuild_retained_census(&mut self) {
        let mut rebuilt: BTreeMap<CallIdentity, Vec<RetainedMember>> = BTreeMap::new();
        for (native, entry) in &self.open {
            if entry.converted_ticket.is_none() {
                rebuilt
                    .entry(identity_of_begin(&entry.begin))
                    .or_default()
                    .push(RetainedMember::Open(*native));
            }
        }
        for refused in &self.refused {
            rebuilt
                .entry(refused.identity())
                .or_default()
                .push(RetainedMember::Refused(refused.shape()));
        }
        self.retained_counts = rebuilt;
        self.retained_census_drift = false;
    }

    /// How many retained staged BEGINs this claim names under the exact
    /// shape rules (identity, producer rewrite rules, staged END words):
    /// the same count the per-claim scan produced, evaluated only over
    /// the claim's own identity.
    fn retained_named(&mut self, identity: &CallIdentity, claim: &AdmittedJournalClaim) -> usize {
        if self.retained_census_drift {
            self.rebuild_retained_census();
        }
        self.retained_counts.get(identity).map_or(0, |members| {
            members
                .iter()
                .filter(|member| match member {
                    RetainedMember::Open(native) => self.open.get(native).is_some_and(|entry| {
                        entry.converted_ticket.is_none()
                            && claim_names_shape(&shape_of_entry(entry), claim)
                    }),
                    RetainedMember::Refused(shape) => claim_names_shape(shape, claim),
                })
                .count()
        })
    }

    /// Claim one admitted fingerprint for its key, queueing its H0
    /// admission ordinal (C2 identity). Counts stay within the
    /// staged-call bound; a full store first drops dead keys'
    /// claims, then refuses the attestation.
    fn claim_fingerprint(
        &mut self,
        key: JournalDomainKey,
        claim: AdmittedJournalClaim,
    ) -> Result<(), AttestationRefusal> {
        let fingerprint = claim.returned;
        let identity = fingerprint.identity();
        #[cfg(test)]
        let claim_trace_start = std::time::Instant::now();
        let retained = self.retained_named(&identity, &claim);
        #[cfg(test)]
        {
            // One index probe replaces the retained scan.
            self.test_claim_scan_visits += 1;
            self.test_claim_calls += 1;
        }
        if self
            .physical_return_floors
            .get(&fingerprint.pid_tgid)
            .is_some_and(|floor| fingerprint.entry_ns < *floor)
            && retained != 1
        {
            #[cfg(test)]
            self.record_claim_trace_for_test(claim_trace_start);
            return Err(AttestationRefusal::InvocationStale);
        }
        if !self
            .physical_return_floors
            .contains_key(&fingerprint.pid_tgid)
            && self.physical_return_floors.len() >= self.limits.thread_floors
        {
            #[cfg(test)]
            self.record_claim_trace_for_test(claim_trace_start);
            return Err(AttestationRefusal::ClaimsExhausted);
        }
        self.physical_return_floors
            .entry(fingerprint.pid_tgid)
            .or_default();
        if self.claim_counts >= self.limits.open_calls + self.limits.refused_begins {
            #[cfg(test)]
            {
                // Differential oracle: a skipped prune must drop nothing.
                // Gated behind the test-only switch: the re-scan is
                // O(claims) per claim, so only opted-in tests pay it.
                if !self.claims_prune_dirty && self.test_prune_oracle {
                    let doomed: usize = self
                        .claims
                        .values()
                        .flat_map(|claimants| claimants.iter())
                        .filter(|(key, _)| !self.key_is_live(**key))
                        .map(|(_, ordinals)| ordinals.len())
                        .sum();
                    debug_assert_eq!(doomed, 0, "skipped prune would drop claims");
                }
            }
            if self.claims_prune_dirty {
                self.prune_dead_claims();
            }
            if self.claim_counts >= self.limits.open_calls + self.limits.refused_begins {
                #[cfg(test)]
                self.record_claim_trace_for_test(claim_trace_start);
                return Err(AttestationRefusal::ClaimsExhausted);
            }
        }
        // Keyed by the entry-invariant identity: two admissions for one
        // physical invocation (same thread, same entry time) are an
        // ambiguity even when their returned words differ.
        self.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default()
            .push_back(claim);
        self.claim_counts += 1;
        // A claim pushed for an already-dead key is pruneable, and no
        // liveness transition announced it: flag the prune explicitly.
        if !self.key_is_live(key) {
            self.claims_prune_dirty = true;
        }
        if self.claims[&identity]
            .values()
            .map(VecDeque::len)
            .sum::<usize>()
            > 1
        {
            // No ordering can select between identical physical inputs.
            // Preserve claims unconsumed and make the ambiguity sticky,
            // including across later pruning and staging voids.
            self.taint_image(fingerprint.image, TaintCause::ClaimAmbiguity);
        }
        #[cfg(test)]
        self.record_claim_trace_for_test(claim_trace_start);
        Ok(())
    }

    /// Test-only: run the dead-claim prune directly. Production runs
    /// it under claim-store pressure; the orphan twins pose its effect
    /// deterministically instead of filling the store. The prune must
    /// be dirty (a dead-key claim was pushed), exactly as production
    /// requires before pruning.
    #[cfg(test)]
    pub(crate) fn prune_dead_claims_for_test(&mut self) {
        assert!(
            self.claims_prune_dirty,
            "the orphan pose pushes a dead-key claim before pruning"
        );
        self.prune_dead_claims();
    }

    /// Drop dead keys' claims: their seals refuse anyway, so their
    /// authority is garbage. Solely-dead-claimed staged entries keep
    /// their skip (never convert, never barrier the living).
    fn prune_dead_claims(&mut self) {
        #[cfg(test)]
        {
            self.test_prune_runs += 1;
        }
        let live: BTreeSet<JournalDomainKey> = self
            .keys
            .keys()
            .copied()
            .filter(|key| self.key_is_live(*key))
            .collect();
        self.claims.edit().retain(|_, claimants| {
            claimants.retain(|key, _| live.contains(key));
            !claimants.is_empty()
        });
        self.claim_counts = self
            .claims
            .values()
            .map(|m| m.values().map(VecDeque::len).sum::<usize>())
            .sum::<usize>();
        self.claims_prune_dirty = false;
    }

    /// Peek the exact invocation claim after whole-quantum uniqueness
    /// validation. Conversion mints its ticket from that H0 identity.
    fn peek_claim(
        &self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<AdmittedJournalClaim> {
        self.claims
            .get(identity)
            .and_then(|claimants| claimants.get(&key))
            .and_then(|ordinals| ordinals.front().copied())
    }

    /// Advance one physical namespace's return fence past a consumed
    /// proved return. The single consumption point for normal claim
    /// consumption and exact orphan release alike: a proved return
    /// that leaves the store must fence stale begins on its thread,
    /// across exec and native-ticket resets. False (fail closed, no
    /// write) when the namespace was never reserved: only callers
    /// holding proved returns call this. Takes the fence map, not the
    /// adapter, so claim consumption can advance mid-borrow.
    fn advance_physical_return_floor(
        floors: &mut BTreeMap<u64, u64>,
        pid_tgid: u64,
        return_ns: u64,
    ) -> bool {
        let Some(floor) = floors.get_mut(&pid_tgid) else {
            return false;
        };
        *floor = (*floor).max(return_ns);
        true
    }

    /// Consume one queued admission for a converted (or refused)
    /// call, returning its H0 ordinal. Every conversion holds a claim
    /// (attribution requires it, and coverage is checked before
    /// conversion), so the store always has the ordinal; refused
    /// burns discard it. Returns `None` only on invariant break
    /// (callers refuse loudly, never minting from thin air).
    fn consume_claim(
        &mut self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<AdmittedJournalClaim> {
        let mut vacated = false;
        let mut popped = None;
        if let Some(claimants) = self.claims.edit().get_mut(identity) {
            if let Some(ordinals) = claimants.get_mut(&key) {
                popped = ordinals.pop_front();
                if let Some(claim) = popped {
                    self.claim_counts -= 1;
                    assert!(
                        Self::advance_physical_return_floor(
                            &mut self.physical_return_floors,
                            identity.pid_tgid,
                            claim.return_ns
                        ),
                        "physical namespace reserved before claim consumption"
                    );
                }
                if ordinals.is_empty() {
                    claimants.remove(&key);
                }
            }
            vacated = claimants.is_empty();
        }
        if vacated {
            self.claims.edit().remove(identity);
        }
        popped
    }

    /// The stop split, purely: map one entry's evidence to its
    /// disposition. `Err` is custody/binding only (a ledger or
    /// fingerprint mismatch; an image, shape or floor binding break);
    /// every attributable entry is a counted loss, never a refusal.
    /// Table-driven unit test below pins each predicate arm.
    fn decide_stop_original(evidence: &StopOriginalEvidence) -> Result<StopOriginalOutcome, ()> {
        use StopOriginalOutcome as Outcome;
        if evidence.my_claims == 0 && evidence.claiming_keys == 0 {
            if evidence.end_present {
                return Ok(Outcome::Outside);
            }
            let clean = !evidence.owner_marked && !evidence.abandon;
            if !clean || !evidence.key_live || !evidence.image_ok || !evidence.me_bound {
                return Ok(Outcome::Outside);
            }
            // B2: only a sole-bound in-frame image counts under this
            // consumer; anything else is caller-less per-image loss.
            if evidence.bound_total == 1 && !evidence.begin_past_frontier {
                return Ok(Outcome::UnclaimedAttributed);
            }
            return Ok(Outcome::UnclaimedImage);
        }
        if evidence.my_claims == 0 {
            return Ok(Outcome::Outside);
        }
        if !evidence.image_ok {
            return Err(());
        }
        let ambiguous = evidence.my_claims != 1 || evidence.claiming_keys != 1;
        if evidence.staged.is_empty() {
            if evidence.owner_marked || evidence.abandon || !evidence.key_live {
                return Ok(Outcome::Skip);
            }
            if ambiguous {
                // Ambiguous claims never resolve here (the taint path
                // owns them): taking the shared open would steal a
                // sibling's staged entry and strand its claims, so
                // leave it for the sibling's counted loss.
                return Ok(Outcome::Skip);
            }
            return Ok(Outcome::Stale);
        }
        if ambiguous {
            // Ambiguity loses counted, but per-claim custody still
            // refuses: a known ledger or fingerprint break stays loud.
            for staged in &evidence.staged {
                if !staged.shape_ok || !staged.ledger_ok || !staged.fingerprint_ok {
                    return Err(());
                }
            }
            if evidence.end_present && !evidence.floors_ok {
                return Err(());
            }
            return Ok(Outcome::Loss {
                admissions: evidence
                    .staged
                    .iter()
                    .map(|staged| staged.admission)
                    .collect(),
                ambiguous: true,
            });
        }
        let Some(staged) = evidence.staged.first() else {
            // Unreachable: sole claim, sole key, staged non-empty.
            return Err(());
        };
        if !staged.shape_ok || !staged.ledger_ok {
            return Err(());
        }
        if !evidence.end_present {
            // No END to replay with: every staged END-less entry is a
            // counted loss once its binding holds (S0 uniform loss).
            return Ok(Outcome::Loss {
                admissions: vec![staged.admission],
                ambiguous: false,
            });
        }
        if !staged.fingerprint_ok || !evidence.floors_ok {
            return Err(());
        }
        if evidence.owner_marked
            || evidence.begin_past_frontier
            || evidence.end_past_frontier
            || evidence.abandon
            || evidence.corroborated
            || !evidence.raw_present
            || !evidence.origin_ok
            || !evidence.end_agrees
            || !evidence.ts_ok
            || !evidence.bounds_ok
        {
            return Ok(Outcome::Loss {
                admissions: vec![staged.admission],
                ambiguous: false,
            });
        }
        Ok(Outcome::Complete(staged.admission))
    }

    /// Gather one open entry's stop evidence and decide it (r4 B1).
    /// Pure classification: no journal mutation.
    #[allow(clippy::too_many_arguments)]
    fn classify_stop_original(
        &self,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
        key: JournalDomainKey,
        frontier: ConsumptionOrdinal,
        staged_max: u64,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &crate::discovery::caller_registry::CallerRegistry,
    ) -> Result<StopOriginalOutcome, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        let shape = shape_of_entry(entry);
        let claimants = self.claims.get(&shape.identity);
        let my_claims = claimants
            .and_then(|claimants| claimants.get(&key))
            .map_or(0, |claims| claims.len());
        let claiming_keys = claimants.map_or(0, |claimants| {
            claimants
                .values()
                .filter(|claims| !claims.is_empty())
                .count()
        });
        let end_event = entry.end.map(|end| end.end.payload_base().event);
        let mut staged = Vec::new();
        if my_claims > 0
            && let Some(mine) = claimants.and_then(|claimants| claimants.get(&key))
        {
            for claim in mine.iter() {
                let Some(staged_resource) = registry.joint_staged_resource(target, claim.admission)
                else {
                    continue;
                };
                let shape_ok = claim_names_shape(&shape, claim);
                let ledger_ok = match entry.end {
                    Some(_) => self.ledger.matches_completed_staging(
                        entry.begin_ordinal,
                        key.domain_tag,
                        claim.admission,
                        staged_resource,
                    ),
                    // No END to stage against: the incomplete path
                    // checks no ledger (uniform counted loss).
                    None => true,
                };
                let fingerprint_ok = match &end_event {
                    Some(event) => fingerprint_matches_event(&claim.returned, event),
                    None => true,
                };
                staged.push(StopStagedAdmission {
                    admission: claim.admission,
                    shape_ok,
                    ledger_ok,
                    fingerprint_ok,
                });
            }
        }
        // Sole-claim END-derived linkage (ambiguous entries skip these:
        // already a loss; only custody still refuses).
        let sole = my_claims == 1 && claiming_keys == 1;
        let sole_claim = if sole {
            claimants
                .and_then(|claimants| claimants.get(&key))
                .and_then(|mine| mine.front())
        } else {
            None
        };
        let sole_admission = match (sole_claim, staged.first()) {
            (Some(claim), Some(first)) if first.admission == claim.admission => {
                Some(claim.admission)
            }
            _ => None,
        };
        let origin_ok = match (sole_admission, entry.collected_origin) {
            (Some(admission), Some(origin)) => origin.position() == admission,
            (Some(_), None) => true,
            _ => true,
        };
        let bounds_ok = sole_admission
            .is_none_or(|admission| admission <= staged_max && admission < audit.h0_below);
        let end_agrees = match entry.end {
            Some(end) => end_agrees_with_begin(&entry.begin, &end.end),
            None => true,
        };
        let ts_ok = match (entry.end, sole_claim, &end_event) {
            (Some(_), Some(claim), Some(event)) => event.ts_ns == claim.return_ns,
            _ => true,
        };
        let floors_ok = match entry.end {
            Some(_) => self
                .physical_return_floors
                .contains_key(&shape.identity.pid_tgid),
            None => true,
        };
        let bound = self.image_keys.get(&entry.image);
        let evidence = StopOriginalEvidence {
            my_claims,
            claiming_keys,
            staged,
            end_present: entry.end.is_some(),
            image_ok: entry.image == (key.cookie, key.exec),
            owner_marked: entry.converted_ticket.is_some()
                || entry.converted_for.is_some()
                || entry.call_key.is_some()
                || entry.end_converted
                || entry.s1only_subject.is_some(),
            abandon: entry.abandon.is_some(),
            corroborated: entry.corroborated_return.is_some(),
            raw_present: entry.raw_resource.is_some(),
            begin_past_frontier: entry.begin_ordinal > frontier.0,
            end_past_frontier: entry.end.is_some_and(|end| end.ordinal > frontier.0),
            end_agrees,
            ts_ok,
            floors_ok,
            origin_ok,
            bounds_ok,
            key_live: self.key_is_live(key),
            me_bound: bound.is_some_and(|keys| keys.contains(&key)),
            bound_total: bound.map_or(0, Vec::len),
        };
        Self::decide_stop_original(&evidence).map_err(|()| RawQuantumRefusal::DispositionMismatch)
    }

    /// Drain every claim under `key` for one identity, returning the
    /// drained admissions in pop order. Exact heads assert singleton
    /// equality; ambiguous heads drain whatever remains.
    fn drain_my_claims(&mut self, identity: &CallIdentity, key: JournalDomainKey) -> Vec<u64> {
        let mut drained = Vec::new();
        while let Some(claim) = self.consume_claim(identity, key) {
            drained.push(claim.admission);
        }
        drained
    }

    /// Read one selected physical original. Counts are useful only after
    /// every matching original has passed this exact key/START/END/H9 check.
    /// Non-stop takes only (B3): maps the stop split back onto the
    /// pre-r3 contract (verified or outside; everything else refuses),
    /// so running-path behavior is byte-identical.
    #[allow(clippy::too_many_arguments)]
    fn completed_fallback_original(
        &self,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
        key: JournalDomainKey,
        frontier: ConsumptionOrdinal,
        staged_max: u64,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &crate::discovery::caller_registry::CallerRegistry,
    ) -> Result<Option<u64>, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        match self.classify_stop_original(entry, audit, key, frontier, staged_max, target, registry)
        {
            Ok(StopOriginalOutcome::Complete(admission)) => Ok(Some(admission)),
            Ok(
                StopOriginalOutcome::Outside
                | StopOriginalOutcome::UnclaimedAttributed
                | StopOriginalOutcome::UnclaimedImage,
            ) => Ok(None),
            Ok(_) | Err(_) => Err(RawQuantumRefusal::DispositionMismatch),
        }
    }

    /// Validate the original suffix once, in bounded work, before any fallback
    /// effect or S1 replay. The same frame/cursor then commits only one exact
    /// completed H8 owner after each actual H9 disposition. No callback,
    /// exported disposal token, copied fact queue or whole-suffix retry scan.
    #[allow(clippy::too_many_arguments)]
    fn deliver_completed_fallback(
        &mut self,
        input: joint_audit::AuditedDomainInput<'_>,
        batch: &mut joint_audit::FailureBatchDelivery<'_>,
        target: &crate::discovery::caller_registry::instance_input::JointFeedTarget,
        registry: &mut crate::discovery::caller_registry::CallerRegistry,
        model: &ObjectSemantics,
        remaining: &mut usize,
    ) -> Result<crate::semantics_key_use::FailureBatchProgress, joint_driver::RawQuantumRefusal>
    {
        use crate::semantics_key_use::{FailureBatchProgress, SealFailureDisposition};
        use joint_driver::RawQuantumRefusal;
        batch.audited().validate_input(self, &input)?;
        let (audit, bootstrap, frontier) = input.into_parts();
        let proof = bootstrap.proof();
        let key = proof.key;
        let H3DispositionEvidence::Clean {
            staged_max,
            pending_floor,
        } = &audit.h3
        else {
            return Err(RawQuantumRefusal::DispositionMismatch);
        };
        // The caller routes fenced voids here despite the floor
        // (admission failures are per process and the rows carry no
        // key identity, so above-floor staged calls may reduce
        // before the pending call; per-head H8 consumption keeps the
        // pending census exact); anything else still needs clean H3.
        // `staged_max` binds the preflight below.
        if pending_floor.is_some() && batch.audited().fence().is_none() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        if !std::ptr::eq(bootstrap, target.bootstrap())
            || key.caller != target.caller().0
            || self
                .keys
                .get(&key)
                .is_none_or(|state| state.era != proof.era)
            || self
                .resource_producers
                .as_ref()
                .is_none_or(|own| own.native_domain().journal_tag() != key.domain_tag)
            || batch.audited().disposition() != SealFailureDisposition::Fallback
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        // D1/r4: only a Stopped take runs the stop-loss
        // disposal/release arms below (B3). AuthorityExhausted and
        // CoverageFailed latch mid-run, so they keep the pre-r3
        // completed-only verification: a non-stop refusal still
        // refuses, disposing nothing.
        let stop_loss = batch.audited().failure().take_failed
            == Some(crate::attach::BirthObservationRefusal::Stopped);
        if let Some(total) = batch.cursor.suffix {
            if registry.joint_staged_count(target) != total.checked_sub(batch.cursor.consumed) {
                return Err(RawQuantumRefusal::DispositionMismatch);
            }
        } else {
            loop {
                if *remaining == 0 {
                    return Ok(FailureBatchProgress::Yielded);
                }
                let next = match batch.cursor.after {
                    None => self.open.first_key_value(),
                    Some(native) => self
                        .open
                        .range((
                            std::ops::Bound::Excluded(native),
                            std::ops::Bound::Unbounded,
                        ))
                        .next(),
                };
                *remaining -= 1;
                let Some((native, entry)) = next else {
                    let expected = registry
                        .joint_staged_count(target)
                        .ok_or(RawQuantumRefusal::Admission)?;
                    if batch.cursor.verified > expected {
                        // Double-accounted a staged head: custody-grade
                        // invariant, still a refusal.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    if !stop_loss && batch.cursor.verified != expected {
                        // Running path: every staged head verifies, or
                        // the delivery refuses as before.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    // At stop the difference (native-less staged heads
                    // the walk never saw) disposes counted at head
                    // consumption below instead of refusing (S0b).
                    batch.cursor.suffix = Some(expected);
                    break;
                };
                // Owned copy: stop-loss disposal below mutates the
                // open table, which ends the shared iteration borrow.
                let native_key = *native;
                if !stop_loss {
                    if self
                        .completed_fallback_original(
                            entry,
                            audit,
                            key,
                            frontier,
                            *staged_max,
                            target,
                            registry,
                        )?
                        .is_some()
                    {
                        batch.cursor.verified = batch
                            .cursor
                            .verified
                            .checked_add(1)
                            .ok_or(RawQuantumRefusal::Capacity)?;
                    }
                } else {
                    // r4 stop split: classify only (B4). Recording into
                    // the cursor is delivery-local; every journal
                    // mutation waits for the apply phase after the
                    // suffix is set, so a later refusal changes nothing.
                    let identity = identity_of_begin(&entry.begin);
                    match self.classify_stop_original(
                        entry,
                        audit,
                        key,
                        frontier,
                        *staged_max,
                        target,
                        registry,
                    )? {
                        StopOriginalOutcome::Complete(_) => {
                            batch.cursor.verified = batch
                                .cursor
                                .verified
                                .checked_add(1)
                                .ok_or(RawQuantumRefusal::Capacity)?;
                        }
                        StopOriginalOutcome::Loss {
                            admissions,
                            ambiguous,
                        } => {
                            for admission in admissions {
                                // Staged heads carry no native without
                                // an END (and skipped-owner heads need
                                // their identity even if the entry
                                // vanishes), so head consumption reads
                                // them back from here.
                                let old = batch.cursor.stop_loss.insert(
                                    admission,
                                    StopLossHead {
                                        native: native_key,
                                        identity,
                                        ambiguous,
                                    },
                                );
                                debug_assert!(
                                    old.is_none(),
                                    "one recorded head per staged admission"
                                );
                                batch.cursor.verified = batch
                                    .cursor
                                    .verified
                                    .checked_add(1)
                                    .ok_or(RawQuantumRefusal::Capacity)?;
                            }
                        }
                        StopOriginalOutcome::Stale => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Stale,
                            });
                        }
                        StopOriginalOutcome::UnclaimedAttributed => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Attributed,
                            });
                        }
                        StopOriginalOutcome::UnclaimedImage => {
                            batch.cursor.stop_loss_plan.push(PlannedStopRelease {
                                native: native_key,
                                identity,
                                kind: PlannedStopReleaseKind::Unattributed,
                            });
                        }
                        StopOriginalOutcome::Outside | StopOriginalOutcome::Skip => {}
                    }
                }
                batch.cursor.after = Some(native_key);
            }
        }
        // B4 apply phase: validation passed (the suffix is set), so run
        // the planned releases. `mem::take` runs them once across
        // slices. Counting happens only when `take_open` succeeds, so a
        // sibling delivery that applied first keeps every count
        // exactly-once.
        if stop_loss {
            let plan = std::mem::take(&mut batch.cursor.stop_loss_plan);
            for release in plan {
                match release.kind {
                    PlannedStopReleaseKind::Stale => {
                        if let Some(entry) = self.take_open(release.native) {
                            let identity = identity_of_begin(&entry.begin);
                            self.retained_member_dec(
                                identity,
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            self.drain_my_claims(&identity, key);
                        } else {
                            // An ambiguous sibling consumed the shared
                            // open first: my stale claim still releases.
                            self.drain_my_claims(&release.identity, key);
                        }
                    }
                    PlannedStopReleaseKind::Attributed => {
                        if let Some(entry) = self.take_open(release.native) {
                            self.retained_member_dec(
                                identity_of_begin(&entry.begin),
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            batch.note_head_disposed();
                            registry.note_history_disposed(target);
                        }
                    }
                    PlannedStopReleaseKind::Unattributed => {
                        if let Some(entry) = self.take_open(release.native) {
                            self.retained_member_dec(
                                identity_of_begin(&entry.begin),
                                RetainedMember::Open(release.native),
                            );
                            self.ledger.release_h8open(entry.begin_ordinal);
                            batch.note_unattributed_stop_loss();
                        }
                    }
                }
            }
        }
        let before = registry
            .joint_staged_count(target)
            .ok_or(RawQuantumRefusal::Admission)?;
        let head = registry.joint_staged_head_original(target);
        // (native, admission, mode, identity): what the shared tail's
        // pop consumed. Exact heads assert their single claim's
        // admission; tolerant heads (ambiguous or native-less
        // difference) drain whatever remains.
        let original: Option<(
            Option<JournalNativeKey>,
            u64,
            HeadConsumeMode,
            Option<CallIdentity>,
        )> = match head {
            Some((admission, Some(native))) => {
                let recorded = if stop_loss {
                    batch.cursor.stop_loss_take(admission)
                } else {
                    None
                };
                if let Some(recorded) = recorded {
                    batch.cursor.stop_loss_dispose = true;
                    Some((
                        Some(recorded.native),
                        admission,
                        if recorded.ambiguous {
                            HeadConsumeMode::Tolerant
                        } else {
                            HeadConsumeMode::Exact
                        },
                        Some(recorded.identity),
                    ))
                } else if !stop_loss {
                    // Running path: the walk verified this head
                    // complete, so re-verify exactly or refuse.
                    let entry = self
                        .open
                        .get(&native)
                        .ok_or(RawQuantumRefusal::DispositionMismatch)?;
                    if self.completed_fallback_original(
                        entry,
                        audit,
                        key,
                        frontier,
                        *staged_max,
                        target,
                        registry,
                    )? != Some(admission)
                    {
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    }
                    batch.cursor.stop_loss_dispose = false;
                    Some((Some(native), admission, HeadConsumeMode::Exact, None))
                } else {
                    // Unmapped stop head: re-classify the current entry.
                    match self.open.get(&native) {
                        None => {
                            // Its open vanished before the walk (dropped
                            // pre-seal): dispose the counted difference.
                            batch.cursor.stop_loss_dispose = true;
                            Some((None, admission, HeadConsumeMode::Tolerant, None))
                        }
                        Some(entry) => {
                            let identity = identity_of_begin(&entry.begin);
                            match self.classify_stop_original(
                                entry,
                                audit,
                                key,
                                frontier,
                                *staged_max,
                                target,
                                registry,
                            )? {
                                StopOriginalOutcome::Complete(found) if found == admission => {
                                    batch.cursor.stop_loss_dispose = false;
                                    Some((
                                        Some(native),
                                        admission,
                                        HeadConsumeMode::Exact,
                                        Some(identity),
                                    ))
                                }
                                StopOriginalOutcome::Loss { .. } => {
                                    batch.cursor.stop_loss_dispose = true;
                                    Some((
                                        Some(native),
                                        admission,
                                        HeadConsumeMode::Tolerant,
                                        Some(identity),
                                    ))
                                }
                                _ => return Err(RawQuantumRefusal::DispositionMismatch),
                            }
                        }
                    }
                }
            }
            Some((admission, None)) => {
                if !stop_loss {
                    return Err(RawQuantumRefusal::DispositionMismatch);
                }
                if let Some(recorded) = batch.cursor.stop_loss_take(admission) {
                    batch.cursor.stop_loss_dispose = true;
                    Some((
                        Some(recorded.native),
                        admission,
                        if recorded.ambiguous {
                            HeadConsumeMode::Tolerant
                        } else {
                            HeadConsumeMode::Exact
                        },
                        Some(recorded.identity),
                    ))
                } else {
                    // Native-less difference head: dispose counted.
                    batch.cursor.stop_loss_dispose = true;
                    Some((None, admission, HeadConsumeMode::Tolerant, None))
                }
            }
            None if before == 0 => {
                batch.cursor.stop_loss_dispose = false;
                None
            }
            // Unreachable: before > 0 means the staged queue is
            // non-empty, so a head exists.
            None => return Err(RawQuantumRefusal::DispositionMismatch),
        };
        let outcome =
            registry.deliver_joint_failure(target.id(), batch, model, &mut self.ledger, remaining);
        let after = registry
            .joint_staged_count(target)
            .ok_or(RawQuantumRefusal::Admission)?;
        if after != before {
            assert_eq!(
                before.checked_sub(1),
                Some(after),
                "one bounded original disposition"
            );
            let (native, admission, mode, identity) =
                original.expect("preflight exact consumed head");
            match native {
                Some(native) => {
                    if let Some(entry) = self.take_open(native) {
                        let found = identity_of_begin(&entry.begin);
                        self.retained_member_dec(found, RetainedMember::Open(native));
                        self.ledger.release_h8open(entry.begin_ordinal);
                        let drained = self.drain_my_claims(&found, key);
                        if mode == HeadConsumeMode::Exact {
                            assert_eq!(drained, vec![admission], "exact original claim");
                        }
                    } else if mode == HeadConsumeMode::Exact {
                        // Exact entries are stable across slices (no
                        // other delivery can take their native), so a
                        // vanishing one is a custody-grade invariant.
                        return Err(RawQuantumRefusal::DispositionMismatch);
                    } else {
                        self.drain_my_claims(
                            &identity.expect("tolerant heads store identity"),
                            key,
                        );
                    }
                }
                None => {
                    // Native-less difference head: nothing retained.
                }
            }
            batch.cursor.consumed += 1;
        }
        Ok(outcome)
    }

    /// Attribute one staged fingerprint under a sealing key. Every
    /// staged call converts only under its key's admission claim —
    /// including under a sole live key, which does not prove a sole
    /// provider instance. A sole live claim converts here, a sibling's
    /// claim (or solely dead claims) skips, and no claim — or a live
    /// collision — waits.
    fn attribute_call(
        &self,
        key: JournalDomainKey,
        shape: &StagedShape,
        live: &[JournalDomainKey],
    ) -> CallAttribution {
        self.attribute_call_by(key, shape, |claimant| live.contains(claimant))
    }

    /// [`Self::attribute_call`] with the liveness test supplied (an
    /// indexed lookup in a frozen sorted live set, for the doom cursor).
    fn attribute_call_by(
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
    fn claimants_naming(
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
    fn identity_claimed(&self, identity: &CallIdentity) -> bool {
        self.claims
            .get(identity)
            .is_some_and(|claimants| claimants.values().any(|claims| !claims.is_empty()))
    }

    /// The plan's seal entry: audit (with a seal-time native fault
    /// re-read), re-verify the birth with fresh Session evidence,
    /// derive the model's fence, then convert staged history at or below
    /// the frontier, then settle. Validation precedes every model
    /// mutation; a model surprise fails closed with the key tainted.
    /// Staged inputs below a refused-but-recoverable seal are kept for
    /// a later seal; fault, malformed and H3 loss fence the void
    /// explicitly and drop staged proof.
    #[cfg(test)]
    pub(crate) fn seal(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
    ) -> Result<SealSuccess, SealFailure> {
        let requested = self.retained_failure_domain(bootstrap);
        self.seal_inner(model, audit, bootstrap, frontier, births, fault)
            .map_err(|mut failure| {
                if matches!(failure.scope, SealFailureScope::Unqualified)
                    && failure.gap != JournalGap::DrainMismatch
                    && let Some(domain) = requested
                {
                    failure.scope = SealFailureScope::Domain(domain);
                }
                failure
            })
    }

    fn check_collection_owner(&self, audit: &JournalAuditReceipt) -> Result<(), SealFailure> {
        // A foreign/unbound EVENTS stream proves no loss of this adapter.
        // Check before global audit mutation, independently of the requested
        // bootstrap; an actual owned audit can still void owned domains when
        // that requested bootstrap is missing or otherwise invalid.
        if audit
            .drain_domain
            .is_some_and(|drained| !self.drain_pins.values().any(|pinned| *pinned == drained))
        {
            return Err(self.failure(JournalGap::DrainMismatch));
        }
        if self.stopped {
            return Err(self.global_failure(JournalGap::Stopped));
        }
        if self.invalidated {
            return Err(self.global_failure(JournalGap::AdapterInvalidated));
        }
        Ok(())
    }

    /// Adjudicate one owned collection even when no domain is eligible to
    /// seal. Preserve the original affected scope/effects before voiding.
    pub(super) fn audit_collected(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        fault: &impl FaultEpoch,
    ) -> Result<(), SealFailure> {
        self.check_collection_owner(audit)?;
        let seal_epoch = fault.fault_epoch();
        if let Err(gap) = audit.check(
            self.last_fault,
            self.h3_voided_below,
            self.closure_generation,
            &seal_epoch,
        ) {
            // An absorbed post-collection fault returns Ok with the
            // baseline already pinned; only real voids propagate. The
            // pin below must not overwrite an absorb's re-baseline.
            self.reject_audit(model, audit, gap, seal_epoch)?;
            return Ok(());
        }
        // The audit passed: pin the cumulative baseline. Past the first
        // seal this is a no-op (the chain rule already equated them).
        self.last_fault = Some(audit.fault_after);
        Ok(())
    }

    fn reject_audit(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        mut gap: JournalGap,
        seal_epoch: Result<u64, FaultReadError>,
    ) -> Result<(), SealFailure> {
        // Post-collection absorb fast path (no scope scan, no void): a
        // FaultChanged is either a forward observation (clean bracket,
        // sane cell, no independent loss) that absorbs, or a fatal result
        // that voids/stops/refuses with its own (possibly overridden) gap.
        // Seal reliability and every independent gate deny the absorb and
        // report their own named gap instead of Ok.
        if gap == JournalGap::FaultChanged {
            if let Some(reliability) = JournalAuditReceipt::seal_reliability_gap(&seal_epoch) {
                // Broken reader shadows nothing: stop/void with its own gap.
                gap = reliability;
            } else if audit.fault_error.is_none()
                && audit.fault_before == audit.fault_after
                && let Ok(epoch) = seal_epoch
                && epoch >= audit.fault_after
                && self.last_fault.is_none_or(|last| epoch >= last)
            {
                if let Some(other) =
                    audit.independent_gap(self.h3_voided_below, self.closure_generation)
                {
                    // Independent loss/pending/exhaustion/closure denies
                    // the absorb: refuse with its named disposition below.
                    if other == JournalGap::H3Pending {
                        // A verified forward bracket rides fenceless
                        // pending: carry the audited close into the pin
                        // so the exact continuation (pin == fault_after,
                        // live H0 owner, floor) can qualify. No absorb
                        // counts, no proof conversion, no fence. A stale
                        // bracket behind the pin keeps its FaultChanged
                        // void below (never regress, never hide a broken
                        // reader as pending).
                        if self.last_fault.is_none_or(|last| audit.fault_after >= last) {
                            gap = other;
                            if self.last_fault.is_none_or(|last| audit.fault_after > last) {
                                self.last_fault = Some(audit.fault_after);
                            }
                        }
                    } else {
                        gap = other;
                    }
                } else {
                    // Post-collection fault: the move landed outside
                    // every collected interval (between collections or
                    // after the drain closed), so the bracket proves
                    // this quantum and the seal absorbs the move
                    // instead of voiding it. Every BPF fault arm
                    // discards its call's terminal rather than emitting
                    // a faulted journal record, so no hidden record
                    // rides the quantum: dangling begins hold
                    // per-call, refused joins abandon per-incarnation,
                    // and H0 invalidates its own era. The first
                    // observation of the era trips the absence chain
                    // and pins the baseline; repeats absorb silently.
                    // Absorbs count no void bucket (the quantum sealed,
                    // nothing voided) but count their own diagnostic
                    // bucket by site, like the void split below: absorbed
                    // faults stay counted and named. An in-bracket move,
                    // a regressed cell, a broken reader, or any
                    // independent loss still refuses below.
                    //
                    // An absorb counts a DISTINCT fault move once: a seal
                    // iteration that re-observes, through a pinned audit,
                    // a moved cell equal to the already-absorbed
                    // baseline absorbs again but counts nothing —
                    // neither reread nor chain. Retried seals must not
                    // inflate the count with the metering budget.
                    let already_absorbed = self.last_fault.is_some_and(|last| last == epoch);
                    if !already_absorbed {
                        if audit.fault_before != audit.fault_after
                            || self
                                .last_fault
                                .is_some_and(|last| audit.fault_before != last)
                        {
                            self.audit_fault_absorbed_chain =
                                self.audit_fault_absorbed_chain.saturating_add(1);
                        } else {
                            self.audit_fault_absorbed_reread =
                                self.audit_fault_absorbed_reread.saturating_add(1);
                        }
                    }
                    let was_audit_failure = self.last_audit_failure;
                    self.last_audit_failure = Some(self.consumed_through);
                    let freshest = audit.fault_after.max(epoch);
                    if self.last_fault.is_none_or(|last| freshest > last) {
                        self.last_fault = Some(freshest);
                    } else {
                        self.last_audit_failure = was_audit_failure;
                    }
                    return Ok(());
                }
            }
            // Non-absorbable (within-bracket move, regressed cell) or
            // overridden (reliability/independent): fall through with gap.
        }
        // Any audit failure breaks absence-appearance chains: the clean
        // coverage the witness requires is gone from this ordinal on,
        // even when the failure keeps staged inputs. Voids fence the
        // loss explicitly before dropping staged truth, so later proof
        // resumes above a fenced interval instead of silently skipping
        // it; the fencing effects are reported with the refusal.
        // Every O(1) refusal (stop, counters, cuts, the fence)
        // publishes here; the per-row work (preserve, fence, refuse,
        // wipe, the all-key scope) is one deferred rejection the
        // frame drives through its budget and fills into this
        // failure before delivering it.
        let deferred = !matches!(gap, JournalGap::H3Pending | JournalGap::ClosureStale);
        let scope = if deferred {
            SealFailure::deferred_scope()
        } else {
            SealFailureScope::Unqualified
        };
        self.last_audit_failure = Some(self.consumed_through);
        let effects = ObjectEffects::default();
        let mut h3_voided = None;
        let mut fence = None;
        let mut mode = RecoveryMode::ScopeOnly;
        match gap {
            JournalGap::FaultSaturated => {
                self.stopped = true;
            }
            JournalGap::H3Exhausted => {
                // The H0 allocator is dead: no future history can
                // certify, so the adapter stops (invalidating tracked
                // keys) instead of waiting forever.
                self.stopped = true;
                mode = RecoveryMode::Stop;
            }
            JournalGap::FaultChanged
            | JournalGap::FaultUnreadable
            | JournalGap::Malformed
            | JournalGap::CounterUnprovable
            | JournalGap::ResourceUnavailable
            | JournalGap::Discarded
            | JournalGap::H3Loss => {
                // Irreversible refusals first: the deferred void
                // preserves staged unbounded abandonments as permanent
                // refusals BEFORE staged custody is dropped, so a void
                // can never erase them into a recoverable fence; then
                // it fences every key and wipes staged custody. An H3
                // loss also records one OutcomeLost per unregistered
                // pending key as the fence visits it (those keys never
                // sealed, so the fence records no model gap for them):
                // the loss degrades per key with a named gap instead
                // of voiding the whole view silently. Registered keys
                // (including cleared-pin reseeds, which read pending)
                // count through the fence; each affected domain counts
                // exactly once. The global fence and wipe still hold.
                mode = RecoveryMode::AuditVoid {
                    count_unregistered: gap == JournalGap::H3Loss,
                };
                // Keyrows B1: the failure records the void's fence, so
                // the feed it closes refuses below-fence receipts.
                fence = Some(self.consumed_through);
                // Diagnostic-only (Task 0): the audit above voided the
                // seal. The refusal below is unchanged.
                self.void_audit = self.void_audit.saturating_add(1);
                // Diagnostic-only (scope round): the audit-void split by
                // sub-cause. The FaultChanged site (chain check vs
                // seal-time re-read) is reconstructed from the audit plus
                // the pinned baseline BEFORE the re-baseline below
                // overwrites it: a move the collection audit itself saw
                // (within one collection or between two) is chain, a move
                // only the seal-time cell saw is reread.
                match gap {
                    JournalGap::FaultChanged => {
                        if audit.fault_before != audit.fault_after
                            || self
                                .last_fault
                                .is_some_and(|last| audit.fault_before != last)
                        {
                            self.audit_fault_changed_chain =
                                self.audit_fault_changed_chain.saturating_add(1);
                        } else {
                            self.audit_fault_changed_reread =
                                self.audit_fault_changed_reread.saturating_add(1);
                        }
                    }
                    JournalGap::H3Loss => {
                        self.audit_h3_loss = self.audit_h3_loss.saturating_add(1);
                    }
                    JournalGap::Discarded => {
                        self.audit_discarded = self.audit_discarded.saturating_add(1);
                    }
                    JournalGap::Malformed => {
                        self.audit_malformed = self.audit_malformed.saturating_add(1);
                    }
                    JournalGap::CounterUnprovable => {
                        self.audit_counter_unprovable =
                            self.audit_counter_unprovable.saturating_add(1);
                    }
                    JournalGap::FaultUnreadable => {
                        self.audit_fault_unreadable = self.audit_fault_unreadable.saturating_add(1);
                    }
                    JournalGap::ResourceUnavailable => {
                        self.audit_resource_unavailable =
                            self.audit_resource_unavailable.saturating_add(1);
                    }
                    _ => {}
                }
                // The voided consumption interval binds future keys too:
                // births naming a cut below it refuse even when their key
                // did not exist at the void.
                let fenced = (*self.voided_through).max(self.consumed_through);
                *self.voided_through.edit() = fenced;
                if gap == JournalGap::H3Loss {
                    // Forgive the voided H0 interval: re-presented
                    // barriers at or below it wait for clean
                    // evidence instead of voiding twice. The void
                    // report acknowledges the consumed barrier to
                    // the finalizer through the joint tick.
                    self.h3_voided_below = self.h3_voided_below.max(audit.h0_below);
                    h3_voided = Some(self.h3_voided_below);
                }
                if gap == JournalGap::FaultChanged {
                    // Re-baseline the cumulative chain on the
                    // freshest observed epoch: the audited close, the
                    // seal-time re-read, or the already-pinned baseline,
                    // whichever is newest. Never regress: a broken reader
                    // reporting an older epoch must not overwrite a newer
                    // pinned baseline (7→8→7 keeps 8).
                    let freshest = audit
                        .fault_after
                        .max(seal_epoch.unwrap_or(audit.fault_after))
                        .max(self.last_fault.unwrap_or(0));
                    self.last_fault = Some(freshest);
                }
            }
            JournalGap::H3Pending | JournalGap::ClosureStale => {}
            _ => {}
        }
        let mut failure = SealFailure {
            take_failed: None,
            gap,
            effects,
            h3_voided,
            scope,
            fence,
        };
        if deferred {
            let ticket = self.issue_rejection(mode, true, None);
            self.settle_inline(model, ticket, &mut failure);
        }
        Err(failure)
    }

    /// Shared seal entry guard for both seal wrappers: the collection
    /// owner check and the consumed-frontier check, with their stage
    /// notes. The notes are diagnostic-only; the refusals below are
    /// unchanged. The wrappers keep their distinct audit and fault
    /// handling after this guard.
    fn check_seal_entry(
        &mut self,
        audit: &JournalAuditReceipt,
        frontier: u64,
    ) -> Result<(), SealFailure> {
        if let Err(failure) = self.check_collection_owner(audit) {
            match failure.gap {
                JournalGap::DrainMismatch => {
                    self.note_seal_stage(SealStageGate::DrainMismatch);
                }
                JournalGap::Stopped => {
                    self.note_seal_stage(SealStageGate::Stopped);
                }
                JournalGap::AdapterInvalidated => {
                    self.note_seal_stage(SealStageGate::AdapterInvalidated);
                }
                _ => {}
            }
            return Err(failure);
        }
        if frontier > self.consumed_through {
            self.note_seal_stage(SealStageGate::FrontierRegression);
            return Err(self.failure(JournalGap::FrontierRegression));
        }
        Ok(())
    }

    #[cfg(test)]
    fn seal_inner(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
    ) -> Result<SealSuccess, SealFailure> {
        let mark = self.rejection_mark();
        let outcome = (|| {
            let frontier = frontier.0;
            self.check_seal_entry(audit, frontier)?;
            self.audit_collected(model, audit, fault)?;
            let mut barrier = SealBarrierState::default();
            let mut budget = usize::MAX;
            let mut pools = SealPools::shared(&mut budget);
            match self.seal_domain_inner(
                model,
                audit,
                bootstrap,
                ConsumptionOrdinal(frontier),
                births,
                None,
                &mut barrier,
                &mut pools,
            ) {
                SealAttempt::Decided(outcome) => outcome,
                SealAttempt::Yielded => {
                    panic!("test-only seal with unbounded budget yielded its barrier scan")
                }
            }
        })();
        outcome.map_err(|failure| self.complete_rejection_now(model, mark, failure))
    }

    /// Per-domain conversion under the frame's already adjudicated collection.
    /// The opaque input can only be minted by that frame. A fresh fault read
    /// may add a later broad loss; it never takes or re-audits H3/counters.
    /// The barrier scan charges the pools' scan slice per examined row
    /// and resumes from `barrier` across retries; a yielded scan decides
    /// nothing and keeps `None` as this attempt's wait. The decision
    /// credit gate reads the step pool.
    #[allow(clippy::too_many_arguments)]
    fn seal_in_audit(
        &mut self,
        model: &mut ObjectSemantics,
        input: joint_audit::AuditedDomainInput<'_>,
        births: &mut impl BirthEvidenceSource,
        fault: &impl FaultEpoch,
        replay: ReplayPreparation,
        barrier: &mut SealBarrierState,
        pools: &mut SealPools,
    ) -> SealAttempt {
        let (audit, bootstrap, frontier) = input.into_parts();
        self.seal_wait.set(SealWait::None);
        self.seal_awaits_terminal.set(false);
        self.seal_unbound_in_flight.set(None);
        let requested = self.retained_failure_domain(bootstrap);
        let attempt = (|| {
            if let Err(failure) = self.check_seal_entry(audit, frontier.0) {
                return SealAttempt::Decided(Err(failure));
            }
            let reading = fault.fault_epoch();
            let gap = match reading {
                Err(FaultReadError::Saturated) => Some(JournalGap::FaultSaturated),
                Err(FaultReadError::Unreadable) => Some(JournalGap::FaultUnreadable),
                Ok(epoch) if epoch > u64::from(u32::MAX) => Some(JournalGap::FaultSaturated),
                Ok(epoch) if epoch != audit.fault_after => Some(JournalGap::FaultChanged),
                // Regression to an older bracket after the frame pinned a
                // newer baseline (7→8→7): the reader is broken (the native
                // cell never regresses), so refuse even though the reading
                // equals the audited epoch. Without this the domain would
                // convert on stale evidence.
                Ok(epoch) if self.last_fault.is_some_and(|pinned| epoch != pinned) => {
                    Some(JournalGap::FaultChanged)
                }
                Ok(_) => None,
            };
            if let Some(gap) = gap {
                // An absorbed post-collection fault returns Ok and the
                // seal below proceeds; only real voids propagate.
                if let Err(failure) = self.reject_audit(model, audit, gap, reading) {
                    return SealAttempt::Decided(Err(failure));
                }
            }
            self.seal_domain_inner(
                model,
                audit,
                bootstrap,
                frontier,
                births,
                Some(replay),
                barrier,
                pools,
            )
        })();
        match attempt {
            SealAttempt::Yielded => SealAttempt::Yielded,
            SealAttempt::Decided(outcome) => {
                SealAttempt::Decided(outcome.map_err(|mut failure| {
                    if matches!(failure.scope, SealFailureScope::Unqualified)
                        && failure.gap != JournalGap::DrainMismatch
                        && let Some(domain) = requested
                    {
                        failure.scope = SealFailureScope::Domain(domain);
                    }
                    failure
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_domain_inner(
        &mut self,
        model: &mut ObjectSemantics,
        audit: &JournalAuditReceipt,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        births: &mut impl BirthEvidenceSource,
        replay: Option<ReplayPreparation>,
        barrier: &mut SealBarrierState,
        pools: &mut SealPools,
    ) -> SealAttempt {
        let frontier = frontier.0;
        let key = bootstrap.proof().key;
        // A quarantine evidencing only fenced history lifts here (counted,
        // idempotent); anything else still refuses below.
        self.lift_fenced_image_taint((key.cookie, key.exec));
        let Some(state) = self.keys.get(&key) else {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        };
        if state.refused || state.tainted {
            self.note_seal_stage(SealStageGate::DomainTainted);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DomainTainted)));
        }
        if self.image_taint_blocks(
            (key.cookie, key.exec),
            state.void_fence.max(*self.voided_through),
        ) {
            self.note_seal_stage(SealStageGate::ImageTainted);
            return SealAttempt::Decided(Err(self.failure(JournalGap::ImageTainted)));
        }
        // The collection's drain must be the EVENTS-map identity the
        // Session bound to this proof's native domain: one Session's
        // history never seals under another's key. The binding comes
        // from Session authority before any collection, never from
        // presentation or a caller label. Scripted (test-only) audits
        // carry no drain and skip this binding.
        if let Some(drained) = audit.drain_domain
            && self.drain_pins.get(&key.domain_tag) != Some(&drained)
        {
            self.note_seal_stage(SealStageGate::DrainMismatch);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DrainMismatch)));
        }
        if state.era_ended {
            self.note_seal_stage(SealStageGate::DomainEnded);
            return SealAttempt::Decided(Err(self.failure(JournalGap::DomainEnded)));
        }
        let completed = state.era_completed;
        // Era discipline: the proof carries the live era, or the next era
        // once the live one ended (handled below after the ended check can
        // observe it). Anything else is a mismatched bootstrap.
        if bootstrap.proof().era != state.era {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // The receipt's own generation must be live: a birth verified
        // under a replaced endpoint set proves nothing under this one.
        if bootstrap.closure_generation() != self.closure_generation {
            self.note_seal_stage(SealStageGate::ClosureStale);
            return SealAttempt::Decided(Err(self.failure(JournalGap::ClosureStale)));
        }
        if let Some(stream) = bootstrap.grant.stream
            && !self.accepts_birth_cut(&JournalBirthCut {
                binding: stream,
                ordinal: ConsumptionOrdinal(bootstrap.birth_cut()),
            })
        {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // Pull one fresh birth observation: the seal never receives a
        // reusable evidence value. A failed take refuses (the next tick
        // takes again), exactly like moved native evidence.
        let fresh = match births.take_birth_evidence() {
            Ok(fresh) => fresh,
            Err(refusal) => {
                // Diagnostic-only (bootstrap arms): count which refusal
                // failed the take. The refusal below is unchanged.
                self.note_bootstrap_arm(SealBootstrapArm::Take(refusal));
                // A failed take reports its refusal: delivery
                // retries transient takes with staging intact (the
                // next tick takes again) instead of ending the
                // session, while permanent take facts keep the
                // prompt fallback. The gap stays bootstrap
                // mismatch; takes that stay failed degrade via the
                // watchdog park, like any stuck retry.
                let mut failure = self.failure(JournalGap::BootstrapMismatch);
                failure.take_failed = Some(refusal);
                return SealAttempt::Decided(Err(failure));
            }
        };
        // Re-verify the birth with fresh Session evidence against
        // current retained truth: moved native evidence or a chain break
        // between attestation and seal still refuses. The fence is the
        // same global-aware fence attestation used, so the two agree.
        let fenced_through = self.key_resume_fence(key);
        if let Err(refusal) = self.verify_birth(
            &bootstrap.proof(),
            bootstrap.birth(),
            bootstrap.birth_cut(),
            fenced_through,
            &fresh,
            self.closure_generation,
        ) {
            // Diagnostic-only (bootstrap arms): count which refusal failed
            // re-verification. The refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Reverify(refusal));
            // The receipt generation was checked above, so only taint
            // keeps its own gap here.
            let gap = match refusal {
                BirthRefusal::ImageTainted => JournalGap::ImageTainted,
                _ => JournalGap::BootstrapMismatch,
            };
            if gap == JournalGap::ImageTainted {
                self.note_seal_stage(SealStageGate::ImageTainted);
            }
            return SealAttempt::Decided(Err(self.failure(gap)));
        }
        // The birth cut pins per key-era at first seal: a later seal for
        // the same era must carry the same cut. Rebirth above kept staged
        // history is refused — void first.
        if let Some(pinned) = state.bootstraps.get(&bootstrap.proof().era)
            && *pinned != bootstrap.birth_cut()
        {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Pin);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        if frontier < state.sealed_through {
            self.note_seal_stage(SealStageGate::FrontierRegression);
            return SealAttempt::Decided(Err(self.failure(JournalGap::FrontierRegression)));
        }
        if bootstrap.birth_cut() > frontier {
            // Diagnostic-only (bootstrap arms): count the refusing arm. The
            // refusal below is unchanged.
            self.note_bootstrap_arm(SealBootstrapArm::Other);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        // Resumption below the void fence refuses: a fresh birth names
        // the fence it resumes at. At the fence is sound (the fenced
        // interval is explicitly lost, and conversion covers strictly
        // above the cut). The fence covers keys created after the void
        // as well as the keys the void fenced directly.
        if bootstrap.birth_cut() < fenced_through {
            // Diagnostic-only (Task 0): count the below-fence ending.
            // The refusal below is unchanged.
            self.seal_below_fence = self.seal_below_fence.saturating_add(1);
            self.note_seal_stage(SealStageGate::BelowFence);
            return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
        }
        let image = (key.cookie, key.exec);
        // One paid scan decides every staged-row gate below. The birth
        // covers all retained staged history for the key (conversion
        // proves staged begins, so a cut at or above any of them would
        // certify history the birth excludes; a sibling key's staging
        // belongs to its own birth). Unclaimed staged history barriers
        // every seal past it: an entry no bound key can account for is
        // never silently excluded. It drops only through an explicit
        // void or a recorded refusal disposal (image taint, disposed
        // raw, or refused S1-only subjects), each with its gap and
        // ledger accounting. A birth failure wins even past an early
        // barrier.
        match self.scan_seal_inputs(
            barrier,
            frontier,
            pools.scan(),
            key,
            bootstrap.birth_cut(),
            audit,
            SealScanMode::Seal,
        ) {
            BarrierCheck::Barrier => {
                let facts = &barrier.scan.as_ref().expect("a decided seal scan").facts;
                self.seal_unbound_in_flight.set(
                    facts
                        .barrier_in_flight_min
                        .filter(|_| !facts.barrier_settled),
                );
                self.note_seal_stage(SealStageGate::UnboundStaging);
                return SealAttempt::Decided(Err(self.wait(SealWait::UnboundStaging)));
            }
            BarrierCheck::BirthMismatch => {
                // Diagnostic-only (bootstrap arms): count the refusing arm.
                // The refusal below is unchanged.
                self.note_bootstrap_arm(SealBootstrapArm::Covers);
                // A straddler of the predecessor's fallback fence is kept
                // for this key's own close to count (once per key).
                let facts = barrier.scan.as_ref().map(|scan| scan.facts);
                if let Some(begin) = facts.and_then(|facts| facts.straddler_begin) {
                    self.death_marks
                        .entry(key)
                        .or_default()
                        .straddler
                        .get_or_insert(begin);
                }
                if facts.is_some_and(|facts| facts.straddlers_unscanned) {
                    self.death_marks
                        .entry(key)
                        .or_default()
                        .straddlers_unscanned = true;
                }
                return SealAttempt::Decided(Err(self.failure(JournalGap::BootstrapMismatch)));
            }
            BarrierCheck::Yielded => return SealAttempt::Yielded,
            BarrierCheck::Clear => {}
        }
        let scan = barrier.scan.as_mut().expect("a finished seal scan");
        let facts = scan.facts;
        let decision = Self::seal_decision(
            &facts,
            state,
            bootstrap.proof().era,
            bootstrap.birth_cut(),
            frontier,
            completed,
        );
        // The decided outcome's own table work (a taint drain, the doom's
        // live set, conversion and pruning) is paid row by row first,
        // resuming across polls under the same stamp.
        let owed = self.seal_decision_cost(&decision, image);
        if !self.prepay_seal_decision(scan, owed, pools.scan()) {
            return SealAttempt::Yielded;
        }
        // The scan spent from its own slice; re-bound the inline
        // allowance to what remains of the step pool so a later doom
        // or void never spends past the service budget.
        self.inline_credit = (*pools.steps()).min(SCOPED_RECOVERY_SLICE);
        if *pools.steps() == 0 {
            // The last step spent the last credit: the finished scan
            // stays cached, but applying the decision and its Future
            // settlement need a paid decision credit of their own.
            // Yield so the same frame resumes with fresh budget
            // (re-running entry, fault and birth checks) instead of
            // settling at zero.
            return SealAttempt::Yielded;
        }
        self.seal_awaits_terminal.set(facts.awaits_terminal());
        let disposable = &barrier
            .scan
            .as_ref()
            .expect("a finished seal scan")
            .disposable;
        SealAttempt::Decided(self.apply_seal_decision(
            model, decision, key, bootstrap, frontier, replay, disposable,
        ))
    }

    /// The seal's gates after a clear scan, in their fixed priority:
    /// attribution, fresh-birth history, model floors, the held pin, a
    /// completed era, abandonment dooms, return readiness, invocation
    /// claims, then conversion. O(1) over the scan's final facts.
    fn seal_decision(
        facts: &SealScanFacts,
        state: &JournalDomainState,
        era: u64,
        birth_cut: u64,
        frontier: u64,
        completed: bool,
    ) -> SealDecision {
        // With sibling keys, every staged entry for this image needs
        // its attribution: this key's entries convert, a sibling's
        // wait for their own seal, and unclaimed shapes (or live
        // collisions) hold the seal until admission authority names
        // them. A staged call no claim can ever name ends the attempt
        // named instead of holding.
        if facts.unmatched_perm || facts.unmatched_max.is_some() {
            let evidence = if facts.unmatched_perm {
                None
            } else {
                facts.unmatched_max
            };
            return SealDecision::Unmatched(evidence);
        }
        if facts.attribution_pending || !facts.claims_cover {
            return SealDecision::Wait(
                SealStageGate::AttributionPending,
                SealWait::AttributionPending,
            );
        }
        // A fresh birth (no pinned cut for this era) must ground its
        // authority in new staged history: naming the void fence with
        // an advanced frontier but no convertible begin above the cut
        // certifies nothing, so the seal waits instead of succeeding
        // vacantly.
        if !state.bootstraps.contains_key(&era) && !facts.staged_history {
            return SealDecision::Wait(
                SealStageGate::FreshBirthNoHistory,
                SealWait::FreshBirthNoHistory,
            );
        }
        // The model's bootstrap authority is derived, not supplied:
        // strictly above the birth, the last sealed frontier, the void
        // fence and every recorded or pending loss bound (this key's
        // staged bounded abandonments and refused begins with their
        // corroborating returns in the frontier). Held calls pinning
        // below those floors make the seal a continuation: it claims no
        // new bootstrap. Only floors past the frontier wait for more
        // history — a repeated seal at an unchanged frontier never
        // succeeds vacuously.
        let floors = match derive_model_floors(
            birth_cut,
            state.sealed_through,
            state.void_fence,
            state.bounded_upper,
            facts.pending_bound.as_slice(),
        ) {
            Ok(floors) => floors,
            Err(gap) => {
                debug_assert_eq!(gap, JournalGap::CutExhausted);
                return SealDecision::CutExhausted;
            }
        };
        if floors > frontier {
            return SealDecision::Wait(
                SealStageGate::FloorsPastFrontier,
                SealWait::FloorsPastFrontier,
            );
        }
        let fence = match facts.held {
            Some(pinned) if pinned < floors => None,
            _ => Some(floors),
        };
        // A completed era has nothing left to prove: with no new history
        // for this key it seals empty, like an idle key, never reaching
        // the ended model domain.
        if completed && !facts.history_through {
            return SealDecision::CompletedEra;
        }
        // Unbounded abandonment of this key's mutating calls staged at or
        // below the frontier refuses this key permanently; effect-free
        // ones with neutral returns dispose per call inside conversion.
        if facts.dooming {
            return SealDecision::Doom {
                capable: facts.doom_capable,
            };
        }
        // This key's bounded abandonments, and its refused begins, need
        // their corroborating returns within the frontier.
        if facts.abandon_unready {
            return SealDecision::Wait(
                SealStageGate::AbandonReturnPending,
                SealWait::AbandonReturnPending,
            );
        }
        if facts.refused_unready {
            return SealDecision::Wait(
                SealStageGate::RefusedReturnPending,
                SealWait::RefusedReturnPending,
            );
        }
        match facts.validation {
            Some(ClaimValidation::Ambiguous(image)) => SealDecision::Ambiguous(image),
            Some(ClaimValidation::H3Pending) => SealDecision::H3Pending,
            None => SealDecision::Convert { fence },
        }
    }

    /// Rows a decided seal's own application visits, prepaid one unit
    /// per row before it runs: an image taint's synchronous drain
    /// ([`SEAL_TAINT_PASSES`] visits per staged row), the doom's
    /// live-set build ([`SEAL_DOOM_KEY_PASSES`] visits per image key), or
    /// conversion with settlement and pruning
    /// ([`SEAL_CONVERT_OPEN_PASSES`] per open row,
    /// [`SEAL_CONVERT_REFUSED_PASSES`] per refused row, one key pass).
    /// Waits and refusals without table work owe nothing.
    fn seal_decision_cost(&self, decision: &SealDecision, image: (u64, u64)) -> usize {
        let keys = self.image_keys.get(&image).map_or(0, Vec::len);
        match decision {
            SealDecision::Unmatched(_) | SealDecision::Ambiguous(_) => self
                .open
                .len()
                .saturating_add(self.refused.len())
                .saturating_mul(SEAL_TAINT_PASSES),
            SealDecision::Doom { .. } => keys.saturating_mul(SEAL_DOOM_KEY_PASSES),
            SealDecision::Convert { .. } => self
                .open
                .len()
                .saturating_mul(SEAL_CONVERT_OPEN_PASSES)
                .saturating_add(
                    self.refused
                        .len()
                        .saturating_mul(SEAL_CONVERT_REFUSED_PASSES),
                )
                .saturating_add(keys),
            SealDecision::Wait(..)
            | SealDecision::CutExhausted
            | SealDecision::CompletedEra
            | SealDecision::H3Pending => 0,
        }
    }

    /// Apply one prepaid seal decision.
    #[allow(clippy::too_many_arguments)] // The decided outcome carries its key's bootstrap, frontier, prepaid replay storage and classified disposals.
    fn apply_seal_decision(
        &mut self,
        model: &mut ObjectSemantics,
        decision: SealDecision,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        let image = (key.cookie, key.exec);
        match decision {
            SealDecision::Unmatched(evidence) => {
                self.taint_image_at(image, TaintCause::ClaimUnmatched, evidence);
                self.note_seal_stage(SealStageGate::ClaimUnmatched);
                Err(self.failure(JournalGap::ClaimUnmatched))
            }
            SealDecision::Wait(gate, wait) => {
                self.note_seal_stage(gate);
                Err(self.wait(wait))
            }
            SealDecision::CutExhausted => {
                self.note_seal_stage(SealStageGate::CutExhausted);
                Err(self.failure(JournalGap::CutExhausted))
            }
            SealDecision::CompletedEra => self.seal_completed_era(key, bootstrap, frontier, replay),
            SealDecision::Doom { capable } => {
                self.note_seal_stage(SealStageGate::DomainTainted);
                let live = self.live_keys_for_image(image);
                Err(self.doom_key_for_abandonment(model, key, bootstrap, &live, capable))
            }
            SealDecision::Ambiguous(tainted) => {
                // Do not let pruning/void turn this ambiguity into a later
                // singleton winner. Taint preserves every claim unconsumed.
                self.taint_image(tainted, TaintCause::ClaimAmbiguity);
                self.note_seal_stage(SealStageGate::ImageTainted);
                Err(self.failure(JournalGap::ImageTainted))
            }
            SealDecision::H3Pending => {
                self.note_seal_stage(SealStageGate::H3Pending);
                Err(self.failure(JournalGap::H3Pending))
            }
            SealDecision::Convert { fence } => {
                let outcome =
                    self.seal_validated(model, key, bootstrap, frontier, fence, replay, disposable);
                if outcome.is_ok() {
                    self.note_seal_stage(SealStageGate::Success);
                }
                outcome
            }
        }
    }

    /// The empty success of a completed era: nothing settles, no
    /// bootstrap is claimed, and the frontier advances exactly as an
    /// idle key's empty seal would. The model is not consulted.
    fn seal_completed_era(
        &mut self,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        replay: Option<ReplayPreparation>,
    ) -> Result<SealSuccess, SealFailure> {
        let mut prefix = SealedObjectPrefix {
            domain: ObjectDomain::sealed(&bootstrap.proof()),
            frontier,
            birth_cut: bootstrap.birth_cut(),
            bootstrap: None,
            settled: Vec::new(),
            settled_len: 0,
            replay_steps: Vec::new(),
            replay_index: None,
            open: Vec::new(),
        };
        if let Some(replay) = replay {
            let Some((steps, index)) = replay.finish(0) else {
                self.note_seal_stage(SealStageGate::ModelRefused);
                return Err(self.failure(JournalGap::ModelRefused));
            };
            prefix.replay_steps = steps;
            prefix.replay_index = Some(index);
        }
        let state = self.keys.edit().get_mut(&key).expect("sealed key");
        state.sealed_through = frontier;
        self.note_seal_stage(SealStageGate::Success);
        Ok(SealSuccess {
            prefix,
            effects: ObjectEffects::default(),
        })
    }

    /// Preserve staged unbounded abandonments across a void: each
    /// one refuses its incarnation permanently (model invalidation
    /// reported) before staged custody is dropped. A sole live key
    /// takes its image's abandonments; with siblings, live claimants
    /// of the abandoned call's fingerprint refuse; an abandonment no
    /// live key can account for taints its image (unknown continuing
    /// effects), as does a keyless one. Either way the void fence
    /// never becomes replacement birth authority over continuing
    /// provider effects.
    fn preserve_abandonment_refusals(
        &mut self,
        model: &mut ObjectSemantics,
        fence: u64,
    ) -> ObjectEffects {
        self.preserve_abandonment_refusals_scoped(model, None, fence)
    }

    /// Preserve staged unbounded abandonments as permanent refusals,
    /// optionally scoped to the exact entries one wipe erases (`None`
    /// preserves every entry, for stream voids). Entries outside the
    /// wiped set keep their abandonments staged for their own seals;
    /// every erased abandonment (including unbound barrier members)
    /// refuses its incarnation or taints its image before the wipe.
    /// Atomic callers (seal and raw-disposal voids) run this to
    /// completion: each image's liveness basis builds once through
    /// the shared cursor-based builder, chunked by the leaf bound,
    /// instead of rescanning the per-image index per entry. `fence`
    /// is the void's upper: it evidences the taints this wipe decides
    /// and scopes the doom's taint skip (a fenced quarantine never
    /// excuses a doom).
    fn preserve_abandonment_refusals_scoped(
        &mut self,
        model: &mut ObjectSemantics,
        only_wiped: Option<&BTreeSet<JournalNativeKey>>,
        fence: u64,
    ) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let mut doomed: BTreeMap<JournalDomainKey, bool> = BTreeMap::new();
        let mut taint: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut neutral_absent: Vec<((u64, u64), JournalNativeKey, u32)> = Vec::new();
        let mut bases: BTreeMap<(u64, u64), PreservedBasis> = BTreeMap::new();
        for (key, entry) in self.open.iter() {
            if only_wiped.is_some_and(|wiped| !wiped.contains(key)) {
                continue;
            }
            let Some(staged) = entry.abandon.as_ref() else {
                continue;
            };
            if abandon_disposition(staged.abandon.reason())
                != Some(AbandonDisposition::UnboundedInvalidation)
            {
                continue;
            }
            if self.abandonment_disposes_here(entry) {
                // Effect-free abandonments carry no continuing
                // object effects: the void fence suffices, so the
                // wipe preserves no doom and taints no image for
                // them. Their late terminals stay expected-absent
                // (the wipe filter only covers unterminated calls).
                neutral_absent.push((entry.image, *key, entry.function));
                continue;
            }
            loop {
                let mut left = SCOPED_RECOVERY_SLICE;
                let mut budget = usize::MAX;
                if self.preserve_basis_step(&mut bases, entry.image, &mut left, &mut budget) {
                    break;
                }
            }
            let basis = bases.get(&entry.image).expect("completed basis");
            let (keys, tainted) = self.preserve_decision(basis, &shape_of_entry(entry));
            if tainted {
                taint.insert(entry.image);
            }
            // A doom grounded in any capable frame never mints past
            // it; only an exit-grounded doom does.
            let capable = !Self::abandon_proves_frame_dead(staged.abandon.reason());
            for key in keys {
                doomed
                    .entry(key)
                    .and_modify(|kept| *kept |= capable)
                    .or_insert(capable);
            }
        }
        for (image, key, function) in neutral_absent {
            self.note_derived_absence(image, key, function);
        }
        for image in taint {
            // Unaccounted abandonments evidence unknown continuing
            // effects: the taint never lifts, even once fenced.
            self.taint_image_at(image, TaintCause::UnclaimedInvalidation, None);
        }
        for (key, capable) in doomed {
            if self.image_taint_blocks((key.cookie, key.exec), fence) {
                continue;
            }
            let (era, registered) = self
                .keys
                .get(&key)
                .map(|state| (state.era, state.model_registered))
                .expect("doomed key");
            if registered {
                let domain = ObjectDomain::sealed(&JournalDomainProof { key, era });
                let refused = model.abandon_domain(domain, &mut self.ledger);
                effects.effects.extend(refused.effects);
            }
            let lived = self.key_is_live(key);
            self.keys.edit().get_mut(&key).expect("doomed key").refused = true;
            self.note_refused_mark(key, capable);
            self.claims_prune_dirty |= lived;
        }
        effects
    }

    /// Fence one void explicitly: every key's fence rises to the voided
    /// interval's upper cut, and every model-held domain records the
    /// interval as lost. Unregistered keys fence adapter-side only —
    /// their domains hold no model history to fence, and their future
    /// births still resume at or above the fence.
    fn fence_void(&mut self, model: &mut ObjectSemantics, upper: u64) -> ObjectEffects {
        let mut effects = ObjectEffects::default();
        let live: Vec<(JournalDomainKey, u64, bool)> = self
            .keys
            .iter()
            .map(|(key, state)| (*key, state.era, state.model_registered))
            .collect();
        for (key, era, registered) in live {
            let state = self.keys.edit().get_mut(&key).expect("fenced key");
            state.void_fence = state.void_fence.max(upper);
            if !registered {
                continue;
            }
            let domain = ObjectDomain::sealed(&JournalDomainProof { key, era });
            let lost = model.outcome_lost(
                super::LostOutcome::Voided(domain, RefCut::sealed(ConsumptionOrdinal(upper))),
                &mut self.ledger,
            );
            effects.effects.extend(lost.effects);
        }
        effects
    }

    /// Whether a seal barrier stands: unbound staging (an open or
    /// refused begin whose image was never attested) at or below the
    /// consumed frontier. Such entries barrier every seal past them.
    /// The watchdog consults this before parking: barrier-stuck
    /// consumers trip into re-arm and scoped void (which sheds the
    /// barrier) instead of parking (which would degrade them every
    /// frame while the barrier persists).
    ///
    /// Test-only synchronous scan: production (the watchdog) uses
    /// [`Self::has_seal_barrier_bounded`] and yields.
    #[cfg(test)]
    pub(crate) fn has_seal_barrier(&self) -> bool {
        self.has_unbound_staging(self.consumed_through)
    }

    /// The revisions of every seal-scan input. Equal values prove no
    /// staged row, refused begin, binding, claim, key state, taint,
    /// sighting, void fence or wipe record changed in between.
    fn seal_input_revision(&self) -> SealInputRevision {
        SealInputRevision {
            open: self.open.revision(),
            refused: self.refused.revision(),
            image_keys: self.image_keys.revision(),
            claims: self.claims.revision(),
            keys: self.keys.revision(),
            tainted_images: self.tainted_images.revision(),
            taint_evidence: self.taint_evidence.revision(),
            taint_overflow: self.taint_overflow.revision(),
            sightings: self.sightings.revision(),
            voided_through: self.voided_through.revision(),
            void_wiped: self.void_wiped.revision(),
        }
    }

    /// Whether one claimant is a live key of `image`: exactly membership
    /// in [`Self::live_keys_for_image`] as an indexed lookup. Keys are
    /// never removed and the one key insertion also lists the key under
    /// its own image, so the image's key list holds exactly the keys
    /// whose (cookie, exec) is that image.
    fn live_for_image(&self, image: (u64, u64), claimant: &JournalDomainKey) -> bool {
        (claimant.cookie, claimant.exec) == image && self.key_is_live(*claimant)
    }

    /// Test-only: count one paid seal-scan unit (row, identity or
    /// prepaid decision unit).
    #[cfg(test)]
    fn note_seal_scan_unit(&self) {
        self.seal_scan_units
            .set(self.seal_scan_units.get().saturating_add(1));
    }

    /// Test-only: count one table pass of a decided seal's application
    /// (rows it visits after its prepay), for the prepay bound.
    #[cfg(test)]
    fn note_seal_apply_visits(&self, rows: usize) {
        self.seal_apply_visits
            .set(self.seal_apply_visits.get().saturating_add(rows));
    }

    /// One bounded barrier scan: unbound staging at or below the
    /// consumed frontier, in stride slices through the budget with a
    /// resumable cursor. Yields when the budget exhausts; resumes
    /// next tick only while its barrier inputs (open, refused, image
    /// bindings, consumed frontier) are unchanged, restarting otherwise.
    pub(crate) fn has_seal_barrier_bounded(&mut self, budget: &mut usize) -> BarrierCheck {
        let frontier = self.consumed_through;
        let stamp = (
            self.open.revision(),
            self.refused.revision(),
            self.image_keys.revision(),
            frontier,
        );
        let mut scan = self
            .barrier_scan
            .take()
            .filter(|scan| scan.stamp == stamp)
            .unwrap_or(BarrierScan {
                stamp,
                open_after: None,
                refused_index: 0,
                refused_phase: false,
            });
        loop {
            if *budget == 0 {
                self.barrier_scan = Some(scan);
                return BarrierCheck::Yielded;
            }
            let allowance = SCOPED_RECOVERY_SLICE.min(*budget);
            let mut examined = 0usize;
            if !scan.refused_phase {
                let range = match scan.open_after {
                    None => self.open.range((
                        std::ops::Bound::<JournalNativeKey>::Unbounded,
                        std::ops::Bound::<JournalNativeKey>::Unbounded,
                    )),
                    Some(last) => self
                        .open
                        .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded)),
                };
                for (key, entry) in range {
                    if examined >= allowance {
                        break;
                    }
                    examined += 1;
                    scan.open_after = Some(*key);
                    if entry.converted_ticket.is_none()
                        && entry.begin_ordinal <= frontier
                        && !self.image_keys.contains_key(&entry.image)
                    {
                        *budget = budget.saturating_sub(examined);
                        self.barrier_scan = None;
                        return BarrierCheck::Barrier;
                    }
                }
                *budget = budget.saturating_sub(examined);
                if examined < allowance {
                    scan.refused_phase = true;
                    scan.refused_index = 0;
                    continue;
                }
            } else {
                while scan.refused_index < self.refused.len() && examined < allowance {
                    let refused = &self.refused[scan.refused_index];
                    scan.refused_index += 1;
                    examined += 1;
                    if refused.cut <= frontier && !self.image_keys.contains_key(&refused.image) {
                        *budget = budget.saturating_sub(examined);
                        self.barrier_scan = None;
                        return BarrierCheck::Barrier;
                    }
                }
                *budget = budget.saturating_sub(examined);
                if examined < allowance || scan.refused_index >= self.refused.len() {
                    self.barrier_scan = None;
                    return BarrierCheck::Clear;
                }
            }
        }
    }

    /// The current stamp for one production seal scan.
    fn seal_scan_stamp(
        &self,
        frontier: u64,
        key: JournalDomainKey,
        birth_cut: u64,
        mode: SealScanMode,
    ) -> SealScanStamp {
        SealScanStamp {
            inputs: self.seal_input_revision(),
            frontier,
            key,
            birth_cut,
            mode,
        }
    }

    /// One bounded production-seal scan: every staged-row predicate the
    /// seal decides on (birth coverage, barrier, attribution, terminal
    /// wait, history, loss bounds, held pin, abandonment classes,
    /// return readiness), then the per-identity claim checks, through
    /// one resumable cursor that pays one unit of `budget` per visited
    /// row or identity before reading it. A birth failure wins at once
    /// in seal mode; a barrier decides after every row (a later birth
    /// failure wins) and skips the identity phase. The scan resumes only
    /// under an identical stamp: any change to any input, the frontier,
    /// key, birth cut or mode drops every partial and completed answer
    /// and restarts. A finished scan answers retries with zero visits.
    #[allow(clippy::too_many_arguments)] // One scan carries its key's birth inputs with its frontier, slice, audit and mode.
    fn scan_seal_inputs(
        &self,
        state: &mut SealBarrierState,
        frontier: u64,
        budget: &mut usize,
        key: JournalDomainKey,
        birth_cut: u64,
        audit: &JournalAuditReceipt,
        mode: SealScanMode,
    ) -> BarrierCheck {
        let stamp = self.seal_scan_stamp(frontier, key, birth_cut, mode);
        if state.scan.as_ref().is_some_and(|scan| scan.stamp != stamp) {
            state.scan = None;
        }
        let scan = state.scan.get_or_insert_with(|| SealScan {
            stamp,
            phase: SealScanPhase::Open { after: None },
            facts: SealScanFacts::default(),
            identities: BTreeMap::new(),
            disposable: BTreeSet::new(),
            prepaid: 0,
        });
        let image = (key.cookie, key.exec);
        loop {
            match scan.phase {
                SealScanPhase::Done => {
                    return if scan.facts.birth_mismatch {
                        BarrierCheck::BirthMismatch
                    } else if scan.facts.barrier {
                        BarrierCheck::Barrier
                    } else {
                        BarrierCheck::Clear
                    };
                }
                SealScanPhase::Open { after } => {
                    let range = match after {
                        None => self.open.range((
                            std::ops::Bound::<JournalNativeKey>::Unbounded,
                            std::ops::Bound::<JournalNativeKey>::Unbounded,
                        )),
                        Some(last) => self
                            .open
                            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded)),
                    };
                    let mut finished = true;
                    for (native, entry) in range {
                        if *budget == 0 {
                            finished = false;
                            break;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        {
                            self.note_seal_scan_unit();
                            self.barrier_row_visits
                                .set(self.barrier_row_visits.get().saturating_add(1));
                        }
                        scan.phase = SealScanPhase::Open {
                            after: Some(*native),
                        };
                        self.visit_seal_open(scan, image, *native, entry, audit);
                        if scan.facts.birth_mismatch {
                            // Rows past the deciding one stay unpaid:
                            // under an inherited fence they may hold
                            // more straddlers (one peek, no visit).
                            scan.facts.straddlers_unscanned =
                                self.inherited_fallback_fence(key).is_some()
                                    && (self
                                        .open
                                        .range((
                                            std::ops::Bound::Excluded(*native),
                                            std::ops::Bound::Unbounded,
                                        ))
                                        .next()
                                        .is_some()
                                        || !self.refused.is_empty());
                            scan.phase = SealScanPhase::Done;
                            break;
                        }
                    }
                    if !finished {
                        return BarrierCheck::Yielded;
                    }
                    if !scan.facts.birth_mismatch {
                        scan.phase = SealScanPhase::Refused { index: 0 };
                    }
                }
                SealScanPhase::Refused { mut index } => {
                    while index < self.refused.len() {
                        if *budget == 0 {
                            scan.phase = SealScanPhase::Refused { index };
                            return BarrierCheck::Yielded;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        {
                            self.note_seal_scan_unit();
                            self.barrier_row_visits
                                .set(self.barrier_row_visits.get().saturating_add(1));
                        }
                        let refused = self.refused[index];
                        index += 1;
                        self.visit_seal_refused(scan, image, &refused);
                        if scan.facts.birth_mismatch {
                            // Kept when the deciding row itself left
                            // the count unknown.
                            scan.facts.straddlers_unscanned |=
                                self.inherited_fallback_fence(key).is_some()
                                    && index < self.refused.len();
                            break;
                        }
                    }
                    scan.phase = if scan.facts.birth_mismatch || scan.facts.barrier {
                        SealScanPhase::Done
                    } else {
                        SealScanPhase::Identities { after: None }
                    };
                }
                SealScanPhase::Identities { mut after } => {
                    loop {
                        let next = match after {
                            None => scan.identities.iter().next(),
                            Some(last) => scan
                                .identities
                                .range((
                                    std::ops::Bound::Excluded(last),
                                    std::ops::Bound::Unbounded,
                                ))
                                .next(),
                        };
                        let Some((identity, slot)) =
                            next.map(|(identity, slot)| (*identity, *slot))
                        else {
                            break;
                        };
                        if *budget == 0 {
                            scan.phase = SealScanPhase::Identities { after };
                            return BarrierCheck::Yielded;
                        }
                        *budget -= 1;
                        #[cfg(test)]
                        self.note_seal_scan_unit();
                        self.visit_seal_identity(&mut scan.facts, key, &identity, &slot, audit);
                        after = Some(identity);
                    }
                    scan.phase = SealScanPhase::Done;
                }
            }
        }
    }

    /// Bounded terminal-wait check for a disposed frame's selected
    /// target: the same paid scan as a seal (no birth check), resuming
    /// from `state` under an identical stamp. `None` when the budget
    /// exhausted mid-scan; a finished scan answers retries with zero
    /// visits.
    pub(super) fn awaits_future_terminal_bounded(
        &self,
        state: &mut SealBarrierState,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
        audit: &JournalAuditReceipt,
        budget: &mut usize,
    ) -> Option<bool> {
        match self.scan_seal_inputs(
            state,
            frontier.0,
            budget,
            bootstrap.proof().key,
            bootstrap.birth_cut(),
            audit,
            SealScanMode::AwaitsOnly,
        ) {
            BarrierCheck::Yielded => None,
            _ => Some(
                state
                    .scan
                    .as_ref()
                    .is_some_and(|scan| scan.facts.awaits_terminal()),
            ),
        }
    }

    /// One paid open-row visit: every seal predicate on this row, with
    /// the constant indexed lookups (claims for its identity, key
    /// liveness, image binding) that decide it.
    fn visit_seal_open(
        &self,
        scan: &mut SealScan,
        image: (u64, u64),
        native: JournalNativeKey,
        entry: &OpenEntry,
        audit: &JournalAuditReceipt,
    ) {
        let stamp = scan.stamp;
        let (key, frontier, birth_cut) = (stamp.key, stamp.frontier, stamp.birth_cut);
        let facts = &mut scan.facts;
        let unconverted = entry.converted_ticket.is_none();
        let within = entry.begin_ordinal <= frontier;
        if unconverted && within && !self.image_keys.contains_key(&entry.image) {
            facts.barrier = true;
            let terminated = entry.end.is_some_and(|end| end.ordinal <= frontier)
                || entry
                    .abandon
                    .is_some_and(|abandon| abandon.ordinal <= frontier);
            if terminated {
                facts.barrier_settled = true;
            } else {
                facts.barrier_in_flight_min = Some(
                    facts
                        .barrier_in_flight_min
                        .map_or(entry.begin_ordinal, |min| min.min(entry.begin_ordinal)),
                );
            }
        }
        let shape = shape_of_entry(entry);
        let identity = shape.identity;
        if identity.image == image {
            scan.identities.entry(identity).or_default().total += 1;
        }
        if entry.image != image {
            return;
        }
        let attribution =
            self.attribute_call_by(key, &shape, |claimant| self.live_for_image(image, claimant));
        let converts = unconverted && attribution == CallAttribution::Mine;
        let ours = converts || entry.converted_for == Some(key);
        if stamp.mode == SealScanMode::Seal && entry.begin_ordinal <= birth_cut && ours {
            facts.birth_mismatch = true;
            // A call that began at or below the predecessor's fallback
            // fence and had not returned by it (no END, ABANDON or
            // corroborated ordinary return at or below it) straddles
            // that close:
            // named apart from a plain mismatch, still never attributed.
            if let Some(fence) = self.inherited_fallback_fence(key)
                && entry.begin_ordinal <= fence
                && !entry.end.is_some_and(|end| end.ordinal <= fence)
                && !entry
                    .abandon
                    .is_some_and(|abandon| abandon.ordinal <= fence)
                && !entry.corroborated_return.is_some_and(|at| at <= fence)
            {
                facts.straddler_begin = Some(entry.begin_ordinal);
            }
            return;
        }
        if unconverted && within {
            match attribution {
                CallAttribution::Mine => {
                    let slot = scan.identities.entry(identity).or_default();
                    slot.mine += 1;
                    slot.mine_open += 1;
                    match self.contradiction_evidence(native) {
                        None => slot.evidence_perm = true,
                        Some(at) => slot.evidence_max = slot.evidence_max.max(at),
                    }
                    slot.candidate_end = entry
                        .end
                        .filter(|end| end.ordinal <= frontier)
                        .map(|end| end.end.payload_base().event);
                }
                CallAttribution::Sibling => {}
                CallAttribution::Unclaimed => {
                    let claimed = self.identity_claimed(&identity);
                    if claimed || admission_disposed_unclaimed(entry, audit) {
                        facts.note_unmatched(self.contradiction_evidence(native));
                    } else {
                        facts.attribution_pending = true;
                    }
                    if claimed
                        || entry.end.is_some()
                        || entry.abandon.is_some()
                        || entry.corroborated_return.is_some()
                    {
                        facts.terminal_blocked = true;
                    } else {
                        facts.terminal_waiting = true;
                    }
                }
            }
        }
        if converts && entry.begin_ordinal > birth_cut && within {
            facts.staged_history = true;
        }
        if within && ours {
            facts.history_through = true;
        }
        let bounded_lost = entry.abandon.is_some_and(|staged| {
            staged.ordinal <= frontier
                && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
        });
        if ours
            && within
            && bounded_lost
            && let Some(at) = entry.corroborated_return
            && at <= frontier
        {
            facts.pending_bound = Some(facts.pending_bound.map_or(at, |kept| kept.max(at)));
        }
        if ours && !(bounded_lost && entry.corroborated_return.is_some_and(|at| at <= frontier)) {
            facts.held = Some(
                facts
                    .held
                    .map_or(entry.begin_ordinal, |kept| kept.min(entry.begin_ordinal)),
            );
        }
        if ours
            && within
            && let Some(staged) = entry.abandon.as_ref().filter(|staged| {
                staged.ordinal <= frontier
                    && abandon_disposition(staged.abandon.reason())
                        == Some(AbandonDisposition::UnboundedInvalidation)
            })
        {
            if self.abandonment_disposes_here(entry) {
                scan.disposable.insert(native);
            } else {
                facts.dooming = true;
                facts.doom_capable |= !Self::abandon_proves_frame_dead(staged.abandon.reason());
            }
        }
        if ours
            && within
            && bounded_lost
            && entry.corroborated_return.is_none_or(|at| at > frontier)
        {
            facts.abandon_unready = true;
        }
    }

    /// One paid refused-begin visit: every seal predicate on this row.
    fn visit_seal_refused(&self, scan: &mut SealScan, image: (u64, u64), refused: &RefusedBegin) {
        let stamp = scan.stamp;
        let (key, frontier, birth_cut) = (stamp.key, stamp.frontier, stamp.birth_cut);
        let facts = &mut scan.facts;
        let within = refused.cut <= frontier;
        if within && !self.image_keys.contains_key(&refused.image) {
            facts.barrier = true;
            facts.barrier_settled = true;
        }
        let shape = refused.shape();
        let identity = shape.identity;
        if identity.image == image {
            scan.identities.entry(identity).or_default().total += 1;
        }
        if refused.image != image {
            return;
        }
        let attribution =
            self.attribute_call_by(key, &shape, |claimant| self.live_for_image(image, claimant));
        let converts = attribution == CallAttribution::Mine;
        if stamp.mode == SealScanMode::Seal && refused.cut <= birth_cut && converts {
            facts.birth_mismatch = true;
            // A paid refused BEGIN at or below the predecessor's
            // fallback fence is classified like an open row, with its
            // only retained terminal evidence (a corroborated ordinary
            // return; a refused row keeps no END or ABANDON): a return
            // after the fence straddles exactly, a return at or below
            // it does not, and no return leaves it unknown, so the
            // count becomes a lower bound instead of an exact zero.
            if let Some(fence) = self.inherited_fallback_fence(key)
                && refused.cut <= fence
            {
                match refused.corroborated_return {
                    Some(at) if at > fence => facts.straddler_begin = Some(refused.cut),
                    Some(_) => {}
                    None => facts.straddlers_unscanned = true,
                }
            }
            return;
        }
        if within {
            facts.terminal_blocked = true;
            match attribution {
                CallAttribution::Mine => {
                    let slot = scan.identities.entry(identity).or_default();
                    slot.mine += 1;
                    // Capacity artifacts carry no native key: a multiset
                    // collision on one evidences unknown effects.
                    slot.evidence_perm = true;
                }
                CallAttribution::Sibling => {}
                CallAttribution::Unclaimed => {
                    if self.identity_claimed(&identity) {
                        facts.note_unmatched(None);
                    } else {
                        facts.attribution_pending = true;
                    }
                }
            }
        }
        if converts && within {
            facts.history_through = true;
            if refused.cut > birth_cut {
                facts.staged_history = true;
            }
            match refused.corroborated_return {
                Some(at) if at <= frontier => {
                    facts.pending_bound = Some(facts.pending_bound.map_or(at, |kept| kept.max(at)));
                }
                _ => facts.refused_unready = true,
            }
        }
    }

    /// One paid identity visit: claim coverage for attribution and the
    /// terminal wait, and the first invocation-claim validation failure
    /// in identity order.
    fn visit_seal_identity(
        &self,
        facts: &mut SealScanFacts,
        key: JournalDomainKey,
        identity: &CallIdentity,
        slot: &IdentityFacts,
        audit: &JournalAuditReceipt,
    ) {
        let claims = self
            .claims
            .get(identity)
            .and_then(|claimants| claimants.get(&key));
        let have = claims.map_or(0, VecDeque::len);
        if slot.mine > 0 && (have as u64) < slot.mine {
            if slot.mine > 1 {
                facts.note_unmatched((!slot.evidence_perm).then_some(slot.evidence_max));
            } else {
                facts.claims_cover = false;
            }
        }
        if slot.mine_open > 0 && have < slot.mine_open {
            facts.terminal_uncovered = true;
        }
        if facts.validation.is_some() || slot.mine == 0 {
            return;
        }
        // Two staged BEGINs sharing one entry-time identity are an
        // ambiguity whatever their other words: one claim never covers
        // both.
        let Some(claim) = claims
            .filter(|_| slot.total == 1 && have == 1)
            .and_then(VecDeque::front)
        else {
            facts.validation = Some(ClaimValidation::Ambiguous(identity.image));
            return;
        };
        // Only the loss-audited ordered prefix may make this physical
        // return irreversible. Zero H0 watermarks exist solely in the
        // explicitly scripted algorithm audit factory.
        let covered = match audit.h3 {
            H3DispositionEvidence::Clean {
                staged_max,
                pending_floor,
            } => {
                staged_max >= claim.admission
                    && pending_floor.is_none_or(|floor| floor > claim.admission)
                    && (audit.h0_below == 0 || claim.admission < audit.h0_below)
            }
            _ => false,
        };
        // The END corroborates the claim's full return-time fingerprint
        // exactly; only the BEGIN side is enrichment-aware.
        let end_mismatch = slot.candidate_end.is_some_and(|end| {
            end.duration_ns == 0
                || end.ts_ns.checked_sub(end.duration_ns) != Some(identity.entry_ns)
                || end.ts_ns != claim.return_ns
                || !fingerprint_matches_event(&claim.returned, &end)
        });
        if !covered || end_mismatch {
            facts.validation = Some(ClaimValidation::H3Pending);
        }
    }

    /// Pay `owed` units of a decided seal's own table work toward its
    /// prepaid balance, one unit per row it will visit, resuming across
    /// polls. True once fully paid.
    fn prepay_seal_decision(&self, scan: &mut SealScan, owed: usize, budget: &mut usize) -> bool {
        while scan.prepaid < owed {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            scan.prepaid += 1;
            #[cfg(test)]
            self.note_seal_scan_unit();
        }
        true
    }

    /// Clear pinned bootstrap cuts for one image's keys (reseed): a
    /// void-fenced image rebirthing above its fence replaces stale
    /// below-cut evidence with its fresh birth (which would otherwise
    /// mismatch its own pinned cut and stay degraded). Stream voids
    /// already cleared (no-op there); scoped voids keep pins for the
    /// audit, so the reseed clears them here instead.
    pub(crate) fn clear_bootstraps_for_reseed(&mut self, cookie: u64, exec: u64) {
        if let Some(keys) = self.image_keys.get(&(cookie, exec)).cloned() {
            for key in keys {
                if let Some(state) = self.keys.edit().get_mut(&key) {
                    state.bootstraps.clear();
                }
                // A reseed starts a new episode: a straddler tallied
                // by the refused earlier birth belongs to that episode
                // and never reaches a later close.
                if let Some(marks) = self.death_marks.get_mut(&key) {
                    marks.straddler = None;
                    marks.straddlers_unscanned = false;
                }
            }
        }
    }

    /// Whether staged wire truth no bound key can account for sits at
    /// or below a frontier: an open begin or refused begin whose image
    /// was never attested. Such entries barrier every seal past them.
    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    fn has_unbound_staging(&self, frontier: u64) -> bool {
        self.open.values().any(|entry| {
            #[cfg(test)]
            self.barrier_row_visits
                .set(self.barrier_row_visits.get().saturating_add(1));
            entry.converted_ticket.is_none()
                && entry.begin_ordinal <= frontier
                && !self.image_keys.contains_key(&entry.image)
        }) || self.refused.iter().any(|refused| {
            #[cfg(test)]
            self.barrier_row_visits
                .set(self.barrier_row_visits.get().saturating_add(1));
            refused.cut <= frontier && !self.image_keys.contains_key(&refused.image)
        })
    }

    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    fn awaits_future_terminal(
        &self,
        bootstrap: &BootstrapReceipt,
        frontier: ConsumptionOrdinal,
    ) -> bool {
        #[cfg(test)]
        self.awaits_terminal_checks
            .set(self.awaits_terminal_checks.get().saturating_add(1));
        if self.has_unbound_staging(frontier.0) {
            return false;
        }
        let key = bootstrap.proof().key;
        let live = self.live_keys_for_image((key.cookie, key.exec));
        if self
            .refused
            .iter()
            .any(|entry| entry.image == (key.cookie, key.exec) && entry.cut <= frontier.0)
        {
            return false;
        }
        let mut waiting = false;
        let mut needed = BTreeMap::<CallIdentity, usize>::new();
        for entry in self.open.values().filter(|entry| {
            entry.image == (key.cookie, key.exec)
                && entry.begin_ordinal <= frontier.0
                && entry.converted_ticket.is_none()
        }) {
            let shape = shape_of_entry(entry);
            match self.attribute_call(key, &shape, &live) {
                CallAttribution::Sibling => {}
                CallAttribution::Mine => {
                    *needed.entry(shape.identity).or_default() += 1;
                }
                CallAttribution::Unclaimed => {
                    if self.identity_claimed(&shape.identity)
                        || entry.end.is_some()
                        || entry.abandon.is_some()
                        || entry.corroborated_return.is_some()
                    {
                        return false;
                    }
                    waiting = true;
                }
            }
        }
        waiting
            && needed.into_iter().all(|(identity, count)| {
                self.claims
                    .get(&identity)
                    .and_then(|claimants| claimants.get(&key))
                    .is_some_and(|claims| claims.len() >= count)
            })
    }

    /// Whether one staged open entry converts under a sealing key: its
    /// image's, unconverted, and attributed here.
    fn converts_here(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        entry: &OpenEntry,
    ) -> bool {
        entry.image == (key.cookie, key.exec)
            && entry.converted_ticket.is_none()
            && self.attribute_call(key, &shape_of_entry(entry), live) == CallAttribution::Mine
    }

    /// Whether one staged refused begin converts under a sealing key.
    fn refused_converts_here(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        refused: &RefusedBegin,
    ) -> bool {
        refused.image == (key.cookie, key.exec)
            && self.attribute_call(key, &refused.shape(), live) == CallAttribution::Mine
    }

    /// The single per-call disposal rule for one staged unbounded
    /// abandonment (seal partition, batch and sliced preservation, scoped
    /// wipe). The function must be effect-free
    /// ([`abandonment_disposes_per_call`]) AND no return evidence already
    /// observed for this exact invocation may carry negative authority:
    /// the corroborating ordinary CALL, the converted claim and every
    /// still-queued admitted claim for its identity must each leave no
    /// lifecycle effect ([`super::state::return_leaves_no_lifecycle_effect`]).
    /// A read that already reported an invalid session or handle, or
    /// `CKR_CRYPTOKI_NOT_INITIALIZED`, proved something its disposal would
    /// erase, so it keeps the whole-key doom (fail closed). A genuinely
    /// missing return disposes.
    fn abandonment_disposes_here(&self, entry: &OpenEntry) -> bool {
        if !abandonment_disposes_per_call(entry.function) {
            return false;
        }
        !entry.negative_return
            && self.queued_returns_neutral(&identity_of_begin(&entry.begin), entry.function)
    }

    /// Whether a birth cut covers all retained staged history for one
    /// key: every convertible-or-converted begin and refused cut sits
    /// strictly above it. A sibling key's staging belongs to its own
    /// birth, and other images are irrelevant to this one.
    #[cfg(test)] // Synchronous oracle for the paid seal scan's differential tests.
    fn birth_covers_staged(
        &self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        image: (u64, u64),
        birth_cut: u64,
    ) -> bool {
        self.open.values().all(|entry| {
            entry.image != image
                || entry.begin_ordinal > birth_cut
                || !(self.converts_here(key, live, entry) || entry.converted_for == Some(key))
        }) && self.refused.iter().all(|refused| {
            refused.image != image
                || refused.cut > birth_cut
                || !self.refused_converts_here(key, live, refused)
        })
    }

    /// Drop all staged wire truth and void every bootstrap after a fault,
    /// malformed record or H3 loss: proof ends, history is retained in the
    /// model, and only a fresh attestation resumes seals. Sightings
    /// survive: consumed history is fact even when its staged
    /// interpretation is void. The void fence (recorded by
    /// [`Self::fence_void`] before this runs) makes the voided interval
    /// explicitly lost, so later proof resumes at or above the fence
    /// instead of silently skipping it.
    fn void_staged(&mut self) {
        self.void_staged_start();
        while !self.void_staged_poll(64).0 {}
    }

    /// Start the staged void: the memory-only map clears run at once
    /// (plain drops, one step under the owner amendment) and the H8
    /// reservation sweep starts resumably. The caller drives
    /// `void_staged_poll` until it completes before collecting.
    fn void_staged_start(&mut self) {
        // Record every invocation this void is about to wipe, before the
        // table clears. The set is replaced, not accumulated: it stays
        // bounded by the open-table limit, and an admission older than
        // the latest void is classified cause-neutrally.
        self.void_wiped.edit().clear();
        self.void_wiped.edit().extend(
            self.open
                .iter()
                .map(|(native, entry)| (*native, entry.begin_ordinal)),
        );
        debug_assert!(self.void_wiped.len() <= self.limits.open_calls);
        // The wiped BEGINs' terminals will arrive unmatched: the void
        // deliberately released them, so they are expected-absent, never
        // new taint evidence — for every wiped call the live entry
        // would accept a terminal for, regardless of function. The
        // void's fence and named gap already disclose the loss, so a
        // state-changing terminal that outlived its wipe disposes
        // (never proves) instead of tainting the whole image: the
        // void retires the domain's live views, clears its bindings
        // and bumps its generation, so a later create reusing the
        // handle mints a new object instead of naming the destroyed
        // key. A terminal the live entry would reject as a
        // contradiction (staged END/ABANDON, NO_END, corroborated
        // return) stays rejected: those stay out, so their terminals
        // still promote. Recorded before the table clears, under the
        // same open-table cap (past it, terminals promote).
        let wiped: Vec<((u64, u64), JournalNativeKey, u32)> = self
            .open
            .iter()
            .filter(|(_, entry)| {
                entry.end.is_none()
                    && entry.abandon.is_none()
                    && !entry.begin.no_end()
                    && entry.corroborated_return.is_none()
            })
            .map(|(key, entry)| (entry.image, *key, entry.function))
            .collect();
        for (image, key, function) in wiped {
            self.note_derived_absence(image, key, function);
        }
        self.clear_open();
        self.ledger.start_h8_void();
        self.refused.edit().clear();
        self.retained_counts.clear();
        self.retained_census_drift = false;
        self.claims.edit().clear();
        self.claim_counts = 0;
        for state in self.keys.edit().values_mut() {
            state.bootstraps.clear();
        }
    }

    /// Drive the staged void's reservation sweep for at most `units`
    /// leaf units. Returns whether the sweep completed and the units
    /// spent.
    fn void_staged_poll(&mut self, units: usize) -> (bool, usize) {
        self.ledger.poll_h8_void(units)
    }

    /// Start one scoped recovery from a taken break: clear the
    /// wiped-invocation record (rebuilt incrementally by the wipe
    /// slices) and open classification at the first entry.
    fn begin_scoped_recovery(
        &mut self,
        scope: ScopedWatchdogBreak,
        upper: u64,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) -> ScopedRecovery {
        self.void_wiped.edit().clear();
        ScopedRecovery {
            scope,
            stream: false,
            mode: RecoveryMode::Break,
            upper,
            bytes,
            lease: Some(lease),
            effects: ObjectEffects::default(),
            stream_scope: Vec::new(),
            wiped_open: BTreeSet::new(),
            wiped_refused: BTreeSet::new(),
            preserve_doomed: BTreeSet::new(),
            preserve_doomed_capable: BTreeSet::new(),
            preserve_taint: BTreeSet::new(),
            preserve_basis: BTreeMap::new(),
            doomed_done: BTreeSet::new(),
            model_retire: None,
            stop_tracked: BTreeSet::new(),
            stop_refused: BTreeMap::new(),
            collect_scope: false,
            check: None,
            decided: None,
            verdict: None,
            verdict_at: None,
            doom_key: None,
            doom_live: BTreeSet::new(),
            image_fallback: false,
            deposit: ProbeDeposit::default(),
            phase: ScopedRecoveryPhase::ClassifyOpen { after: None },
        }
    }

    /// Start one stream recovery from a fresh stream break: the same
    /// sliced phases as a scoped recovery, but classification wipes
    /// every entry, the fence covers every key, and completion
    /// invalidates the stream with the global cut. The break flag
    /// stays set until the re-sync clears it; resumption keys off
    /// the standing recovery.
    fn begin_stream_recovery(
        &mut self,
        upper: u64,
        bytes: usize,
        lease: crate::semantics_edge::resources::ResourceLease,
    ) -> ScopedRecovery {
        self.void_wiped.edit().clear();
        ScopedRecovery {
            scope: ScopedWatchdogBreak::default(),
            stream: true,
            mode: RecoveryMode::Break,
            upper,
            bytes,
            lease: Some(lease),
            effects: ObjectEffects::default(),
            stream_scope: Vec::new(),
            wiped_open: BTreeSet::new(),
            wiped_refused: BTreeSet::new(),
            preserve_doomed: BTreeSet::new(),
            preserve_doomed_capable: BTreeSet::new(),
            preserve_taint: BTreeSet::new(),
            preserve_basis: BTreeMap::new(),
            doomed_done: BTreeSet::new(),
            model_retire: None,
            stop_tracked: BTreeSet::new(),
            stop_refused: BTreeMap::new(),
            collect_scope: false,
            check: None,
            decided: None,
            verdict: None,
            verdict_at: None,
            doom_key: None,
            doom_live: BTreeSet::new(),
            image_fallback: false,
            deposit: ProbeDeposit::default(),
            phase: ScopedRecoveryPhase::ClassifyOpen { after: None },
        }
    }

    /// Queue one deferred rejection decided by a seal, audit or raw
    /// disposal (its O(1) refusals already published) and return its
    /// ticket. The work runs through [`Self::drive_rejections`].
    fn issue_rejection(
        &mut self,
        mode: RecoveryMode,
        scope: bool,
        retire: Option<super::state::DomainRetirement>,
    ) -> u64 {
        self.rejection_seq += 1;
        let ticket = self.rejection_seq;
        self.rejection_queue.push_back(RejectionPlan {
            ticket,
            mode,
            upper: self.consumed_through,
            scope,
            retire,
            doom: None,
        });
        ticket
    }

    /// Queue one seal-time doom: the key's refusal already published; its
    /// image's staged rows that attribute to it (against the live set
    /// frozen at the decision) drop, then its model domain retires.
    fn issue_doom_rejection(
        &mut self,
        key: JournalDomainKey,
        live: &[JournalDomainKey],
        retire: super::state::DomainRetirement,
    ) -> u64 {
        let ticket = self.issue_rejection(RecoveryMode::Doom, false, Some(retire));
        // Frozen as a set: the cursor's per-claimant liveness test is an
        // indexed lookup, so the image's key-list width never prices an
        // attribution out of reach.
        #[cfg(test)]
        self.note_seal_apply_visits(live.len());
        let live: BTreeSet<JournalDomainKey> = live.iter().copied().collect();
        self.rejection_queue
            .back_mut()
            .expect("issued rejection")
            .doom = Some((key, live));
        ticket
    }

    /// The rejection ticket counter, to tell whether a call issued one.
    pub(super) fn rejection_mark(&self) -> u64 {
        self.rejection_seq
    }

    /// The ticket a call issued after `mark`, if any (each deciding
    /// call issues at most one).
    pub(super) fn rejection_issued_since(&self, mark: u64) -> Option<u64> {
        (self.rejection_seq > mark)
            .then_some(self.rejection_seq)
            .filter(|ticket| self.rejection_outstanding(*ticket))
    }

    /// Run one credit ([`SCOPED_RECOVERY_SLICE`] leaf units) of the
    /// deferred rejections inline in the deciding call, and fill `ticket`
    /// into its failure when that finishes it: a small rejection settles
    /// where it was decided, a large one leaves its remainder to the
    /// holder's budget. The deciding call never does more than this one
    /// credit of per-row work.
    fn settle_inline(
        &mut self,
        model: &mut ObjectSemantics,
        ticket: u64,
        failure: &mut SealFailure,
    ) -> bool {
        let mut credit = self.inline_credit.min(SCOPED_RECOVERY_SLICE);
        let allowance = credit;
        self.drive_rejections(model, &mut credit);
        self.inline_spent = self.inline_spent.saturating_add(allowance - credit);
        match self
            .rejection_done
            .iter()
            .position(|done| done.ticket == ticket)
        {
            Some(at) => {
                failure.fill_rejection(self.rejection_done.swap_remove(at));
                true
            }
            None => false,
        }
    }

    /// Bound the inline rejection work of the next deciding call by a
    /// budgeted caller's remaining service credit, and clear the spent
    /// count it will charge afterwards.
    pub(super) fn bound_inline_credit(&mut self, remaining: usize) {
        self.inline_credit = remaining.min(SCOPED_RECOVERY_SLICE);
        self.inline_spent = 0;
    }

    /// Tests-only: bound the next deciding call's inline settlement, so
    /// a small negative defers to its frame as a large one does.
    #[cfg(test)]
    pub(crate) fn bound_inline_credit_for_test(&mut self, remaining: usize) {
        self.bound_inline_credit(remaining);
    }

    /// Restore the default inline allowance and return what the bounded
    /// call spent inline.
    pub(super) fn take_inline_spent(&mut self) -> usize {
        self.inline_credit = SCOPED_RECOVERY_SLICE;
        std::mem::take(&mut self.inline_spent)
    }

    /// Whether a ticket still has work or an unclaimed result.
    pub(super) fn rejection_outstanding(&self, ticket: u64) -> bool {
        self.rejection_done.iter().any(|done| done.ticket == ticket)
            || self
                .rejection_active
                .as_ref()
                .is_some_and(|(active, _, _)| *active == ticket)
            || self
                .rejection_queue
                .iter()
                .any(|plan| plan.ticket == ticket)
    }

    /// Whether any deferred rejection still has work.
    pub(super) fn rejection_pending(&self) -> bool {
        self.rejection_active.is_some() || !self.rejection_queue.is_empty()
    }

    /// Take the latest unlocalized raw disposal's ticket.
    pub(super) fn take_raw_rejection(&mut self) -> Option<u64> {
        self.raw_rejection.take()
    }

    /// Drop finished results nobody holds a ticket for any more (their
    /// frame finished or was abandoned), keeping `keep`.
    pub(super) fn drop_unclaimed_rejections(&mut self, keep: Option<u64>) {
        self.rejection_done.retain(|done| Some(done.ticket) == keep);
    }

    /// Take one finished rejection. A ticket that is neither queued,
    /// active nor finished (its result was dropped) yields an empty
    /// result, so a holder never waits on it forever.
    pub(super) fn take_rejection(&mut self, ticket: u64) -> Option<CompletedRejection> {
        if let Some(at) = self
            .rejection_done
            .iter()
            .position(|done| done.ticket == ticket)
        {
            return Some(self.rejection_done.swap_remove(at));
        }
        let queued = self
            .rejection_active
            .as_ref()
            .is_some_and(|(active, _, _)| *active == ticket)
            || self
                .rejection_queue
                .iter()
                .any(|plan| plan.ticket == ticket);
        (!queued).then(|| CompletedRejection {
            ticket,
            effects: ObjectEffects::default(),
            scope: None,
            gap: None,
        })
    }

    fn activate_rejection(&mut self, plan: RejectionPlan) -> (u64, bool, ScopedRecovery) {
        let stream = matches!(
            plan.mode,
            RecoveryMode::AuditVoid { .. } | RecoveryMode::RefuseAll
        );
        if stream {
            // The synchronous void rebuilt the wipe record at the void.
            self.void_wiped.edit().clear();
        }
        let phase = match plan.mode {
            RecoveryMode::AuditVoid { .. } | RecoveryMode::RefuseAll | RecoveryMode::Break => {
                ScopedRecoveryPhase::ClassifyOpen { after: None }
            }
            RecoveryMode::Stop => ScopedRecoveryPhase::StopOpen { after: None },
            RecoveryMode::ScopeOnly => ScopedRecoveryPhase::ScopeAll { after: None },
            RecoveryMode::Doom => ScopedRecoveryPhase::DoomOpen { after: None },
            RecoveryMode::LocalRaw => ScopedRecoveryPhase::RawKeys { after: None },
            RecoveryMode::S1Only => ScopedRecoveryPhase::S1Subjects { after: None },
        };
        let (doom_key, doom_live) = match plan.doom {
            Some((key, live)) => (Some(key), live),
            None => (None, BTreeSet::new()),
        };
        // The scope is prepaid at exactly one domain per key, like the
        // synchronous snapshot: reserve it exactly at activation.
        let stream_scope = if plan.scope {
            Vec::with_capacity(self.keys.len())
        } else {
            Vec::new()
        };
        let recovery = ScopedRecovery {
            scope: ScopedWatchdogBreak::default(),
            stream,
            mode: plan.mode,
            upper: plan.upper,
            bytes: 0,
            lease: None,
            effects: ObjectEffects::default(),
            stream_scope,
            wiped_open: BTreeSet::new(),
            wiped_refused: BTreeSet::new(),
            preserve_doomed: BTreeSet::new(),
            preserve_doomed_capable: BTreeSet::new(),
            preserve_taint: BTreeSet::new(),
            preserve_basis: BTreeMap::new(),
            doomed_done: BTreeSet::new(),
            model_retire: plan.retire,
            stop_tracked: BTreeSet::new(),
            stop_refused: BTreeMap::new(),
            collect_scope: plan.scope,
            check: None,
            decided: None,
            verdict: None,
            verdict_at: None,
            doom_key,
            doom_live,
            image_fallback: false,
            deposit: ProbeDeposit::default(),
            phase,
        };
        (plan.ticket, plan.scope, recovery)
    }

    /// Drive deferred rejections in decision order through the budget
    /// (at most [`SCOPED_RECOVERY_SLICE`] leaf units per slice, each
    /// debited before its read): returns true once none has work left.
    /// Finished results wait for their ticket holder.
    pub(super) fn drive_rejections(
        &mut self,
        model: &mut ObjectSemantics,
        budget: &mut usize,
    ) -> bool {
        loop {
            if self.rejection_active.is_none() {
                let Some(plan) = self.rejection_queue.pop_front() else {
                    return true;
                };
                let active = self.activate_rejection(plan);
                self.rejection_active = Some(active);
            }
            if *budget == 0 {
                return false;
            }
            let (ticket, scoped, mut recovery) =
                self.rejection_active.take().expect("active rejection");
            if self.recover_scoped_slice(model, &mut recovery, budget) {
                let gap =
                    (recovery.mode == RecoveryMode::S1Only).then_some(if recovery.image_fallback {
                        JournalGap::ImageTainted
                    } else {
                        JournalGap::DomainTainted
                    });
                self.rejection_done.push(CompletedRejection {
                    ticket,
                    effects: recovery.effects,
                    scope: scoped.then_some(recovery.stream_scope),
                    gap,
                });
            } else {
                self.rejection_active = Some((ticket, scoped, recovery));
            }
        }
    }

    /// Test-only synchronous completion for the legacy single-domain
    /// drivers: run every deferred rejection and fill the one this
    /// call issued into its failure. Production frames drive the same
    /// cursor through their service budget.
    #[cfg(test)]
    fn complete_rejection_now(
        &mut self,
        model: &mut ObjectSemantics,
        mark: u64,
        mut failure: SealFailure,
    ) -> SealFailure {
        if let Some(ticket) = self.rejection_issued_since(mark) {
            let mut unlimited = usize::MAX;
            assert!(self.drive_rejections(model, &mut unlimited));
            let done = self.take_rejection(ticket).expect("finished rejection");
            failure.fill_rejection(done);
        }
        failure
    }

    /// Drive one recovery slice (at most [`SCOPED_RECOVERY_SLICE`]
    /// units and never past the budget), advancing through phases as
    /// each exhausts: returns true when the recovery completes.
    /// Charges one unit per examined entry/key against the budget.
    /// Custody releases exactly once (entries leave the open map as
    /// they release, fences take maxima, taints stick, each doomed
    /// key refuses once), so yielding and resuming never
    /// double-applies.
    fn recover_scoped_slice(
        &mut self,
        model: &mut ObjectSemantics,
        recovery: &mut ScopedRecovery,
        budget: &mut usize,
    ) -> bool {
        let mut credit = Credit::slice(SCOPED_RECOVERY_SLICE, budget);
        let mut journal = leaves::JournalLeaves::new(&mut *self);
        let mut model_leaves = model.state.leaves();
        let done = super::recovery_cursor::run_slice(
            &mut journal,
            &mut model_leaves,
            recovery,
            &mut credit,
        );
        #[cfg(test)]
        self.harvest_recovery_units(&credit);
        done
    }

    /// The one preservation decision for an unbounded abandonment
    /// against its image's completed basis (batch and sliced paths): a
    /// sole live key is doomed, a keyless image is tainted, and a shared
    /// image dooms its live claimants (or taints when no claimant names
    /// the shape). Membership is an indexed lookup per claimant.
    fn preserve_decision(
        &self,
        basis: &PreservedBasis,
        shape: &StagedShape,
    ) -> (Vec<JournalDomainKey>, bool) {
        match basis.live.len() {
            1 => (basis.live.iter().copied().collect(), false),
            0 => (Vec::new(), !basis.keyed),
            _ => {
                let claimants: Vec<JournalDomainKey> = self
                    .claimants_naming(shape)
                    .map(|m| {
                        m.iter()
                            .filter(|(key, ordinals)| {
                                !ordinals.is_empty() && basis.live.contains(key)
                            })
                            .map(|(key, _)| *key)
                            .collect()
                    })
                    .unwrap_or_default();
                let tainted = claimants.is_empty();
                (claimants, tainted)
            }
        }
    }

    /// Advance one image's preservation basis by up to `*left` keys:
    /// first touch freezes key-table membership and the scan
    /// extent, then each examined key appends when live. Charges
    /// one unit per examined key. Returns true when the basis
    /// completes. Shared by the sliced scoped pass (which yields
    /// across credits) and atomic callers (which loop to
    /// completion).
    fn preserve_basis_step(
        &self,
        bases: &mut BTreeMap<(u64, u64), PreservedBasis>,
        image: (u64, u64),
        left: &mut usize,
        budget: &mut usize,
    ) -> bool {
        let build = bases.entry(image).or_insert_with(|| {
            let listed = self.image_keys.get(&image);
            PreservedBasis {
                live: BTreeSet::new(),
                keyed: listed.is_some(),
                next: 0,
                frozen_len: listed.map_or(0, Vec::len),
                done: false,
            }
        });
        if build.done {
            return true;
        }
        let extent = build.frozen_len;
        while build.next < extent && *left > 0 {
            let key = self
                .image_keys
                .get(&image)
                .and_then(|listed| listed.get(build.next))
                .copied();
            build.next += 1;
            *left -= 1;
            *budget = budget.saturating_sub(1);
            if let Some(key) = key
                && self.key_is_live(key)
            {
                build.live.insert(key);
            }
        }
        if build.next >= extent {
            build.done = true;
        }
        build.done
    }

    fn retained_failure_domain(&self, bootstrap: &BootstrapReceipt) -> Option<ObjectDomain> {
        let proof = bootstrap.proof();
        self.keys
            .get(&proof.key)
            .filter(|state| state.era == proof.era)
            .map(|state| {
                JournalDomainProof {
                    key: proof.key,
                    era: state.era,
                }
                .domain()
            })
    }

    fn affected_failure_scope(&self) -> SealFailureScope {
        // Count bounded by the existing domain-key policy (4096). The
        // requested allocation is capacity * size_of::<ObjectDomain>();
        // the failure releases it on drop. H9's byte envelope remains a
        // separate enforcement carry; a None byte limit is not enforcement.
        let mut domains = Vec::with_capacity(self.keys.len());
        domains.extend(self.keys.iter().map(|(key, state)| {
            JournalDomainProof {
                key: *key,
                era: state.era,
            }
            .domain()
        }));
        SealFailureScope::AffectedDomains(domains)
    }

    fn global_failure(&self, gap: JournalGap) -> SealFailure {
        SealFailure {
            scope: self.affected_failure_scope(),
            ..self.failure(gap)
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_failure(
        &self,
        gap: JournalGap,
        bootstrap: &BootstrapReceipt,
        effects: ObjectEffects,
    ) -> SealFailure {
        SealFailure {
            scope: self
                .retained_failure_domain(bootstrap)
                .map_or(SealFailureScope::Unqualified, SealFailureScope::Domain),
            effects,
            ..self.failure(gap)
        }
    }

    /// A seal wait, recording its cause for this attempt.
    fn wait(&self, why: SealWait) -> SealFailure {
        self.seal_wait.set(why);
        self.failure(JournalGap::BoundNotReady)
    }

    /// The last seal attempt's wait cause (`None` when it did not wait).
    pub(crate) fn last_seal_wait(&self) -> SealWait {
        self.seal_wait.get()
    }

    /// Whether the last decided seal wait could only be grounded by a
    /// future terminal, decided on the same paid scan as the wait.
    pub(crate) fn last_seal_awaits_terminal(&self) -> bool {
        self.seal_awaits_terminal.get()
    }

    /// Whether the last decided `UnboundStaging` wait may advance the
    /// frame at `frontier` as future input, recording the grace when it
    /// does. Only a barrier made entirely of unbound BEGINs still in
    /// flight at the cut qualifies: their returns, and the S1 calls
    /// that dispose or refuse their images, arrive in a later quantum,
    /// so retrying this immutable frame can only end in the
    /// no-progress void. The grace is per frontier, not per row: a
    /// barrier whose oldest in-flight row is newer than the last granted
    /// frontier gets one grace frame; a barrier still holding a row at
    /// or below it (even beside newer rows) retries toward the void shed
    /// as before. Re-asking for the granted frontier is idempotent (a
    /// settle that yields for budget asks again).
    pub(crate) fn take_unbound_in_flight_grace(&self, frontier: u64) -> bool {
        let granted = self.unbound_grace_through.get();
        let grants =
            unbound_in_flight_grace_applies(self.seal_unbound_in_flight.get(), granted, frontier);
        if grants {
            self.unbound_grace_through.set(frontier);
        }
        grants
    }

    fn failure(&self, gap: JournalGap) -> SealFailure {
        SealFailure {
            take_failed: None,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            scope: SealFailureScope::Unqualified,
        }
    }

    /// Refuse one key permanently for its non-effect-free
    /// unbounded abandonment: invalidate its proof (reported), mark
    /// it, dispose its staged entries, and refuse the seal with the
    /// tainted-domain gap. Both seal-time doom paths (a staged
    /// non-effect-free abandonment, a model disagreement on
    /// per-call disposal) share this exact refusal. `capable` tells
    /// whether any grounding abandonment leaves a capable frame (no
    /// fresh incarnation ever mints past those).
    fn doom_key_for_abandonment(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        live: &[JournalDomainKey],
        capable: bool,
    ) -> SealFailure {
        let domain = ObjectDomain::sealed(&bootstrap.proof());
        // The key refusal publishes here; its image's staged rows and the
        // model domain's rows (views, sessions, bindings, call tickets)
        // drop and retire through one deferred rejection the frame drives
        // under its budget before it delivers this failure.
        let ticket =
            self.issue_doom_rejection(key, live, super::state::DomainRetirement::abandon(domain));
        let lived = self.key_is_live(key);
        self.keys.edit().get_mut(&key).expect("sealed key").refused = true;
        self.note_refused_mark(key, capable);
        self.claims_prune_dirty |= lived;
        let mut failure = SealFailure {
            take_failed: None,
            gap: JournalGap::DomainTainted,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            scope: SealFailureScope::Unqualified,
        };
        self.settle_inline(model, ticket, &mut failure);
        failure
    }

    /// Conversion and settlement after every structural rule passed. The
    /// only remaining failures are model surprises, which fail closed.
    #[allow(clippy::too_many_arguments)] // One validated domain keeps its original audit and prepaid replay storage.
    fn seal_validated(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        model_fence: Option<u64>,
        replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        // Every structural rule (doom, return readiness, invocation
        // claims) was decided on the seal's paid scan; effect-free
        // abandonments it classified as disposable dispose inside
        // conversion, where the replay builder gives their effects and
        // their exact call an original terminal step.
        let outcome = self.convert_and_settle(
            model,
            key,
            bootstrap,
            frontier,
            model_fence,
            replay,
            disposable,
        );
        if let Err(failure) = &outcome {
            match failure.gap {
                JournalGap::ModelRefused => {
                    self.note_seal_stage(SealStageGate::ModelRefused);
                }
                JournalGap::ResourceUnavailable => {
                    self.note_seal_stage(SealStageGate::ResourceUnavailable);
                }
                JournalGap::DomainEnded => {
                    self.note_seal_stage(SealStageGate::DomainEnded);
                }
                _ => {}
            }
        }
        outcome
    }

    /// Taint one key for a model surprise at the current consumption
    /// point, recording the death ordinal for incarnation fencing.
    fn surprise_taint_key(&mut self, key: JournalDomainKey) {
        let lived = self.key_is_live(key);
        self.keys.edit().get_mut(&key).expect("sealed key").tainted = true;
        self.note_tainted_mark(key);
        self.claims_prune_dirty |= lived;
    }

    /// Record one key's refusal grounding (capable frame or dead
    /// frame) for incarnation fencing.
    fn note_refused_mark(&mut self, key: JournalDomainKey, capable: bool) {
        let marks = self.death_marks.entry(key).or_default();
        marks.refused_capable = Some(marks.refused_capable.map_or(capable, |was| was || capable));
    }

    /// Record one key's taint for incarnation fencing.
    fn note_tainted_mark(&mut self, key: JournalDomainKey) {
        self.death_marks.entry(key).or_default().tainted = true;
    }

    /// Record one key's clean close for incarnation fencing.
    fn note_ended_mark(&mut self, key: JournalDomainKey) {
        self.death_marks.entry(key).or_default().ended = true;
    }

    /// Register, convert (refused, begins, terminals, abandonments),
    /// settle, prune. Infallible by construction; a model surprise taints
    /// the key and fails the seal closed.
    #[allow(clippy::too_many_arguments)] // The validated domain carries its prepaid replay storage and its classified disposals.
    fn convert_and_settle(
        &mut self,
        model: &mut ObjectSemantics,
        key: JournalDomainKey,
        bootstrap: &BootstrapReceipt,
        frontier: u64,
        model_fence: Option<u64>,
        mut replay: Option<ReplayPreparation>,
        disposable: &BTreeSet<JournalNativeKey>,
    ) -> Result<SealSuccess, SealFailure> {
        let image = (key.cookie, key.exec);
        let live = self.live_keys_for_image(image);
        let domain = ObjectDomain::sealed(&bootstrap.proof());
        let mut effects = ObjectEffects::default();
        if model.register_domain(domain).is_err() {
            self.surprise_taint_key(key);
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::ModelRefused,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .model_registered = true;
        // This key's refused begins first: the model records each cut
        // exactly like its own capacity refusal, then a single
        // lost-outcome bound clears them once every refused begin is
        // corroborated. Conversion consumes one claim count per
        // refused begin; a sibling's refusals stay staged.
        #[cfg(test)]
        self.note_seal_apply_visits(self.refused.len());
        let mut refused_cuts: Vec<u64> = self
            .refused
            .iter()
            .filter(|refused| {
                refused.cut <= frontier && self.refused_converts_here(key, &live, refused)
            })
            .map(|refused| refused.cut)
            .collect();
        refused_cuts.sort_unstable();
        #[cfg(test)]
        self.note_seal_apply_visits(refused_cuts.len());
        for cut in &refused_cuts {
            let start = effects.effects.len();
            let refused_effects = model.note_refused_begin(
                domain,
                RefCut::sealed(ConsumptionOrdinal(*cut)),
                &mut self.ledger,
            );
            effects.effects.extend(refused_effects.effects);
            if let Some(replay) = &mut replay {
                replay.conversion(*cut, start..effects.effects.len());
            }
        }
        if !refused_cuts.is_empty() {
            #[cfg(test)]
            self.note_seal_apply_visits(self.refused.len().saturating_mul(2));
            let upper = self
                .refused
                .iter()
                .filter(|refused| {
                    refused.cut <= frontier && self.refused_converts_here(key, &live, refused)
                })
                .filter_map(|refused| refused.corroborated_return)
                .max();
            match upper {
                Some(upper) => {
                    let start = effects.effects.len();
                    let lost = model.outcome_lost(
                        super::LostOutcome::Refused(
                            domain,
                            RefCut::sealed(ConsumptionOrdinal(upper)),
                        ),
                        &mut self.ledger,
                    );
                    effects.effects.extend(lost.effects);
                    if let Some(replay) = &mut replay {
                        replay.conversion(upper, start..effects.effects.len());
                    }
                    // The model fences this upper too; the adapter keeps
                    // the running maximum so the bootstrap rule stays
                    // sufficient on its own evidence.
                    let retained = self.keys.edit().get_mut(&key).expect("sealed key");
                    retained.bounded_upper =
                        Some(retained.bounded_upper.map_or(upper, |kept| kept.max(upper)));
                }
                None => {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                }
            }
            let mut consumed = Vec::new();
            let mut kept = Vec::with_capacity(self.refused.len());
            for refused in self.refused.iter() {
                if refused.cut <= frontier && self.refused_converts_here(key, &live, refused) {
                    consumed.push(*refused);
                } else {
                    kept.push(*refused);
                }
            }
            *self.refused.edit() = kept;
            #[cfg(test)]
            self.note_seal_apply_visits(consumed.len());
            for refused in &consumed {
                self.retained_refused_dec(refused);
                self.consume_claim(&refused.identity(), key);
            }
        }
        // This key's begins in cut order, then their terminals. A
        // sibling's begins stay staged for their own seal.
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let mut begins: Vec<(JournalNativeKey, u64)> = self
            .open
            .iter()
            .filter(|(_, entry)| {
                entry.begin_ordinal <= frontier && self.converts_here(key, &live, entry)
            })
            .map(|(key, entry)| (*key, entry.begin_ordinal))
            .collect();
        begins.sort_by_key(|(_, ordinal)| *ordinal);
        let mut settled = replay
            .as_mut()
            .map_or_else(Vec::new, ReplayPreparation::take_calls);
        #[cfg(test)]
        self.note_seal_apply_visits(begins.len());
        for (native, _) in begins {
            let entry = *self.open.get(&native).expect("staged begin");
            // The exact physical invocation has one qualified H0
            // claim. Whole-quantum validation preceded any refusal
            // burn/model mutation; no FIFO/rank inference assigns it.
            // A missing claim is an invariant refusal, never a ticket
            // minted from another invocation.
            let identity = identity_of_begin(&entry.begin);
            let Some(claim) = self.peek_claim(&identity, key) else {
                self.surprise_taint_key(key);
                return Err(SealFailure {
                    take_failed: None,
                    gap: JournalGap::ModelRefused,
                    effects,
                    h3_voided: None,
                    fence: None,
                    scope: SealFailureScope::Unqualified,
                });
            };
            let ticket = JournalTicket(claim.admission);
            let origin = origin_of(domain, entry.begin_ordinal, ticket, &entry.begin);
            let function = entry.function;
            let call_key = CallKey::sealed(ticket);
            // C2 already established attribution above. The pending model
            // copy adds its own physical charge to this exact retained H8
            // operation. Keep the OpenEntry's charge until actual removal.
            let Some(resource) = self.ledger.h8_reservation(entry.begin_ordinal) else {
                return Err(SealFailure {
                    take_failed: None,
                    gap: JournalGap::ResourceUnavailable,
                    effects,
                    h3_voided: None,
                    fence: None,
                    scope: SealFailureScope::Unqualified,
                });
            };
            let start = effects.effects.len();
            let (admitted, begin_effects) =
                model.begin_with_resource(origin, &mut self.ledger, &resource);
            effects.effects.extend(begin_effects.effects);
            if let Some(replay) = &mut replay {
                replay.conversion(entry.begin_ordinal, start..effects.effects.len());
            }
            match admitted {
                Ok(token) => {
                    let popped = self.consume_claim(&identity, key);
                    debug_assert_eq!(popped, Some(claim));
                    let (session, mechanism) = sealed_fingerprint(&entry.begin);
                    self.retained_member_dec(identity, RetainedMember::Open(native));
                    let mut entry = self.open.get_mut(&native).expect("staged begin");
                    // The claim leaves the store here: a negative return
                    // it carried stays with the original as disposal
                    // evidence (the flag only ever sets).
                    entry.negative_return |=
                        !super::state::return_leaves_no_lifecycle_effect(function, claim.rv);
                    entry.converted_ticket = Some(token);
                    entry.converted_for = Some(key);
                    entry.call_key = Some(call_key);
                    // A per-call disposal settles nothing in the legacy
                    // delta; the frozen replay table still carries it
                    // (retained originals below) for its terminal step.
                    if disposable.contains(&native) {
                        continue;
                    }
                    settled.push(SealedCall {
                        ticket: token,
                        key: call_key,
                        function,
                        begin_cut: entry.begin_ordinal,
                        end_cut: None,
                        abandoned: false,
                        session,
                        mechanism,
                        // Begin-only entry: no terminal yet, so no
                        // trailer (terminal deltas attach below).
                        length: None,
                    });
                }
                Err(_) => {
                    self.surprise_taint_key(key);
                    // The unconverted OpenEntry still owns its original
                    // role/charge; refusal never erased or recreated it.
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                }
            }
        }
        // Populate the same current delta before terminal actions, while
        // every converted original still exists. Newly converted BEGINs are
        // already begin-ordered; search only that unchanged prefix, then append
        // older fresh terminals once. This avoids a scan per terminal.
        let converted_begins = settled.len();
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        for (native, entry) in self
            .open
            .iter()
            .filter(|(_, entry)| entry.converted_for == Some(key))
        {
            let end = entry
                .end
                .filter(|staged| staged.ordinal <= frontier && !entry.end_converted);
            // A per-call disposal settles nothing in the legacy delta;
            // the frozen replay table below still carries its original.
            if disposable.contains(native) {
                continue;
            }
            let abandoned = entry.abandon.is_some_and(|staged| {
                staged.ordinal <= frontier
                    && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
            });
            if end.is_none() && !abandoned {
                continue;
            }
            if let Ok(index) = settled[..converted_begins]
                .binary_search_by_key(&entry.begin_ordinal, |summary| summary.begin_cut)
            {
                settled[index].end_cut = end.map(|staged| staged.ordinal);
                settled[index].abandoned = abandoned;
                settled[index].length = sealed_length(end);
            } else {
                let (session, mechanism) = sealed_fingerprint(&entry.begin);
                settled.push(SealedCall {
                    ticket: entry.converted_ticket.expect("converted original"),
                    key: entry.call_key.expect("converted original key"),
                    function: entry.function,
                    begin_cut: entry.begin_ordinal,
                    end_cut: end.map(|staged| staged.ordinal),
                    abandoned,
                    session,
                    mechanism,
                    length: sealed_length(end),
                });
            }
        }
        // Terminal deltas append after this seal's conversions; restore
        // the begin-cut order the prefix promises H9.
        settled.sort_unstable_by_key(|summary| summary.begin_cut);
        let settled_len = settled.len();
        if let Some(replay) = &mut replay {
            #[cfg(test)]
            self.note_seal_apply_visits(self.open.len());
            let retained = self
                .open
                .values()
                .filter(|entry| entry.converted_for == Some(key))
                .map(|entry| {
                    let (session, mechanism) = sealed_fingerprint(&entry.begin);
                    SealedCall {
                        ticket: entry.converted_ticket.expect("converted original"),
                        key: entry.call_key.expect("converted original key"),
                        function: entry.function,
                        begin_cut: entry.begin_ordinal,
                        end_cut: entry
                            .end
                            .filter(|staged| staged.ordinal <= frontier)
                            .map(|staged| staged.ordinal),
                        abandoned: entry
                            .abandon
                            .is_some_and(|staged| staged.ordinal <= frontier),
                        session,
                        mechanism,
                        length: sealed_length(
                            entry.end.filter(|staged| staged.ordinal <= frontier),
                        ),
                    }
                });
            if !replay.freeze_calls(&mut settled, retained) {
                return Err(SealFailure {
                    effects,
                    ..self.failure(JournalGap::ModelRefused)
                });
            }
        }
        // Table metadata is now stable. Only the actual actions below and
        // actual settlement can mint End/BoundedLoss step permissions.
        // Terminals for this key's converted begins: ends complete,
        // bounded abandonments dispose through the lost-outcome bound.
        // A sibling's converted terminals belong to its own seal.
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let mut terminals: Vec<(JournalNativeKey, u64)> = Vec::new();
        for (native, entry) in &self.open {
            if entry.converted_for != Some(key) {
                continue;
            }
            if let Some(staged) = entry.end
                && staged.ordinal <= frontier
            {
                terminals.push((*native, staged.ordinal));
            }
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
            {
                terminals.push((*native, staged.ordinal));
            }
        }
        terminals.sort_by_key(|(_, ordinal)| *ordinal);
        #[cfg(test)]
        self.note_seal_apply_visits(terminals.len());
        for (native, _) in terminals {
            let entry = *self.open.get(&native).expect("staged terminal");
            let token = entry.converted_ticket.expect("converted begin");
            if let Some(staged) = entry.end
                && staged.ordinal <= frontier
                && !entry.end_converted
            {
                let completed = completed_of(staged.ordinal, entry.function, &staged.end);
                let start = effects.effects.len();
                let applied = model.complete(token, completed, &mut self.ledger);
                effects.effects.extend(applied.effects);
                if let Some(replay) = &mut replay {
                    replay.conversion(staged.ordinal, start..effects.effects.len());
                }
                self.open
                    .get_mut(&native)
                    .expect("staged terminal")
                    .end_converted = true;
            }
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
                && staged.abandon.reason() == JOURNAL_REASON_SYNC_RETURN_RESULT_LOST
            {
                let Some(at) = entry.corroborated_return else {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                };
                let start = effects.effects.len();
                let lost = model.outcome_lost(
                    super::LostOutcome::Ticket(token, RefCut::sealed(ConsumptionOrdinal(at))),
                    &mut self.ledger,
                );
                effects.effects.extend(lost.effects);
                if let Some(replay) = &mut replay {
                    replay.bounded_loss(
                        entry.call_key.expect("converted loss subject"),
                        token,
                        at,
                        start..effects.effects.len(),
                    );
                }
                let retained = self.keys.edit().get_mut(&key).expect("sealed key");
                retained.bounded_upper =
                    Some(retained.bounded_upper.map_or(at, |kept| kept.max(at)));
            }
            // An effect-free unbounded abandonment the partition cleared
            // disposes here, per call: the model releases its ticket with
            // a named loss gap, and the replay builder records that span
            // as the call's own terminal step, so the exact staged head
            // reaches a disposition and no effect lies outside a step.
            // The prune below drops the original; its late terminal stays
            // expected-absent.
            if let Some(staged) = entry.abandon
                && staged.ordinal <= frontier
                && disposable.contains(&native)
            {
                let start = effects.effects.len();
                let Some(lost) = model.dispose_abandoned_per_call(Some(token), &mut self.ledger)
                else {
                    self.surprise_taint_key(key);
                    return Err(SealFailure {
                        take_failed: None,
                        gap: JournalGap::ModelRefused,
                        effects,
                        h3_voided: None,
                        fence: None,
                        scope: SealFailureScope::Unqualified,
                    });
                };
                effects.effects.extend(lost.effects);
                if let Some(replay) = &mut replay {
                    replay.call_loss(
                        entry.call_key.expect("converted loss subject"),
                        token,
                        staged.ordinal,
                        start..effects.effects.len(),
                    );
                }
                self.note_derived_absence(entry.image, native, entry.function);
            }
        }
        // Settle the covered history under this bootstrap. The open
        // list is cumulative over this key's converted entries,
        // mirroring the model's rule exactly: converted calls with no
        // terminal at or below the frontier. A per-seal list would omit
        // calls held across seals and contradict the settlement; a
        // sibling's opens belong to its own prefix.
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let open: Vec<CallKey> = self
            .open
            .values()
            .filter(|entry| {
                entry.converted_for == Some(key)
                    && entry.end.is_none_or(|staged| staged.ordinal > frontier)
                    && entry.abandon.is_none_or(|staged| staged.ordinal > frontier)
            })
            .map(|entry| entry.call_key.expect("converted open has a key"))
            .collect();
        let mut prefix = SealedObjectPrefix {
            domain,
            frontier,
            birth_cut: bootstrap.birth_cut(),
            bootstrap: model_fence,
            settled,
            settled_len,
            replay_steps: Vec::new(),
            replay_index: None,
            open,
        };
        // Settlement appends to the retained vector in place: the
        // result bound covers it, and no second settlement-sized
        // vector is ever held beside it.
        let offset = effects.effects.len();
        // Settlement walks the converted calls once (the model's own
        // per-call work is outside this meter).
        #[cfg(test)]
        self.note_seal_apply_visits(prefix.settled.len());
        match &mut replay {
            Some(replay) => model.settle_recorded_into(
                CompleteInputPrefix::sealed(&prefix),
                &mut self.ledger,
                &mut effects,
                &mut |transition, span| replay.settlement(transition, span, offset),
            ),
            None => model.settle_recorded_into(
                CompleteInputPrefix::sealed(&prefix),
                &mut self.ledger,
                &mut effects,
                &mut |_, _| {},
            ),
        }
        let applied = &effects.effects[offset..];
        let ended = applied.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Gap {
                    reason: ObjectGap::DomainEnded
                }
            )
        });
        // A seal whose required authority the model rejected is refused,
        // never succeeded-with-rejection: no frontier advance, no pin,
        // no pruning. The key is not tainted — staged inputs stay for a
        // later seal once authority clears (new history can raise the
        // floors past a moved model floor).
        let rejected = applied.iter().any(|effect| {
            matches!(
                effect,
                ObjectEffect::Gap {
                    reason: ObjectGap::BootstrapRefused | ObjectGap::PrefixContradiction
                }
            )
        });
        if ended {
            let lived = self.key_is_live(key);
            self.keys
                .edit()
                .get_mut(&key)
                .expect("sealed key")
                .era_ended = true;
            self.note_ended_mark(key);
            self.claims_prune_dirty |= lived;
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::DomainEnded,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        if rejected {
            return Err(SealFailure {
                take_failed: None,
                gap: JournalGap::ModelRefused,
                effects,
                h3_voided: None,
                fence: None,
                scope: SealFailureScope::Unqualified,
            });
        }
        if let Some(replay) = replay {
            let Some((steps, index)) = replay.finish(effects.effects.len()) else {
                return Err(SealFailure {
                    effects,
                    ..self.failure(JournalGap::ModelRefused)
                });
            };
            prefix.replay_steps = steps;
            prefix.replay_index = Some(index);
        }
        debug_assert!(prefix.settled_len <= prefix.settled.len());
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .sealed_through = frontier;
        if model.domain_completed(domain) {
            self.keys
                .edit()
                .get_mut(&key)
                .expect("sealed key")
                .era_completed = true;
        }
        self.keys
            .edit()
            .get_mut(&key)
            .expect("sealed key")
            .bootstraps
            .insert(bootstrap.proof().era, bootstrap.birth_cut());
        self.prune_settled(key, frontier);
        Ok(SealSuccess { prefix, effects })
    }

    /// Drop this key's staged entries the settlement applied:
    /// completed ends at or below the watermark (the model's own rule,
    /// mirrored on identical staged data), bounded abandonments the
    /// lost-outcome bound removed, and converted begins the model
    /// pruned. A sibling key's staging is never pruned here; staged
    /// inputs above the watermark stay for the next seal.
    fn prune_settled(&mut self, key: JournalDomainKey, frontier: u64) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let earliest_open = self
            .open
            .values()
            .filter(|entry| {
                entry.converted_for == Some(key)
                    && entry.end.is_none_or(|staged| staged.ordinal > frontier)
                    && entry.abandon.is_none()
            })
            .map(|entry| entry.begin_ordinal)
            .min();
        let watermark = match earliest_open {
            Some(0) => None,
            Some(begin) => Some(frontier.min(begin - 1)),
            None => Some(frontier),
        };
        let Some(watermark) = watermark else {
            return;
        };
        self.remove_open_where(|_, entry| {
            if entry.converted_for != Some(key) {
                return false;
            }
            entry
                .abandon
                .is_some_and(|staged| staged.ordinal <= frontier)
                || entry.end.is_some_and(|staged| staged.ordinal <= watermark)
        });
    }

    /// Collect one quantum over the Session's retained drain: every
    /// consumed record, journal or ordinary, takes the next checked
    /// ordinal in delivery order through the one dispatch poll, with the
    /// checked fault read before and after and the drain's malformed
    /// and discard deltas. The collection's drain domain is read from
    /// the drain itself and CHECKED against the Session binding (an
    /// unbound drain consumes nothing, even presented first; the seal
    /// refuses foreign-drain audits per key), and H0's post-quantum
    /// allocation watermark rides along for H3 coverage. Collection
    /// stages wire truth only; the seal audits this evidence before
    /// any model input. Collection never pins: only
    /// [`JournalAdapter::bind_session_drain`] establishes bindings.
    ///
    /// DISCARD observability: the patched Aya reader counts consumed
    /// kernel-discarded reservations (see the ring-reader patch: both
    /// `next` and `next_before` funnel discards through the counting
    /// consume), and this collection audits the per-collection delta.
    /// A spanned discard voids the seal directly; the fault invariant
    /// (every discarded journal reservation raises the checked fault
    /// before discard; native contract, activation-gated) stays as
    /// defense in depth behind it.
    pub(crate) fn collect_from_drain<S: crate::events::RecordSource>(
        &mut self,
        drain: &mut crate::events::EventDrain<S>,
        descriptors: &[p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
             MAX_DESCRIPTORS as usize],
        quantum: Option<usize>,
        fault: &impl FaultEpoch,
        h0_allocated_below: u64,
    ) -> JournalCollection {
        // Session-bound authority: the drain's EVENTS-map identity
        // must be bound to an attested domain before this collection;
        // an unbound drain consumes nothing (its audit refuses at
        // seal), even when presented first. Collection checks the
        // binding but never establishes it. No caller label names the
        // domain.
        let drain_domain = drain.domain_id();
        if !self
            .drain_pins
            .values()
            .any(|pinned| *pinned == drain_domain)
        {
            // A refused collect still reports its fault read honestly:
            // an unreadable cell voids at seal like any other tick.
            let (fault_before, fault_error) = match fault.fault_epoch() {
                Ok(epoch) => (epoch, None),
                Err(error) => (0, Some(error)),
            };
            return JournalCollection {
                ingested: 0,
                ordinary: 0,
                malformed_delta: 0,
                discarded_delta: 0,
                counter_error: false,
                resource_refused: false,
                fault_before,
                fault_after: fault_before,
                fault_error,
                drain_domain,
                h0_allocated_below,
            };
        }
        let fault_before = match fault.fault_epoch() {
            Ok(epoch) => epoch,
            Err(error) => {
                return JournalCollection {
                    ingested: 0,
                    ordinary: 0,
                    malformed_delta: 0,
                    discarded_delta: 0,
                    counter_error: false,
                    resource_refused: false,
                    fault_before: 0,
                    fault_after: 0,
                    fault_error: Some(error),
                    drain_domain,
                    h0_allocated_below,
                };
            }
        };
        let malformed_before = drain.malformed();
        let discarded_before = drain.discarded();
        // One ordered staging vec shared by both consumers: delivery
        // order is ordinal order across forms.
        let staged = std::cell::RefCell::new(Vec::new());
        drain.poll_dispatched_records(
            quantum,
            descriptors,
            |decoded| {
                staged
                    .borrow_mut()
                    .push(JournalIngestItem::Ordinary(decoded));
                std::ops::ControlFlow::Continue(())
            },
            |record| {
                staged.borrow_mut().push(JournalIngestItem::Journal(record));
                std::ops::ControlFlow::Continue(())
            },
        );
        let mut ingested = 0;
        let mut ordinary = 0;
        for item in staged.take() {
            match item {
                JournalIngestItem::Journal(_) => ingested += 1,
                JournalIngestItem::Ordinary(_) => ordinary += 1,
            }
            self.ingest_any(item);
        }
        let (fault_after, fault_error) = match fault.fault_epoch() {
            Ok(epoch) => (epoch, None),
            Err(error) => (fault_before, Some(error)),
        };
        // The production joint tick passes H0's post-quantum allocation
        // counter (never zero: the counter starts at one). A zero
        // watermark is the test-only joint-quantum fiction: H0 minted
        // exactly the consumed records, in order.
        let h0_allocated_below = if h0_allocated_below == 0 {
            self.consumed_through + 1
        } else {
            h0_allocated_below
        };
        JournalCollection {
            ingested,
            ordinary,
            malformed_delta: drain.malformed().saturating_sub(malformed_before),
            discarded_delta: drain.discarded().saturating_sub(discarded_before),
            counter_error: false,
            resource_refused: false,
            fault_before,
            fault_after,
            fault_error,
            drain_domain,
            h0_allocated_below,
        }
    }

    /// Stop: refuse all future ingest, seals and attestations; invalidate
    /// every key with tracked (converted-but-unsettled) calls and refuse
    /// those incarnations permanently. Quiet keys keep their sealed
    /// history but seal nothing further. Late provider effects after stop
    /// meet a refused incarnation, never a rebootstrap.
    ///
    /// The terminal stop runs the same resumable stop cursor an
    /// H3-exhausted audit defers, to completion (any earlier deferred
    /// rejection finishes first, in decision order).
    pub(crate) fn stop(&mut self, model: &mut ObjectSemantics) -> ObjectEffects {
        self.stopped = true;
        let ticket = self.issue_rejection(RecoveryMode::Stop, false, None);
        let mut unlimited = usize::MAX;
        assert!(self.drive_rejections(model, &mut unlimited));
        self.take_rejection(ticket)
            .map(|done| done.effects)
            .unwrap_or_default()
    }
}

/// Legacy single-domain algorithm driver. It remains only under cfg(test)
/// for existing wire/model controls. Production collection, audit, all-domain
/// delivery and delayed acknowledgement require the owned joint audit frame.
#[cfg(test)]
#[allow(dead_code)] // Legacy algorithm driver; production requires the owned audit frame.
pub(crate) struct JointSealTick<'a, S, F, H> {
    adapter: &'a mut JournalAdapter,
    model: &'a mut ObjectSemantics,
    drain: &'a mut crate::events::EventDrain<S>,
    descriptors:
        &'a [p11scope_ebpf_common::object_wire::ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    fault: &'a F,
    finalizer: &'a mut H,
    attachment: &'a crate::attach::AttachedSemanticSet,
    producers: &'a crate::attach::SessionDrainProducers,
}

#[cfg(test)]
#[allow(dead_code)] // As above.
impl<'a, S, F, H> JointSealTick<'a, S, F, H>
where
    S: crate::events::RecordSource,
    F: FaultEpoch,
    H: H3FinalizerPort,
{
    /// Wire one Session's journal quantum: its adapter, model, retained
    /// drain, frozen descriptors, fault cell, H3 finalizer, sealed
    /// attachment (the closure generation's observed source) and
    /// retained drain producers (the grant's observed source).
    #[allow(clippy::too_many_arguments)] // Every quantum producer is injected, none supplied.
    pub(crate) fn wire(
        adapter: &'a mut JournalAdapter,
        model: &'a mut ObjectSemantics,
        drain: &'a mut crate::events::EventDrain<S>,
        descriptors: &'a [p11scope_ebpf_common::object_wire::ObjectDescriptorWire;
                MAX_DESCRIPTORS as usize],
        fault: &'a F,
        finalizer: &'a mut H,
        attachment: &'a crate::attach::AttachedSemanticSet,
        producers: &'a crate::attach::SessionDrainProducers,
    ) -> Self {
        Self {
            adapter,
            model,
            drain,
            descriptors,
            fault,
            finalizer,
            attachment,
            producers,
        }
    }

    /// One joint quantum: install the observed closure, mint and bind
    /// the Session drain grant, collect, take, audit, seal (pulling
    /// one fresh birth observation), then forward the seal's void
    /// report (if any) to the finalizer before returning. The closure
    /// generation is observed from the sealed attachment for both the
    /// install and the audit — never supplied. `admitted` is the
    /// Session loop's H3-admitted call for this quantum: the grant
    /// mints from the retained producers plus this admission, so a
    /// foreign admission refuses the quantum before anything is
    /// collected. `h0_allocated_below` is H0's post-quantum allocation
    /// counter (production; tests pass the joint-quantum fiction 0).
    pub(crate) fn tick(
        &mut self,
        quantum: Option<usize>,
        h0_allocated_below: u64,
        bootstrap: &BootstrapReceipt,
        admitted: &AdmittedInstanceCall,
        births: &mut impl BirthEvidenceSource,
    ) -> Result<SealSuccess, SealFailure> {
        let observed = self.attachment.generation();
        let _ = self
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(self.attachment));
        // The joint-tick mint: the grant mints from the Session's
        // retained producers plus this quantum's admission, and binds
        // before the first collection. A foreign admission, an
        // unattested domain, or a conflicting rebind refuses the
        // quantum here — one Session's history never collects, let
        // alone seals, under another's key.
        let grant = match SessionDrainGrant::observe(self.producers, admitted) {
            Ok(grant) => grant,
            Err(_) => return Err(self.adapter.failure(JournalGap::DrainMismatch)),
        };
        if self.adapter.bind_session_drain(&grant).is_err() {
            return Err(self.adapter.failure(JournalGap::DrainMismatch));
        }
        let collection = self.adapter.collect_from_drain(
            self.drain,
            self.descriptors,
            quantum,
            self.fault,
            h0_allocated_below,
        );
        self.seal_collection(collection, observed, bootstrap, births)
    }

    /// Seal the SAME previously collected quantum after genuine H0/H3
    /// disposition. This path never polls EVENTS, accepts no scalar H0
    /// watermark and leaves a pending/foreign quantum owned by the caller.
    pub(crate) fn tick_collected(
        &mut self,
        retained: &mut Option<joint_driver::RawJointQuantum>,
        bootstrap: &BootstrapReceipt,
        admitted: &AdmittedInstanceCall,
        births: &mut impl BirthEvidenceSource,
    ) -> Result<SealSuccess, SealFailure> {
        let Some(raw) = retained.as_ref() else {
            return Err(self.adapter.failure(JournalGap::BoundNotReady));
        };
        if let Err(refusal) = raw.ready_for_ingest(self.adapter, self.producers) {
            let gap = if refusal == joint_driver::RawQuantumRefusal::H0Undelivered {
                JournalGap::H3Pending
            } else {
                JournalGap::DrainMismatch
            };
            return Err(self.adapter.failure(gap));
        }
        let grant = SessionDrainGrant::observe(self.producers, admitted)
            .map_err(|_| self.adapter.failure(JournalGap::DrainMismatch))?;
        self.adapter
            .bind_session_drain(&grant)
            .map_err(|_| self.adapter.failure(JournalGap::DrainMismatch))?;
        let observed = self.attachment.generation();
        let _ = self
            .adapter
            .install_closure_grant(&SessionClosureGrant::observe(self.attachment));
        let raw = retained.take().expect("checked retained quantum");
        let collection = match raw.ingest(self.adapter, self.producers, &grant) {
            Ok(collection) => collection,
            Err((raw, _)) => {
                *retained = Some(raw);
                return Err(self.adapter.failure(JournalGap::DrainMismatch));
            }
        };
        self.seal_collection(collection.into_collection(), observed, bootstrap, births)
    }

    fn seal_collection(
        &mut self,
        collection: JournalCollection,
        observed: u64,
        bootstrap: &BootstrapReceipt,
        births: &mut impl BirthEvidenceSource,
    ) -> Result<SealSuccess, SealFailure> {
        let audit = JournalAuditReceipt::collect(&collection, self.finalizer, observed);
        let frontier = self.adapter.consumed_frontier();
        let outcome = self
            .adapter
            .seal(self.model, &audit, bootstrap, frontier, births, self.fault);
        if let Err(failure) = &outcome
            && let Some(voided) = failure.h3_voided
        {
            self.finalizer.acknowledge_h3_void(H3VoidAcknowledgement {
                producers: self.producers.clone(),
                voided_below: voided,
            });
        }
        outcome
    }
}

#[cfg(test)]
pub(crate) mod tests;
