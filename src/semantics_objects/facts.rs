//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects.rs

use super::*;

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// A captured handle argument: absent, a validated nonzero word, or
/// unreadable. Never an overloaded `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandleInput<T> {
    Absent,
    Value(T),
    Unreadable,
}

/// Captured mechanism evidence (`capture::MECHANISM_*` vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MechanismEvidence {
    NotCaptured,
    Null,
    Unreadable,
    Value(u64),
}

/// One returned-handle slot of a completed call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResultSlot {
    NotCaptured,
    Handle(ObjectHandle),
    Unreadable,
}

/// The bounded `C_FindObjects` output (at most eight handles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FindResult {
    NotCaptured,
    Unreadable,
    Handles {
        handles: [Option<ObjectHandle>; MAX_FIND_HANDLES],
        truncated: bool,
    },
}

impl FindResult {
    /// Keeps at most eight handles; more marks the result truncated.
    pub(crate) fn handles(found: &[ObjectHandle]) -> Self {
        let mut handles = [None; MAX_FIND_HANDLES];
        for (slot, handle) in handles.iter_mut().zip(found) {
            *slot = Some(*handle);
        }
        Self::Handles {
            handles,
            truncated: found.len() > MAX_FIND_HANDLES,
        }
    }
}

/// A finite classified attribute value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldValue {
    Scalar(u16),
    Curve(SafeCurve),
}

/// One query outcome per field (latest status, distinct from validity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryStatus {
    NotQueried,
    Established,
    Unavailable,
    SizeOnly,
    Unsupported,
    Malformed,
    /// The selector is outside the allowlist: no value is retained.
    Excluded,
}

/// One attribute observation, classified at construction through the
/// Task 1 policy classifiers. Raw words are never retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttrObservation {
    pub(super) kind: Option<SafeAttributeKind>,
    pub(super) status: QueryStatus,
    pub(super) value: Option<FieldValue>,
}

impl AttrObservation {
    /// A scalar (or one-byte token) result, validated by exact selector,
    /// target-width length and full-width value membership.
    #[cfg(test)]
    pub(crate) fn scalar(selector: u64, len: u64, value: u64, layout: LinuxLayout) -> Self {
        let Some(kind) = safe_attribute_kind(selector) else {
            return Self::excluded();
        };
        if kind == SafeAttributeKind::EcParams || !valid_safe_attribute_length(kind, len, layout) {
            return Self::with_status(kind, QueryStatus::Malformed);
        }
        match classify_attribute_scalar(kind, value) {
            Some(exact) => Self {
                kind: Some(kind),
                status: QueryStatus::Established,
                value: Some(FieldValue::Scalar(exact)),
            },
            None => Self::with_status(kind, QueryStatus::Unsupported),
        }
    }

    /// A complete EC parameter encoding, by exact byte equality only.
    #[cfg(test)]
    pub(crate) fn curve(selector: u64, bytes: &[u8], layout: LinuxLayout) -> Self {
        let Some(kind) = safe_attribute_kind(selector) else {
            return Self::excluded();
        };
        if kind != SafeAttributeKind::EcParams
            || !valid_safe_attribute_length(kind, bytes.len() as u64, layout)
        {
            return Self::with_status(kind, QueryStatus::Malformed);
        }
        match classify_ec_params(bytes) {
            Some(curve) => Self {
                kind: Some(kind),
                status: QueryStatus::Established,
                value: Some(FieldValue::Curve(curve)),
            },
            None => Self::with_status(kind, QueryStatus::Unsupported),
        }
    }

    /// `CK_UNAVAILABLE_INFORMATION` or otherwise unreadable value.
    #[cfg(test)]
    pub(crate) fn unavailable(selector: u64) -> Self {
        match safe_attribute_kind(selector) {
            Some(kind) => Self::with_status(kind, QueryStatus::Unavailable),
            None => Self::excluded(),
        }
    }

    /// A null value pointer: size only, never a value.
    #[cfg(test)]
    pub(crate) fn size_only(selector: u64) -> Self {
        match safe_attribute_kind(selector) {
            Some(kind) => Self::with_status(kind, QueryStatus::SizeOnly),
            None => Self::excluded(),
        }
    }

    /// A wire-classified cell from a validated journal attribute list: the
    /// kind/status/value already passed the finite wire validator, so this
    /// maps them onto model query truth without re-reading the target. A
    /// `None` kind (absent selector) retains nothing, however the status
    /// reads: an uninterpretable cell is excluded, never invented.
    pub(crate) fn classified(
        kind: Option<SafeAttributeKind>,
        status: QueryStatus,
        value: Option<FieldValue>,
    ) -> Self {
        match kind {
            Some(kind) => Self {
                kind: Some(kind),
                status,
                value,
            },
            None => Self::excluded(),
        }
    }

    #[cfg(test)]
    pub(crate) fn status(&self) -> QueryStatus {
        self.status
    }

    pub(super) fn excluded() -> Self {
        Self {
            kind: None,
            status: QueryStatus::Excluded,
            value: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_status(kind: SafeAttributeKind, status: QueryStatus) -> Self {
        Self {
            kind: Some(kind),
            status,
            value: None,
        }
    }
}

/// At most eight observations from one template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AttributeList {
    pub(super) items: [Option<AttrObservation>; MAX_TEMPLATE_ATTRIBUTES],
    /// The template carried more than the eight retained cells
    /// (controller KEYMETA-T1 rulings 2026-11-16, ruling 2): the
    /// wire TRUNCATED bit, plumbed through promotion. Observed
    /// cells still promote as facts; nothing is inferred from the
    /// unobserved tail, and fields not seen carry the truncation
    /// reason. Pinned by the nine-slot s2s3 twins.
    pub(super) truncated: bool,
    /// The probe only partly read this template (fix round 4): the
    /// wire HEADER_READ_FAILURE or INVALID_SPAN bit, plumbed
    /// through promotion. Observed cells still promote as facts;
    /// fields not seen carry the partly-read reason, which keeps
    /// precedence over truncation (the truncation string would
    /// claim the first eight were captured).
    pub(super) partly_read: bool,
}

impl AttributeList {
    pub(crate) fn new(observations: &[AttrObservation]) -> Self {
        let mut items = [None; MAX_TEMPLATE_ATTRIBUTES];
        for (slot, observation) in items.iter_mut().zip(observations) {
            *slot = Some(*observation);
        }
        Self {
            items,
            truncated: observations.len() > MAX_TEMPLATE_ATTRIBUTES,
            partly_read: false,
        }
    }

    /// Journal decode: the wire TRUNCATED and read-failure bits ride
    /// beside the retained first eight cells (the slice never holds
    /// more than eight past the validator, so the bits — not the
    /// length — carry the verdict here).
    pub(crate) fn with_flags(
        observations: &[AttrObservation],
        truncated: bool,
        partly_read: bool,
    ) -> Self {
        let mut list = Self::new(observations);
        list.truncated = list.truncated || truncated;
        list.partly_read = partly_read;
        list
    }

    pub(crate) fn truncated(&self) -> bool {
        self.truncated
    }

    pub(crate) fn partly_read(&self) -> bool {
        self.partly_read
    }

    pub(super) fn observations(&self) -> impl Iterator<Item = &AttrObservation> {
        self.items.iter().flatten()
    }
}

/// One call's reference entry evidence.
#[derive(Debug, Clone)]
pub(crate) struct OriginFact {
    pub(crate) domain: ObjectDomain,
    pub(crate) cut: RefCut,
    pub(crate) key: CallKey,
    /// Checked entry observation time (nanoseconds).
    pub(crate) entry_ns: u64,
    /// Frozen standard function catalog ID.
    pub(crate) function: u32,
    pub(crate) session: HandleInput<SessionHandle>,
    /// Positional per descriptor `input_args`.
    pub(crate) inputs: [HandleInput<ObjectHandle>; MAX_INPUT_HANDLES],
    /// Positional per descriptor `template_args` (requested facts only).
    pub(crate) requested: [Option<AttributeList>; 2],
    /// Entry-time mechanism evidence (Derive result-protocol guard).
    pub(crate) entry_mechanism: MechanismEvidence,
    /// Slot/token scope evidence (OpenSession, CloseAllSessions).
    pub(crate) scope: SlotScope,
    /// Entry-time S1 output-pointer decision (encapsulation query
    /// guard): only a positively non-null decision authorizes an
    /// encapsulation output. Finite class only, never an address.
    pub(crate) entry_output: OutputEvidence,
    /// Native thread identity at entry (kernel pid_tgid, already
    /// captured on the journal BEGIN): privileged internal
    /// correlation only, never rendered. Proves same-thread nesting
    /// for same-thread nested re-entry (controller ruling
    /// v080-nss-ec-double R2, 2026-11-21).
    pub(crate) thread: u64,
}

/// Captured S1 output-pointer decision (`capture::OUTPUT_*`
/// vocabulary): null/unreadable/not-captured decisions authorize no
/// KEM output. Carries no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputEvidence {
    NotCaptured,
    Null,
    Unreadable,
    NonNull,
}

/// One call's matched reference completion evidence.
#[derive(Debug, Clone)]
pub(crate) struct CompletedFact {
    pub(crate) cut: RefCut,
    pub(crate) end_ns: u64,
    pub(crate) rv: u64,
    /// Existing guarded return-time mechanism capture.
    pub(crate) return_mechanism: MechanismEvidence,
    pub(crate) results: [ResultSlot; MAX_RESULT_HANDLES],
    pub(crate) session_out: HandleInput<SessionHandle>,
    pub(crate) found: FindResult,
    pub(crate) attributes: Option<AttributeList>,
    /// Native thread identity at return (kernel pid_tgid, already
    /// captured on the journal END payload): privileged internal
    /// correlation only, never rendered. The entry/return pair
    /// proves the call stayed on one thread (controller ruling
    /// v080-nss-ec-double R2, 2026-11-21).
    pub(crate) thread: u64,
}

/// An opaque scoped monotonic reference frontier. Its producer states that
/// every affecting begin, due outcome, boundary and loss through `frontier`
/// is represented, with still-open calls listed explicitly. An optional
/// bootstrap cut states that every call in progress at that cut which could
/// affect the scope is represented.
#[derive(Clone)]
pub(crate) struct CompleteInputPrefix {
    pub(super) domain: ObjectDomain,
    pub(super) frontier: RefCut,
    pub(super) open: Vec<CallKey>,
    pub(super) bootstrap: Option<RefCut>,
}

impl fmt::Debug for CompleteInputPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompleteInputPrefix")
            .field("open_calls", &self.open.len())
            .field("bootstrap", &self.bootstrap.is_some())
            .finish_non_exhaustive()
    }
}

impl CompleteInputPrefix {
    /// Reference-evidence boundary: explicit test histories only. The open
    /// list is bounded by the pending-call budget at use.
    #[cfg(test)]
    pub(crate) fn reference(
        domain: ObjectDomain,
        frontier: RefCut,
        open: &[CallKey],
        bootstrap: Option<RefCut>,
    ) -> Self {
        Self {
            domain,
            frontier,
            open: open.to_vec(),
            bootstrap,
        }
    }

    /// Sealed production mint: only the journal child calls this, with a
    /// sealed prefix whose audit already passed. No raw ordinal list mints
    /// a prefix.
    pub(in crate::semantics_objects) fn sealed(prefix: &journal::SealedObjectPrefix) -> Self {
        prefix.prefix()
    }

    /// Part-wise construction for the sealed prefix above. Module-family
    /// only; every production caller goes through the sealed prefix.
    /// A continuation seal carries no bootstrap: the model keeps its
    /// floor and no new authority is claimed or refused.
    pub(in crate::semantics_objects) fn from_sealed_parts(
        domain: ObjectDomain,
        frontier: u64,
        open: &[CallKey],
        bootstrap: Option<u64>,
    ) -> Self {
        Self {
            domain,
            frontier: RefCut(frontier),
            open: open.to_vec(),
            bootstrap: bootstrap.map(RefCut),
        }
    }
}

/// The scope an explicit reference boundary affects.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AffectedScope {
    /// Unlocalizable: every domain.
    Capture,
    Domain(ObjectDomain),
    Session(ObjectDomain, SessionHandle),
    Slot(ObjectDomain, SlotScope),
}

// ---------------------------------------------------------------------------
// Effects and projection
// ---------------------------------------------------------------------------

/// The six creation families with accepted result protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreationFamily {
    Create,
    Copy,
    Generate,
    GeneratePair,
    Derive,
    Unwrap,
    Encapsulate,
    Decapsulate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    Closed,
    Uncertain(ObjectGap),
}

/// One finite transition result. Public IDs and reasons only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjectEffect {
    SessionOpened {
        call: CallToken,
        session: SessionIncarnation,
    },
    SessionFirstObserved {
        call: CallToken,
        session: SessionIncarnation,
    },
    SessionEnded {
        session: SessionIncarnation,
        end: SessionEnd,
    },
    Created {
        call: CallToken,
        slot: u8,
        object: ObjectId,
        session: SessionIncarnation,
    },
    FirstObserved {
        call: CallToken,
        object: ObjectId,
        session: SessionIncarnation,
    },
    Referenced {
        call: CallToken,
        object: ObjectId,
        key_use: bool,
        /// The joined call-input ordinal (H9): minted at the qualified
        /// positional join, never reconstructed from emission order.
        /// `None` for found-handle references, which join no input.
        input: Option<u8>,
        /// Metadata presence frozen at the join (H9): routing delay
        /// between the join and receipt assembly cannot backfill an
        /// earlier use.
        metadata: KeyMetadataFlags,
        /// The resolved combined label at the join (own established
        /// or pair-inherited size).
        label: Option<KeyLabel>,
        /// The established key-type code at the join (keymeta §4.5
        /// left side): `Some` when the view's key type is an
        /// established non-conflicting scalar, even without the size
        /// or curve that a combined label needs.
        key_type: Option<u16>,
        /// Whether attribution was valid at the join.
        attribution_valid: bool,
        /// Whether the view's origin is first-observed (DEMO-4 late
        /// attach): the object's creation/lookup predates the
        /// observed window, so an unestablished type stays an honest
        /// per-key `unknown`, never a dropped row.
        first_observed: bool,
    },
    Destroyed {
        call: CallToken,
        object: ObjectId,
    },
    AccessEnded {
        object: ObjectId,
        reason: ObjectGap,
    },
    Retired {
        object: ObjectId,
        reason: ObjectGap,
    },
    MetadataEstablished {
        call: CallToken,
        object: ObjectId,
    },
    MetadataConflict {
        call: CallToken,
        object: ObjectId,
        field: SafeAttributeKind,
    },
    MetadataInvalidated {
        object: ObjectId,
        reason: ObjectGap,
    },
    Downgraded {
        object: ObjectId,
        reason: ObjectGap,
    },
    /// The call's object/session join stays unknown.
    Unresolved {
        call: CallToken,
        reason: ObjectGap,
    },
    /// A PENDING origin END minted deferred origin custody (6.07b): the
    /// frozen receipt vector (possibly empty — unknown stays unknown)
    /// is retained under the origin ticket until the completion quantum
    /// redeems it or a death path disposes it. Emitted even with zero
    /// frozen inputs; absent when mint was impossible.
    DeferredMinted {
        call: CallToken,
    },
    Gap {
        reason: ObjectGap,
    },
}

/// Effects of one transition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ObjectEffects {
    pub(crate) effects: Vec<ObjectEffect>,
}

impl ObjectEffects {
    pub(super) fn push(&mut self, effect: ObjectEffect) {
        self.effects.push(effect);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionOrigin {
    Opened,
    FirstObserved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionState {
    Live,
    Closed,
    Ended(ObjectGap),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionView {
    pub(crate) id: SessionIncarnation,
    pub(crate) origin: SessionOrigin,
    pub(crate) scope_known: bool,
    pub(crate) state: SessionState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewOrigin {
    Created(CreationFamily),
    FirstObserved,
}

/// Creation is observed within its call interval; never physical age.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Birth {
    Observed { start_ns: u64, end_ns: u64 },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lifetime {
    Live,
    /// Proven destruction of this exact observation.
    Destroyed,
    /// This view's access proven ended (no physical-lifetime claim).
    AccessEnded(ObjectGap),
    /// Continuity unknown; observation retained.
    Retired(ObjectGap),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Attribution {
    Valid,
    Downgraded(ObjectGap),
}
