//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/state.rs

use super::*;

/// The finite call vocabulary the model accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallKind {
    Object(ObjectAction),
    Lifecycle(u8),
    /// Effect-neutral S1 operation: participates in ordering, overlap, loss
    /// and replay, but applies no object, session-lifecycle or metadata
    /// effect. See the frozen vocabulary in the journal child.
    Neutral,
}

/// Terminal outcome classes. Never one overloaded "failure".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ok,
    /// GetAttributeValue's partial-result return codes.
    Partial,
    Pending,
    /// Ordinary ordered failure: no effect, no new epoch.
    Failed,
    InvalidHandle,
    SessionInvalid,
    /// Potentially partial or unlocalized effect.
    Ambiguous,
}

impl Outcome {
    pub(super) fn success_like(self) -> bool {
        matches!(self, Self::Ok | Self::Partial)
    }

    /// Could this call have changed object/session state?
    pub(super) fn may_affect(self) -> bool {
        matches!(
            self,
            Self::Ok | Self::Partial | Self::Pending | Self::Ambiguous
        )
    }
}

pub(super) fn classify(rv: u64, kind: CallKind, malformed: bool) -> Outcome {
    if malformed {
        return Outcome::Ambiguous;
    }
    let rv = CkRv(rv);
    if rv == CkRv::OK {
        return Outcome::Ok;
    }
    if rv == CkRv::PENDING {
        return Outcome::Pending;
    }
    if kind == CallKind::Object(ObjectAction::GetAttributes)
        && (rv == CkRv::ATTRIBUTE_SENSITIVE
            || rv == CkRv::ATTRIBUTE_TYPE_INVALID
            || rv == CkRv::BUFFER_TOO_SMALL)
    {
        return Outcome::Partial;
    }
    if rv == CkRv::OBJECT_HANDLE_INVALID
        || rv == CkRv::KEY_HANDLE_INVALID
        || rv == CkRv::WRAPPING_KEY_HANDLE_INVALID
        || rv == CkRv::UNWRAPPING_KEY_HANDLE_INVALID
    {
        return Outcome::InvalidHandle;
    }
    if rv == CkRv::SESSION_CLOSED || rv == CkRv::SESSION_HANDLE_INVALID {
        return Outcome::SessionInvalid;
    }
    if rv == CkRv::GENERAL_ERROR
        || rv == CkRv::DEVICE_ERROR
        || rv == CkRv::DEVICE_MEMORY
        || rv == CkRv::DEVICE_REMOVED
        || rv == CkRv::TOKEN_NOT_PRESENT
        || rv == CkRv::CRYPTOKI_NOT_INITIALIZED
    {
        return Outcome::Ambiguous;
    }
    Outcome::Failed
}

/// Classify one observed return for the given catalog function. This is
/// the single mapping both settlement and the journal's unclaimable
/// original disposal gate read: an unknown function is never assumed
/// harmless, and `malformed` stays the caller's exact evidence.
pub(crate) fn return_class(function: u32, rv: u64, malformed: bool) -> Outcome {
    match call_kind(function) {
        Some(kind) => classify(rv, kind, malformed),
        None => Outcome::Ambiguous,
    }
}

/// Whether one observed return leaves no lifecycle or object effect the
/// model would apply: `Ok`, `Partial` (`GetAttributes`) and a plain
/// `Failed`. `InvalidHandle`, `SessionInvalid`, `Pending` and `Ambiguous`
/// (which includes `CKR_CRYPTOKI_NOT_INITIALIZED`, evidence of an unseen
/// finalization) carry negative authority or a possible effect. This is the
/// single rule every disposal that drops a call's observed return reads:
/// the unclaimable-original disposal and the per-call abandonment disposal.
pub(crate) fn return_leaves_no_lifecycle_effect(function: u32, rv: u64) -> bool {
    matches!(
        return_class(function, rv, false),
        Outcome::Ok | Outcome::Partial | Outcome::Failed
    )
}

/// Whether the model accepts a canonical function ordinal at all
/// (object, lifecycle or neutral): the journal's modeled-affecting test.
pub(in crate::semantics_objects) fn is_modeled_function(function: u32) -> bool {
    call_kind(function).is_some()
}

pub(super) fn call_kind(function: u32) -> Option<CallKind> {
    if let Some(descriptor) = object_descriptor(function) {
        return Some(CallKind::Object(descriptor.action));
    }
    if super::super::journal::is_neutral_function(function) {
        return Some(CallKind::Neutral);
    }
    let name = pkcs11_module::function_name(function as usize)?;
    let slot = crate::kinds::descriptor(name)?;
    match slot.lifecycle {
        lifecycle::OPEN_SESSION
        | lifecycle::CLOSE_SESSION
        | lifecycle::CLOSE_ALL_SESSIONS
        | lifecycle::FINALIZE
        | lifecycle::LOGIN
        | lifecycle::LOGOUT
        | lifecycle::FIND_INIT
        | lifecycle::FIND_FINAL
        | lifecycle::SESSION_CANCEL
        | lifecycle::CRYPTOKI_INITIALIZE => Some(CallKind::Lifecycle(slot.lifecycle)),
        _ => None,
    }
}
