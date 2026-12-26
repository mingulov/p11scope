//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Function name → semantic kind. Drives which arguments the BPF programs
//! may read. Anything unrecognized is OTHER (no argument capture), and an
//! aliased slot whose names disagree degrades to OTHER: reading the wrong
//! argument shape could touch a PIN pointer, so ambiguity never guesses.

use p11scope_ebpf_common::object_policy::ObjectCaptureDescriptor;
use p11scope_ebpf_common::{
    MAX_DESCRIPTORS, SlotSemantics, direct, lifecycle, operation, semantic_flags, transition,
};
use std::collections::HashMap;
use std::sync::LazyLock;

/// Position of a standard function in the pinned catalog. Plan builds ask for
/// every entry of every mapped provider, so this is an index, not a walk.
pub fn function_id(name: &str) -> Option<u32> {
    static INDEX: LazyLock<HashMap<&'static str, u32>> = LazyLock::new(|| {
        pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
            .zip(0..)
            .map(|(field, index)| (field.name, index))
            .collect()
    });
    INDEX.get(name).copied()
}

/// The calls of one operation. They get a place together or not at all, so
/// an Init is never kept without what follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Family {
    Sign,
    Verify,
    Encrypt,
    Decrypt,
    Digest,
    Find,
    // The message and signature-verification calls are operations of their
    // own: a full library must not drop `C_Sign` because these do not fit.
    MessageEncrypt,
    MessageDecrypt,
    MessageSign,
    MessageVerify,
    VerifySignature,
}

/// How much a function matters when a library has more functions than there
/// are places, most important first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Importance {
    /// Start, end, tokens, sessions and logins.
    Lifecycle,
    /// A crypto operation or an object search of several calls.
    Operation(Family),
    /// A key or object operation of one call.
    Single,
    Other,
}

/// The importance of every function of the catalogue. `None` is a name the
/// catalogue does not have.
pub(crate) fn importance(name: &str) -> Option<Importance> {
    use Importance::{Lifecycle, Operation, Other, Single};
    Some(match name {
        "C_Initialize" | "C_Finalize" | "C_GetSlotList" | "C_GetSlotInfo" | "C_GetTokenInfo"
        | "C_OpenSession" | "C_CloseSession" | "C_CloseAllSessions" | "C_GetSessionInfo"
        | "C_Login" | "C_LoginUser" | "C_Logout" | "C_GetMechanismList" | "C_GetMechanismInfo"
        | "C_GenerateRandom" => Lifecycle,

        "C_SignInit"
        | "C_Sign"
        | "C_SignUpdate"
        | "C_SignFinal"
        | "C_SignRecoverInit"
        | "C_SignRecover"
        | "C_SignEncryptUpdate" => Operation(Family::Sign),
        "C_VerifyInit"
        | "C_Verify"
        | "C_VerifyUpdate"
        | "C_VerifyFinal"
        | "C_VerifyRecoverInit"
        | "C_VerifyRecover"
        | "C_DecryptVerifyUpdate" => Operation(Family::Verify),
        "C_EncryptInit" | "C_Encrypt" | "C_EncryptUpdate" | "C_EncryptFinal" => {
            Operation(Family::Encrypt)
        }
        "C_DecryptInit" | "C_Decrypt" | "C_DecryptUpdate" | "C_DecryptFinal" => {
            Operation(Family::Decrypt)
        }
        "C_DigestInit"
        | "C_Digest"
        | "C_DigestUpdate"
        | "C_DigestKey"
        | "C_DigestFinal"
        | "C_DigestEncryptUpdate"
        | "C_DecryptDigestUpdate" => Operation(Family::Digest),
        "C_FindObjectsInit" | "C_FindObjects" | "C_FindObjectsFinal" => Operation(Family::Find),
        "C_MessageEncryptInit"
        | "C_EncryptMessage"
        | "C_EncryptMessageBegin"
        | "C_EncryptMessageNext"
        | "C_MessageEncryptFinal" => Operation(Family::MessageEncrypt),
        "C_MessageDecryptInit"
        | "C_DecryptMessage"
        | "C_DecryptMessageBegin"
        | "C_DecryptMessageNext"
        | "C_MessageDecryptFinal" => Operation(Family::MessageDecrypt),
        "C_MessageSignInit" | "C_SignMessage" | "C_SignMessageBegin" | "C_SignMessageNext"
        | "C_MessageSignFinal" => Operation(Family::MessageSign),
        "C_MessageVerifyInit"
        | "C_VerifyMessage"
        | "C_VerifyMessageBegin"
        | "C_VerifyMessageNext"
        | "C_MessageVerifyFinal" => Operation(Family::MessageVerify),
        "C_VerifySignatureInit"
        | "C_VerifySignature"
        | "C_VerifySignatureUpdate"
        | "C_VerifySignatureFinal" => Operation(Family::VerifySignature),

        "C_GenerateKey"
        | "C_GenerateKeyPair"
        | "C_DeriveKey"
        | "C_WrapKey"
        | "C_UnwrapKey"
        | "C_WrapKeyAuthenticated"
        | "C_UnwrapKeyAuthenticated"
        | "C_EncapsulateKey"
        | "C_DecapsulateKey"
        | "C_GetAttributeValue"
        | "C_CreateObject"
        | "C_DestroyObject"
        | "C_SessionCancel" => Single,

        "C_GetInfo"
        | "C_GetFunctionList"
        | "C_GetInterfaceList"
        | "C_GetInterface"
        | "C_InitToken"
        | "C_InitPIN"
        | "C_SetPIN"
        | "C_GetOperationState"
        | "C_SetOperationState"
        | "C_CopyObject"
        | "C_GetObjectSize"
        | "C_SetAttributeValue"
        | "C_SeedRandom"
        | "C_GetFunctionStatus"
        | "C_CancelFunction"
        | "C_WaitForSlotEvent"
        | "C_GetSessionValidationFlags"
        | "C_AsyncComplete"
        | "C_AsyncGetID"
        | "C_AsyncJoin" => Other,
        _ => return None,
    })
}

/// Pure object-policy lookup through the canonical function ID. This does not
/// change the active capture descriptors or authorize a runtime read.
pub fn object_descriptor(
    name: &str,
) -> Option<p11scope_ebpf_common::object_policy::ObjectCaptureDescriptor> {
    p11scope_ebpf_common::object_policy::object_descriptor(function_id(name)?)
}

/// Fixed capture-independent descriptors. Index zero is count-only; each
/// canonical published function follows at `function_id(name) + 1`.
pub static DESCRIPTORS: LazyLock<[SlotSemantics; MAX_DESCRIPTORS as usize]> = LazyLock::new(|| {
    let mut descriptors = [SlotSemantics::COUNT_ONLY; MAX_DESCRIPTORS as usize];
    for (index, field) in pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
        .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
        .enumerate()
    {
        descriptors[index + 1] = descriptor(field.name)
            .unwrap_or_else(|| panic!("{} lacks a capture descriptor", field.name));
    }
    descriptors
});

/// Select one fixed descriptor for one static target. Unknown names and
/// conflicting aliases must remain count-only; agreeing aliases choose the
/// lowest canonical function id, independent of discovery ordering.
pub fn descriptor_index(names: &[String]) -> (u32, bool) {
    if names.is_empty() {
        return (0, false);
    }

    let mut index: Option<u32> = None;
    let mut selected = SlotSemantics::COUNT_ONLY;
    for name in names {
        let Some(function_id) = function_id(name) else {
            return (0, true);
        };
        let candidate = DESCRIPTORS[(function_id + 1) as usize];
        if let Some(previous) = index {
            if candidate != selected {
                return (0, true);
            }
            index = Some(previous.min(function_id + 1));
        } else {
            selected = candidate;
            index = Some(function_id + 1);
        }
    }
    (index.unwrap_or(0), false)
}

pub fn descriptor_slot(names: &[String]) -> (SlotSemantics, bool) {
    let (index, ambiguous) = descriptor_index(names);
    (DESCRIPTORS[index as usize], ambiguous)
}

/// Finite alias verdict for the object lane: S1 shapes and object protocols
/// must both agree, with a named reason otherwise. The production S1 path
/// (`descriptor_index`) is unchanged; this gates object facts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AliasAgreement {
    Agree,
    S1Ambiguous,
    ObjectDisagree,
}

/// Select one fixed descriptor for one static target, requiring exact S1
/// agreement (as `descriptor_index`) plus exact object-protocol agreement.
/// Equal S1 shapes with differing object protocols become count-only with
/// `ObjectDisagree`; attach-cookie encoding is unchanged.
pub fn descriptor_index_with_object_agreement(names: &[String]) -> (u32, AliasAgreement) {
    if names.is_empty() {
        return (0, AliasAgreement::Agree);
    }
    let mut index: Option<u32> = None;
    let mut selected: Option<(SlotSemantics, Option<ObjectCaptureDescriptor>)> = None;
    for name in names {
        let Some(function_id) = function_id(name) else {
            return (0, AliasAgreement::S1Ambiguous);
        };
        let candidate_s1 = DESCRIPTORS[(function_id + 1) as usize];
        let candidate_object = object_descriptor(name);
        match (&mut index, &mut selected) {
            (Some(previous), Some((s1, object))) => {
                if candidate_s1 != *s1 {
                    return (0, AliasAgreement::S1Ambiguous);
                }
                if candidate_object != *object {
                    return (0, AliasAgreement::ObjectDisagree);
                }
                *previous = (*previous).min(function_id + 1);
            }
            _ => {
                index = Some(function_id + 1);
                selected = Some((candidate_s1, candidate_object));
            }
        }
    }
    (index.unwrap_or(0), AliasAgreement::Agree)
}

/// One slot's agreed length shape (v0.8.0 keymeta Task 2): the S
/// cell plus its disjointness base, or the V scalar alone.
/// Positions only, like the evidence table; agrees on no read by
/// itself — attach routing decides the pair from this agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LengthShape {
    pub cell: u8,
    pub base: u8,
    pub scalar: u8,
}

/// Length shape of one function ordinal: the evidence row's
/// positions plus the S-row's disjointness base. A relay outer
/// (`C_VerifySignature`, `C_VerifySignatureFinal`: no position of
/// its own, a relayed nested V-scalar) carries [`RELAY_SHAPE`].
/// Unlisted, info and skewed rows (an S-row without a base) carry
/// none.
pub fn length_shape_for_ordinal(ordinal: u32) -> Option<LengthShape> {
    let Some(row) = p11scope_ebpf_common::evidence_table::evidence_position(ordinal) else {
        return p11scope_ebpf_common::evidence_table::length_relay_kind(ordinal)
            .map(|_| RELAY_SHAPE);
    };
    if row.info {
        return None;
    }
    let none = p11scope_ebpf_common::ARG_NONE;
    if row.length_cell_arg != none && row.length_scalar_arg == none {
        let base = p11scope_ebpf_common::evidence_table::length_buffer_base(ordinal);
        if base == none {
            return None;
        }
        Some(LengthShape {
            cell: row.length_cell_arg,
            base,
            scalar: none,
        })
    } else if row.length_scalar_arg != none && row.length_cell_arg == none {
        Some(LengthShape {
            cell: none,
            base: none,
            scalar: row.length_scalar_arg,
        })
    } else {
        None
    }
}

/// The relay outers' shape: no position at all, which no evidence
/// row produces (each carries exactly one), so a relay outer agrees
/// only with relay outers.
pub const RELAY_SHAPE: LengthShape = LengthShape {
    cell: p11scope_ebpf_common::ARG_NONE,
    base: p11scope_ebpf_common::ARG_NONE,
    scalar: p11scope_ebpf_common::ARG_NONE,
};

/// Length-position agreement across every name at one slot: all
/// names must resolve to the same length shape before the slot
/// links the length pair. Unknown names, names without a shape,
/// conflicting shapes and an empty set agree with nothing. The
/// existing S1/object alias verdict is unchanged and decided
/// separately; this gates the length pair only.
pub fn length_agreement(names: &[String]) -> Option<LengthShape> {
    if names.is_empty() {
        return None;
    }
    let mut agreed: Option<LengthShape> = None;
    for name in names {
        let shape = length_shape_for_ordinal(function_id(name)?)?;
        match agreed {
            Some(previous) if previous != shape => return None,
            Some(_) => {}
            None => agreed = Some(shape),
        }
    }
    agreed
}

fn session(operations: u16, transition: u8) -> SlotSemantics {
    SlotSemantics {
        operations,
        transition,
        session_arg: 0,
        ..SlotSemantics::COUNT_ONLY
    }
}

fn init(operation: u16, null_cancel: bool) -> SlotSemantics {
    SlotSemantics {
        operations: operation,
        transition: transition::INITIALIZE,
        semantic_flags: if null_cancel {
            semantic_flags::NULL_MECHANISM_CANCEL
        } else {
            0
        },
        session_arg: 0,
        mechanism_arg: 1,
        ..SlotSemantics::COUNT_ONLY
    }
}

fn lifecycle_only(action: u8) -> SlotSemantics {
    SlotSemantics {
        lifecycle: action,
        ..SlotSemantics::COUNT_ONLY
    }
}

fn direct_operation(kind: u8) -> SlotSemantics {
    SlotSemantics {
        direct: kind,
        session_arg: 0,
        mechanism_arg: 1,
        ..SlotSemantics::COUNT_ONLY
    }
}

fn with_template(mut value: SlotSemantics, template: u8, count: u8) -> SlotSemantics {
    value.template0_arg = template;
    value.template_count0_arg = count;
    value
}

fn with_output(mut value: SlotSemantics, output: u8) -> SlotSemantics {
    value.output_arg = output;
    value
}

/// Exact standard function name to capture/state descriptor. `None` is
/// reserved for names outside the shared published 104-slot inventory.
pub fn descriptor(name: &str) -> Option<SlotSemantics> {
    let value = match name {
        // P4-M2: every Initialize argument selector stays ARG_NONE
        // (argument 0 is not a session handle); only the lifecycle
        // tag is added, so S1 claims nothing new for the call.
        "C_Initialize" => lifecycle_only(lifecycle::CRYPTOKI_INITIALIZE),
        "C_GetInfo" | "C_GetFunctionList" | "C_GetSlotList" | "C_GetInterfaceList"
        | "C_GetInterface" => SlotSemantics::COUNT_ONLY,

        "C_Finalize" => lifecycle_only(lifecycle::FINALIZE),
        "C_GetSlotInfo" | "C_GetTokenInfo" | "C_GetMechanismList" | "C_GetMechanismInfo"
        | "C_InitToken" => SlotSemantics {
            slot_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_InitPIN"
        | "C_SetPIN"
        | "C_GetSessionInfo"
        | "C_GetOperationState"
        | "C_DestroyObject"
        | "C_GetObjectSize"
        | "C_SeedRandom"
        | "C_GenerateRandom"
        | "C_GetFunctionStatus"
        | "C_CancelFunction"
        | "C_GetSessionValidationFlags" => session(0, transition::NONE),

        "C_OpenSession" => SlotSemantics {
            lifecycle: lifecycle::OPEN_SESSION,
            slot_arg: 0,
            flags_arg: 1,
            output_arg: 4,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_CloseSession" => SlotSemantics {
            lifecycle: lifecycle::CLOSE_SESSION,
            session_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_CloseAllSessions" => SlotSemantics {
            lifecycle: lifecycle::CLOSE_ALL_SESSIONS,
            slot_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_SetOperationState" => SlotSemantics {
            lifecycle: lifecycle::SET_OPERATION_STATE,
            session_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_Login" | "C_LoginUser" => SlotSemantics {
            lifecycle: lifecycle::LOGIN,
            session_arg: 0,
            user_type_arg: 1,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_Logout" => SlotSemantics {
            lifecycle: lifecycle::LOGOUT,
            session_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },

        "C_CreateObject" | "C_FindObjectsInit" => {
            let lifecycle = if name == "C_FindObjectsInit" {
                lifecycle::FIND_INIT
            } else {
                0
            };
            let mut value = with_template(session(0, transition::NONE), 1, 2);
            value.lifecycle = lifecycle;
            value
        }
        "C_CopyObject" | "C_SetAttributeValue" => with_template(session(0, transition::NONE), 2, 3),
        "C_GetAttributeValue" => {
            let mut value = with_template(session(0, transition::NONE), 2, 3);
            value.semantic_flags |= semantic_flags::TEMPLATE0_TYPES_ONLY;
            value
        }
        "C_FindObjectsFinal" => SlotSemantics {
            lifecycle: lifecycle::FIND_FINAL,
            session_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_FindObjects" => SlotSemantics {
            lifecycle: lifecycle::FIND_OPERATION,
            session_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },

        "C_EncryptInit" => init(operation::ENCRYPT, true),
        "C_DecryptInit" => init(operation::DECRYPT, true),
        "C_DigestInit" => init(operation::DIGEST, true),
        "C_SignInit" => init(operation::SIGN, true),
        "C_SignRecoverInit" => init(operation::SIGN_RECOVER, true),
        "C_VerifyInit" => init(operation::VERIFY, true),
        "C_VerifyRecoverInit" => init(operation::VERIFY_RECOVER, true),

        "C_Encrypt" => with_output(
            session(operation::ENCRYPT, transition::FINISH_WITH_OUTPUT),
            3,
        ),
        "C_Decrypt" => with_output(
            session(operation::DECRYPT, transition::FINISH_WITH_OUTPUT),
            3,
        ),
        "C_Digest" => with_output(
            session(operation::DIGEST, transition::FINISH_WITH_OUTPUT),
            3,
        ),
        "C_Sign" => with_output(session(operation::SIGN, transition::FINISH_WITH_OUTPUT), 3),
        "C_SignRecover" => with_output(
            session(operation::SIGN_RECOVER, transition::FINISH_WITH_OUTPUT),
            3,
        ),
        "C_VerifyRecover" => with_output(
            session(operation::VERIFY_RECOVER, transition::FINISH_WITH_OUTPUT),
            3,
        ),
        "C_EncryptFinal" => with_output(
            session(operation::ENCRYPT, transition::FINISH_WITH_OUTPUT),
            1,
        ),
        "C_DecryptFinal" => with_output(
            session(operation::DECRYPT, transition::FINISH_WITH_OUTPUT),
            1,
        ),
        "C_DigestFinal" => with_output(
            session(operation::DIGEST, transition::FINISH_WITH_OUTPUT),
            1,
        ),
        "C_SignFinal" => with_output(session(operation::SIGN, transition::FINISH_WITH_OUTPUT), 1),
        "C_Verify" | "C_VerifyFinal" => session(operation::VERIFY, transition::FINISH_ALWAYS),

        "C_EncryptUpdate" => with_output(
            session(operation::ENCRYPT, transition::UPDATE_WITH_OUTPUT),
            3,
        ),
        "C_DecryptUpdate" => with_output(
            session(operation::DECRYPT, transition::UPDATE_WITH_OUTPUT),
            3,
        ),
        "C_DigestUpdate" => session(operation::DIGEST, transition::CONTINUE),
        "C_SignUpdate" => session(operation::SIGN, transition::CONTINUE),
        "C_VerifyUpdate" => session(operation::VERIFY, transition::CONTINUE),
        "C_DigestKey" => session(operation::DIGEST, transition::RETAIN_ALWAYS),
        "C_DigestEncryptUpdate" => with_output(
            session(
                operation::DIGEST | operation::ENCRYPT,
                transition::RETAIN_ALWAYS,
            ),
            3,
        ),
        "C_DecryptDigestUpdate" => with_output(
            session(
                operation::DECRYPT | operation::DIGEST,
                transition::RETAIN_ALWAYS,
            ),
            3,
        ),
        "C_SignEncryptUpdate" => with_output(
            session(
                operation::SIGN | operation::ENCRYPT,
                transition::RETAIN_ALWAYS,
            ),
            3,
        ),
        "C_DecryptVerifyUpdate" => with_output(
            session(
                operation::DECRYPT | operation::VERIFY,
                transition::RETAIN_ALWAYS,
            ),
            3,
        ),

        "C_GenerateKey" => with_template(direct_operation(direct::GENERATE_KEY), 2, 3),
        "C_GenerateKeyPair" => {
            let mut value = with_template(direct_operation(direct::GENERATE_KEY_PAIR), 2, 3);
            value.template1_arg = 4;
            value.template_count1_arg = 5;
            value
        }
        "C_WrapKey" => with_output(direct_operation(direct::WRAP), 4),
        "C_UnwrapKey" => with_template(direct_operation(direct::UNWRAP), 5, 6),
        "C_DeriveKey" => with_template(direct_operation(direct::DERIVE), 3, 4),
        "C_WaitForSlotEvent" => SlotSemantics {
            flags_arg: 0,
            ..SlotSemantics::COUNT_ONLY
        },

        "C_SessionCancel" => SlotSemantics {
            lifecycle: lifecycle::SESSION_CANCEL,
            session_arg: 0,
            flags_arg: 1,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_MessageEncryptInit" => init(operation::MESSAGE_ENCRYPT, true),
        "C_MessageDecryptInit" => init(operation::MESSAGE_DECRYPT, false),
        "C_MessageSignInit" => init(operation::MESSAGE_SIGN, false),
        "C_MessageVerifyInit" => init(operation::MESSAGE_VERIFY, false),
        "C_EncryptMessage" | "C_EncryptMessageBegin" | "C_EncryptMessageNext" => {
            session(operation::MESSAGE_ENCRYPT, transition::RETAIN_ALWAYS)
        }
        "C_DecryptMessage" | "C_DecryptMessageBegin" | "C_DecryptMessageNext" => {
            session(operation::MESSAGE_DECRYPT, transition::RETAIN_ALWAYS)
        }
        "C_SignMessage" | "C_SignMessageBegin" | "C_SignMessageNext" => {
            session(operation::MESSAGE_SIGN, transition::RETAIN_ALWAYS)
        }
        "C_VerifyMessage" | "C_VerifyMessageBegin" | "C_VerifyMessageNext" => {
            session(operation::MESSAGE_VERIFY, transition::RETAIN_ALWAYS)
        }
        "C_MessageEncryptFinal" => {
            session(operation::MESSAGE_ENCRYPT, transition::FINISH_ON_SUCCESS)
        }
        "C_MessageDecryptFinal" => {
            session(operation::MESSAGE_DECRYPT, transition::FINISH_ON_SUCCESS)
        }
        "C_MessageSignFinal" => session(operation::MESSAGE_SIGN, transition::FINISH_ON_SUCCESS),
        "C_MessageVerifyFinal" => session(operation::MESSAGE_VERIFY, transition::FINISH_ON_SUCCESS),

        "C_EncapsulateKey" => {
            let value = with_template(direct_operation(direct::ENCAPSULATE), 3, 4);
            with_output(value, 5)
        }
        "C_DecapsulateKey" => with_template(direct_operation(direct::DECAPSULATE), 3, 4),
        "C_VerifySignatureInit" => init(operation::VERIFY, true),
        "C_VerifySignature" | "C_VerifySignatureFinal" => {
            session(operation::VERIFY, transition::FINISH_ALWAYS)
        }
        "C_VerifySignatureUpdate" => session(operation::VERIFY, transition::CONTINUE),
        "C_AsyncComplete" => SlotSemantics {
            lifecycle: lifecycle::ASYNC_COMPLETE,
            session_arg: 0,
            async_name_arg: 1,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_AsyncGetID" => SlotSemantics {
            lifecycle: lifecycle::ASYNC_GET_ID,
            session_arg: 0,
            async_name_arg: 1,
            async_value_arg: 2,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_AsyncJoin" => SlotSemantics {
            lifecycle: lifecycle::ASYNC_JOIN,
            session_arg: 0,
            async_name_arg: 1,
            async_value_arg: 2,
            ..SlotSemantics::COUNT_ONLY
        },
        "C_WrapKeyAuthenticated" => with_output(direct_operation(direct::WRAP_AUTHENTICATED), 6),
        "C_UnwrapKeyAuthenticated" => {
            with_template(direct_operation(direct::UNWRAP_AUTHENTICATED), 5, 6)
        }
        _ => return None,
    };
    debug_assert!(value.argument_indices().all(|index| index <= 6));
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mutation caught: a host/native catalog ordinal mismatch granting the
    /// wrong shared policy, or a name alias bypassing the exact catalog lookup.
    #[test]
    fn s2s3_object_policy_lookup_uses_the_same_closed_catalog() {
        use p11scope_ebpf_common::object_policy as policy;
        let fields = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS);
        let mut permitted = 0;
        for (id, field) in fields.enumerate() {
            assert_eq!(pkcs11_module::function_name(id), Some(field.name));
            assert_eq!(function_id(field.name), Some(id as u32));
            assert_eq!(
                object_descriptor(field.name),
                policy::object_descriptor(id as u32)
            );
            permitted += usize::from(object_descriptor(field.name).is_some());
        }
        assert_eq!(permitted, 27);
        for name in [
            "",
            "C_NotAStandardFunction",
            "C_DeriveKeyVendor",
            "c_DeriveKey",
            "C_DeriveKey\0",
            " C_DeriveKey",
            "C_DeriveKey ",
            "C_UnwrapKeyAuthenticated",
            "C_FindObjectsInit",
        ] {
            assert_eq!(object_descriptor(name), None, "{name:?}");
        }
        for (name, action) in [
            ("C_EncapsulateKey", policy::ObjectAction::Encapsulate),
            ("C_DecapsulateKey", policy::ObjectAction::Decapsulate),
        ] {
            let descriptor = object_descriptor(name).unwrap_or_else(|| panic!("{name} modeled"));
            assert_eq!(descriptor.action, action, "{name}");
            assert_eq!(
                descriptor.result_protocol_guard,
                policy::ResultProtocolGuard::NamedFunction,
                "{name}"
            );
        }
        let pair = object_descriptor("C_GenerateKeyPair").unwrap();
        assert_eq!(pair.action, policy::ObjectAction::GeneratePair);
        assert_eq!(pair.result_pointer_args, [6, 7]);
        let derive = object_descriptor("C_DeriveKey").unwrap();
        assert_eq!(
            derive.result_protocol_guard,
            policy::ResultProtocolGuard::ScalarDeriveMechanism
        );
    }

    #[test]
    fn every_published_32_slot_has_an_explicit_safe_descriptor() {
        let fields = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS);
        let mut count = 0;
        for field in fields {
            let descriptor = descriptor(field.name)
                .unwrap_or_else(|| panic!("{} fell through as unknown", field.name));
            for index in descriptor.argument_indices() {
                assert!(
                    index <= 6,
                    "{} reads forbidden argument {index}",
                    field.name
                );
            }
            let has_template = descriptor.template0_arg != p11scope_ebpf_common::ARG_NONE
                || descriptor.template1_arg != p11scope_ebpf_common::ARG_NONE;
            assert!(
                !has_template || descriptor.async_name_arg == p11scope_ebpf_common::ARG_NONE,
                "{} combines template and async capture",
                field.name
            );
            count += 1;
        }
        assert_eq!(count, 104);
        assert!(descriptor("C_NotAStandardFunction").is_none());
    }

    /// A function added to the catalogue must be given an importance here,
    /// else it would silently go first out of a full library.
    #[test]
    fn every_published_function_has_an_importance() {
        for name in pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
            .map(|field| field.name)
        {
            assert!(importance(name).is_some(), "{name} has no importance");
        }
        assert_eq!(importance("C_NotAStandardFunction"), None);
    }

    #[test]
    fn termination_and_high_argument_boundaries_are_exact() {
        assert_eq!(
            descriptor("C_Verify").unwrap().transition,
            transition::FINISH_ALWAYS
        );
        assert_eq!(
            descriptor("C_VerifyRecover").unwrap().transition,
            transition::FINISH_WITH_OUTPUT
        );
        assert_eq!(descriptor("C_VerifyRecover").unwrap().output_arg, 3);
        assert_eq!(descriptor("C_SignRecover").unwrap().output_arg, 3);
        assert_eq!(
            descriptor("C_UnwrapKeyAuthenticated")
                .unwrap()
                .template_count0_arg,
            6
        );
        assert_eq!(
            descriptor("C_UnwrapKeyAuthenticated")
                .unwrap()
                .mechanism_arg,
            1
        );
    }

    #[test]
    fn descriptor_aliases_must_agree_exactly() {
        let agreeing = vec!["C_InitPIN".to_string(), "C_SetPIN".to_string()];
        assert!(!descriptor_slot(&agreeing).1);

        let disagreeing = vec!["C_SignInit".to_string(), "C_VerifyInit".to_string()];
        let (descriptor, ambiguous) = descriptor_slot(&disagreeing);
        assert!(ambiguous);
        assert_eq!(descriptor, SlotSemantics::COUNT_ONLY);
    }

    /// Mutation caught: a reordered, incomplete, or permissive descriptor
    /// inventory could grant capture semantics to an unknown or conflicting target.
    #[test]
    fn descriptor_indices_are_canonical_and_fail_closed() {
        assert_eq!(DESCRIPTORS[0], SlotSemantics::COUNT_ONLY);
        assert_eq!(DESCRIPTORS.len(), 105);
        for field in pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .chain(pkcs11_module::FUNCTION_LIST_3_0_EXTRA_FIELDS)
            .chain(pkcs11_module::FUNCTION_LIST_3_2_EXTRA_FIELDS)
        {
            let index = function_id(field.name).unwrap() + 1;
            assert_eq!(DESCRIPTORS[index as usize], descriptor(field.name).unwrap());
        }

        let sign = vec!["C_SignInit".to_string()];
        assert_eq!(
            descriptor_index(&sign),
            (function_id("C_SignInit").unwrap() + 1, false)
        );
        let aliases = vec!["C_InitPIN".to_string(), "C_SetPIN".to_string()];
        assert_eq!(
            descriptor_index(&aliases),
            (function_id("C_InitPIN").unwrap() + 1, false)
        );
        let unknown = vec!["C_NotAStandardFunction".to_string()];
        assert_eq!(descriptor_index(&unknown), (0, true));
        let conflicting = vec!["C_SignInit".to_string(), "C_VerifyInit".to_string()];
        assert_eq!(descriptor_index(&conflicting), (0, true));
    }

    /// Length-position agreement (v0.8.0 keymeta Task 2, spec §8.6):
    /// every name at one slot must agree on the same length shape
    /// (S cell + disjointness base, or V scalar) before the slot
    /// links the length pair. `C_Verify` and `C_VerifyFinal` share
    /// their S1 shape and carry no object protocol, so the existing
    /// alias verdict agrees — but their length scalars differ (arg 4
    /// vs arg 2), so the length shape conflicts and the slot keeps
    /// the base pair with length unavailable.
    #[test]
    fn length_agreement_requires_one_shape_across_names() {
        use p11scope_ebpf_common::ARG_NONE;
        // The alias premise: one S1 shape, no object protocol, one
        // canonical descriptor — the existing verdict agrees.
        assert_eq!(descriptor("C_Verify"), descriptor("C_VerifyFinal"));
        assert_eq!(object_descriptor("C_Verify"), None);
        assert_eq!(object_descriptor("C_VerifyFinal"), None);
        let pair = vec!["C_Verify".to_string(), "C_VerifyFinal".to_string()];
        assert_eq!(
            descriptor_index(&pair),
            (function_id("C_Verify").unwrap() + 1, false)
        );
        // The length shapes conflict (scalar arg 4 vs arg 2): no
        // length pair, while each single name keeps its own shape.
        assert_eq!(length_agreement(&pair), None);
        assert_eq!(
            length_agreement(&["C_Verify".to_string()]),
            length_shape_for_ordinal(function_id("C_Verify").unwrap())
        );
        assert_eq!(
            length_agreement(&["C_VerifyFinal".to_string()]),
            length_shape_for_ordinal(function_id("C_VerifyFinal").unwrap())
        );
        assert_ne!(
            length_shape_for_ordinal(function_id("C_Verify").unwrap()),
            length_shape_for_ordinal(function_id("C_VerifyFinal").unwrap())
        );
        // Identical shapes agree, even across two names: C_Sign and
        // C_SignRecover share cell arg 4 with base arg 3.
        let sign_pair = vec!["C_Sign".to_string(), "C_SignRecover".to_string()];
        assert_eq!(
            length_agreement(&sign_pair),
            length_agreement(&["C_Sign".to_string()])
        );
        assert_ne!(length_agreement(&sign_pair), None);
        // Indeterminate shapes agree with nothing: a length name
        // beside a name without a length position keeps the base.
        for names in [
            vec!["C_Sign".to_string(), "C_SignInit".to_string()],
            vec!["C_Verify".to_string(), "C_GetInfo".to_string()],
            vec!["C_SignInit".to_string()],
            vec!["C_GetInfo".to_string()],
            vec!["C_NotAStandardFunction".to_string()],
            vec![],
        ] {
            assert_eq!(
                length_agreement(&names),
                None,
                "{names:?} agrees with nothing"
            );
        }
        // Every length endpoint agrees with itself alone.
        for name in [
            "C_Sign",
            "C_SignRecover",
            "C_SignFinal",
            "C_Verify",
            "C_VerifyFinal",
            "C_Encrypt",
            "C_Decrypt",
            "C_WrapKey",
            "C_UnwrapKey",
            "C_EncapsulateKey",
            "C_DecapsulateKey",
        ] {
            let agreed = length_agreement(&[name.to_string()]);
            assert_eq!(
                agreed,
                length_shape_for_ordinal(function_id(name).unwrap()),
                "{name} agrees with itself"
            );
            let shape = agreed.expect("a length endpoint has a shape");
            let scalar_set = shape.scalar != ARG_NONE;
            let cell_set = shape.cell != ARG_NONE;
            assert!(
                scalar_set ^ cell_set,
                "{name} carries exactly one length shape"
            );
            if cell_set {
                assert_ne!(shape.base, ARG_NONE, "{name} S-row carries its base");
            }
            assert_ne!(shape, RELAY_SHAPE, "{name} is not a relay outer");
        }
        // Relay outers carry the relay shape and agree only with
        // relay outers: beside a positioned or shapeless name the
        // slot keeps the base pair.
        for name in ["C_VerifySignature", "C_VerifySignatureFinal"] {
            assert_eq!(
                length_shape_for_ordinal(function_id(name).unwrap()),
                Some(RELAY_SHAPE),
                "{name}"
            );
            assert_eq!(length_agreement(&[name.to_string()]), Some(RELAY_SHAPE));
            for other in [
                "C_Verify",
                "C_VerifyFinal",
                "C_VerifySignatureUpdate",
                "C_Sign",
            ] {
                assert_eq!(
                    length_agreement(&[name.to_string(), other.to_string()]),
                    None,
                    "{name} beside {other}"
                );
            }
        }
        assert_eq!(
            length_agreement(&[
                "C_VerifySignature".to_string(),
                "C_VerifySignatureFinal".to_string()
            ]),
            Some(RELAY_SHAPE)
        );
        for name in [
            "C_VerifySignatureInit",
            "C_VerifySignatureUpdate",
            "C_VerifyRecover",
            "C_VerifyMessage",
        ] {
            assert_eq!(
                length_shape_for_ordinal(function_id(name).unwrap()),
                None,
                "{name}"
            );
        }
    }
}
