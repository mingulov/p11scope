// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

/// Every vocabulary map of the producer is exhaustive over its source.
pub(super) fn assert_vocabulary_maps_are_exhaustive() {
    use crate::key_operation_projection::contract::*;
    use crate::key_operation_projection::producer::{gap_label, metadata_field, query_label};
    use crate::semantics_edge::KeyRole;
    use crate::semantics_key_use::{
        binds_keys, metadata_label, role_label, unbound_reason_for, unit_for,
    };
    use crate::semantics_objects::{FieldState, FieldValue, KeyLabel, QueryStatus};

    let gaps = [
        crate::semantics_objects::ObjectGap::BootstrapUnproven,
        crate::semantics_objects::ObjectGap::BootstrapRefused,
        crate::semantics_objects::ObjectGap::PrefixContradiction,
        crate::semantics_objects::ObjectGap::StalePrefix,
        crate::semantics_objects::ObjectGap::ClosedFrontier,
        crate::semantics_objects::ObjectGap::DuplicateCall,
        crate::semantics_objects::ObjectGap::DuplicateCompletion,
        crate::semantics_objects::ObjectGap::StaleToken,
        crate::semantics_objects::ObjectGap::FencedCompletion,
        crate::semantics_objects::ObjectGap::MalformedFact,
        crate::semantics_objects::ObjectGap::UnsupportedFunction,
        crate::semantics_objects::ObjectGap::DomainEnded,
        crate::semantics_objects::ObjectGap::ResultProtocolUnavailable,
        crate::semantics_objects::ObjectGap::PendingResultUnavailable,
        crate::semantics_objects::ObjectGap::OutputUnreadable,
        crate::semantics_objects::ObjectGap::PairDuplicate,
        crate::semantics_objects::ObjectGap::NullMechanismCancel,
        crate::semantics_objects::ObjectGap::SameSessionOverlap,
        crate::semantics_objects::ObjectGap::SameThreadNested,
        crate::semantics_objects::ObjectGap::OverlapUncertain,
        crate::semantics_objects::ObjectGap::OutputCollision,
        crate::semantics_objects::ObjectGap::StaleOrigin,
        crate::semantics_objects::ObjectGap::DependencyBroken,
        crate::semantics_objects::ObjectGap::UnprovenInput,
        crate::semantics_objects::ObjectGap::UnprovenSession,
        crate::semantics_objects::ObjectGap::MetadataUncertain,
        crate::semantics_objects::ObjectGap::DestroyAlias,
        crate::semantics_objects::ObjectGap::CloseUncertain,
        crate::semantics_objects::ObjectGap::CloseAllUncertain,
        crate::semantics_objects::ObjectGap::LogoutUncertain,
        crate::semantics_objects::ObjectGap::SessionClosed,
        crate::semantics_objects::ObjectGap::InvalidHandle,
        crate::semantics_objects::ObjectGap::AmbiguousOutcome,
        crate::semantics_objects::ObjectGap::SessionContradiction,
        crate::semantics_objects::ObjectGap::HandleReuse,
        crate::semantics_objects::ObjectGap::Finalize,
        crate::semantics_objects::ObjectGap::TokenReset,
        crate::semantics_objects::ObjectGap::Exec,
        crate::semantics_objects::ObjectGap::Fork,
        crate::semantics_objects::ObjectGap::Unload,
        crate::semantics_objects::ObjectGap::Loss,
        crate::semantics_objects::ObjectGap::PendingCapacity,
        crate::semantics_objects::ObjectGap::SessionCapacity,
        crate::semantics_objects::ObjectGap::ObjectCapacity,
        crate::semantics_objects::ObjectGap::InstanceCapacity,
        crate::semantics_objects::ObjectGap::IdExhausted,
        crate::semantics_objects::ObjectGap::DeviceLoss,
        crate::semantics_objects::ObjectGap::UnseenFinalize,
        crate::semantics_objects::ObjectGap::InconsistentMechanism,
        crate::semantics_objects::ObjectGap::OutcomeLost,
        crate::semantics_objects::ObjectGap::UnknownDomain,
        crate::semantics_objects::ObjectGap::DomainPruned,
    ];
    assert_eq!(gaps.len(), 52, "every model gap enumerated");
    let mut mapped: Vec<&str> = gaps.iter().map(|gap| gap_label(*gap)).collect();
    mapped.sort_unstable();
    mapped.dedup();
    assert_eq!(mapped.len(), 52, "gap labels are distinct");
    assert!(mapped.iter().all(|label| GAP_REASONS.contains(label)));
    assert!(GAP_REASONS.contains(&"pruned_object_referenced"));
    assert_eq!(GAP_REASONS.len(), 53);

    let roles = [
        (KeyRole::OperationKey, "key"),
        (KeyRole::WrappingKey, "wrapping_key"),
        (KeyRole::WrappedKey, "wrapped_object"),
        (KeyRole::BaseKey, "base_key"),
        (KeyRole::UnwrappingKey, "unwrapping_key"),
        (KeyRole::Other, "other"),
    ];
    for (role, expected) in roles {
        assert_eq!(role_label(role), expected);
        assert!(ROLE_LABELS.contains(&expected));
    }
    let labels = [
        (KeyLabel::Rsa { modulus_bits: 1024 }, "rsa_1024"),
        (KeyLabel::Rsa { modulus_bits: 2048 }, "rsa_2048"),
        (KeyLabel::Rsa { modulus_bits: 3072 }, "rsa_3072"),
        (KeyLabel::Rsa { modulus_bits: 4096 }, "rsa_4096"),
        (KeyLabel::Rsa { modulus_bits: 512 }, "rsa_other"),
        (KeyLabel::Aes { value_len: 16 }, "aes_128"),
        (KeyLabel::Aes { value_len: 24 }, "aes_192"),
        (KeyLabel::Aes { value_len: 32 }, "aes_256"),
        (KeyLabel::Aes { value_len: 8 }, "aes_other"),
        (
            KeyLabel::Ec {
                curve: p11scope_ebpf_common::object_policy::SafeCurve::Secp256r1,
            },
            "ec_p256",
        ),
        (
            KeyLabel::Ec {
                curve: p11scope_ebpf_common::object_policy::SafeCurve::Secp384r1,
            },
            "ec_p384",
        ),
        (
            KeyLabel::Ec {
                curve: p11scope_ebpf_common::object_policy::SafeCurve::Secp521r1,
            },
            "ec_p521",
        ),
    ];
    for (label, expected) in labels {
        assert_eq!(metadata_label(label), expected);
        assert!(METADATA_LABELS.contains(&expected));
    }
    for category in CATEGORY_LABELS {
        assert!(UNIT_LABELS.contains(&unit_for(category)), "{category}");
        assert!(
            UNKNOWN_REASONS.contains(&unbound_reason_for(category)),
            "{category}"
        );
        // Packet 6.07c: KEM binds its qualified receipts
        // (receipt-less terminals still partition
        // role_unavailable via unbound_reason_for).
        let applicable =
            !["generate_key", "generate_key_pair", "digest", "direct"].contains(&category);
        assert_eq!(binds_keys(category), applicable, "{category}");
        let message = matches!(
            category,
            "message_encrypt" | "message_decrypt" | "message_sign" | "message_verify"
        );
        assert_eq!(
            unit_for(category),
            if message {
                "message_contexts"
            } else {
                "operations"
            }
        );
    }
    let queries = [
        (QueryStatus::NotQueried, "not_queried"),
        (QueryStatus::Established, "established"),
        (QueryStatus::Unavailable, "unavailable"),
        (QueryStatus::SizeOnly, "size_only"),
        (QueryStatus::Unsupported, "unsupported"),
        (QueryStatus::Malformed, "malformed"),
        (QueryStatus::Excluded, "excluded"),
    ];
    for (status, expected) in queries {
        assert_eq!(query_label(status), expected);
        assert!(QUERY_STATUSES.contains(&expected));
    }
    let curve = p11scope_ebpf_common::object_policy::SafeCurve::Secp384r1;
    let fields = [
        (FieldState::Unknown, "unknown", None, None),
        (
            FieldState::Value(FieldValue::Scalar(2048)),
            "value",
            Some(2048u16),
            None,
        ),
        (
            FieldState::Value(FieldValue::Curve(curve)),
            "value",
            None,
            Some("secp384r1"),
        ),
        (
            FieldState::Conflict(Some(FieldValue::Scalar(7))),
            "conflict",
            Some(7),
            None,
        ),
        (FieldState::Conflict(None), "conflict", None, None),
        (
            FieldState::Invalidated(Some(FieldValue::Scalar(9))),
            "invalidated",
            Some(9),
            None,
        ),
        (FieldState::Invalidated(None), "invalidated", None, None),
    ];
    for (state, status, scalar, curve_name) in fields {
        let field = metadata_field(state, None, None);
        assert_eq!(field.status, status);
        assert!(FIELD_STATUSES.contains(&status));
        assert_eq!(field.scalar, scalar);
        assert_eq!(field.curve, curve_name);
        if let Some(name) = curve_name {
            assert!(CURVE_LABELS.contains(&name));
        }
    }
}
