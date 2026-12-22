//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;
use crate::semantics_objects::PqcCode;

// ---------------------------------------------------------------------------
// Key-use rows: positional receipts joined to operation transitions
// ---------------------------------------------------------------------------

/// Categories whose S1 activity never binds a key (H9 §62/S3): the
/// reducer drops their receipts at observe time (counted, never
/// silent) and their terminals aggregate as `not_applicable` —
/// existing S1 units, no fabricated missing-key starts.
pub(super) const NOT_APPLICABLE_CATEGORIES: [&str; 4] =
    ["generate_key", "generate_key_pair", "digest", "direct"];

/// Categories whose receipt-less terminals aggregate as
/// `role_unavailable` (H9 §82): KEM calls without a bound qualified
/// receipt prove no role. Bound qualified KEM receipts resolve
/// independently to their usable metadata outcome; only the
/// receipt-less or unproved terminal maps here. S1 mechanism
/// activity is untouched either way.
pub(super) const ROLE_UNAVAILABLE_CATEGORIES: [&str; 2] = ["encapsulate", "decapsulate"];

/// Whether an operation category binds key receipts. Generation,
/// ordinary digest and reference-only directs never bind. KEM binds
/// its qualified receipts; receipt-less terminals still partition
/// `role_unavailable` via [`unbound_reason_for`].
pub(crate) fn binds_keys(category: &str) -> bool {
    !NOT_APPLICABLE_CATEGORIES.contains(&category)
}

/// The frozen unknown-key reason for a receipt-less terminal of one
/// category (H9 §82): KEM reports role unavailable, generation and
/// ordinary digest stay not-applicable, everything else is unbound.
pub(crate) fn unbound_reason_for(category: &str) -> &'static str {
    if ROLE_UNAVAILABLE_CATEGORIES.contains(&category) {
        "role_unavailable"
    } else if NOT_APPLICABLE_CATEGORIES.contains(&category) {
        "not_applicable"
    } else {
        "unbound"
    }
}

/// The frozen unknown-key reason for a same-thread nested
/// re-entrant call's terminal (controller ruling v080-nss-ec-double
/// R2, 2026-11-21; renamed neutral in R3): the call started and
/// ended on one thread strictly inside another open call on the same
/// session (the known instance is the NSS softoken EC-keygen pairwise
/// self-test; a same-thread nested call from an application signal
/// handler or a provider callback nests too, so the issuer is never
/// proven), so the inner key join is withheld under this reason.
/// A named unknown row — never a dropped terminal.
pub(crate) const SAME_THREAD_NESTED_REASON: &str = "same_thread_nested";

/// The frozen unknown-key reason for a receipt-less terminal:
/// same-thread nested re-entry names itself whatever the category
/// (the re-entry explains the missing receipt, subsuming the
/// category default); everything else keeps [`unbound_reason_for`].
pub(crate) fn unknown_reason_for(category: &str, internal: bool) -> &'static str {
    if internal {
        SAME_THREAD_NESTED_REASON
    } else {
        unbound_reason_for(category)
    }
}

/// The frozen public unit for one category: message contexts count
/// contexts, never signatures; everything else counts operations.
pub(crate) fn unit_for(category: &str) -> &'static str {
    match category {
        "message_encrypt" | "message_decrypt" | "message_sign" | "message_verify" => {
            "message_contexts"
        }
        _ => "operations",
    }
}

/// The frozen role label for one key role (H9 §82): shared by
/// aggregate reservation and the projection's rows, so admission
/// and publication cannot disagree on buckets.
pub(crate) fn role_label(role: KeyRole) -> &'static str {
    match role {
        KeyRole::OperationKey => "key",
        KeyRole::WrappingKey => "wrapping_key",
        KeyRole::WrappedKey => "wrapped_object",
        KeyRole::BaseKey => "base_key",
        KeyRole::UnwrappingKey => "unwrapping_key",
        KeyRole::EncapsulationKey => "encapsulation_key",
        KeyRole::DecapsulationKey => "decapsulation_key",
        KeyRole::Other => "other",
    }
}

/// The PQC parameter sets in contract §5 table order, which is the order of
/// `PqcCode`: the code, the frozen metadata-at-use label and the display name.
pub(crate) const PQC_SETS: [(PqcCode, &str, &str); 18] = [
    (PqcCode::MlDsa44, "ml_dsa_44", "ML-DSA-44"),
    (PqcCode::MlDsa65, "ml_dsa_65", "ML-DSA-65"),
    (PqcCode::MlDsa87, "ml_dsa_87", "ML-DSA-87"),
    (PqcCode::MlKem512, "ml_kem_512", "ML-KEM-512"),
    (PqcCode::MlKem768, "ml_kem_768", "ML-KEM-768"),
    (PqcCode::MlKem1024, "ml_kem_1024", "ML-KEM-1024"),
    (
        PqcCode::SlhDsaSha2128s,
        "slh_dsa_sha2_128s",
        "SLH-DSA-SHA2-128S",
    ),
    (
        PqcCode::SlhDsaShake128s,
        "slh_dsa_shake_128s",
        "SLH-DSA-SHAKE-128S",
    ),
    (
        PqcCode::SlhDsaSha2128f,
        "slh_dsa_sha2_128f",
        "SLH-DSA-SHA2-128F",
    ),
    (
        PqcCode::SlhDsaShake128f,
        "slh_dsa_shake_128f",
        "SLH-DSA-SHAKE-128F",
    ),
    (
        PqcCode::SlhDsaSha2192s,
        "slh_dsa_sha2_192s",
        "SLH-DSA-SHA2-192S",
    ),
    (
        PqcCode::SlhDsaShake192s,
        "slh_dsa_shake_192s",
        "SLH-DSA-SHAKE-192S",
    ),
    (
        PqcCode::SlhDsaSha2192f,
        "slh_dsa_sha2_192f",
        "SLH-DSA-SHA2-192F",
    ),
    (
        PqcCode::SlhDsaShake192f,
        "slh_dsa_shake_192f",
        "SLH-DSA-SHAKE-192F",
    ),
    (
        PqcCode::SlhDsaSha2256s,
        "slh_dsa_sha2_256s",
        "SLH-DSA-SHA2-256S",
    ),
    (
        PqcCode::SlhDsaShake256s,
        "slh_dsa_shake_256s",
        "SLH-DSA-SHAKE-256S",
    ),
    (
        PqcCode::SlhDsaSha2256f,
        "slh_dsa_sha2_256f",
        "SLH-DSA-SHA2-256F",
    ),
    (
        PqcCode::SlhDsaShake256f,
        "slh_dsa_shake_256f",
        "SLH-DSA-SHAKE-256F",
    ),
];

/// The frozen metadata-at-use label for one established key label:
/// shared by aggregate reservation and the projection's rows, so
/// admission and publication cannot disagree on buckets.
pub(crate) fn metadata_label(label: crate::semantics_objects::KeyLabel) -> &'static str {
    use crate::semantics_objects::KeyLabel;
    use crate::semantics_objects::PqcCode;
    use p11scope_ebpf_common::object_policy::SafeCurve;
    match label {
        KeyLabel::Rsa { modulus_bits } => match modulus_bits {
            1024 => "rsa_1024",
            2048 => "rsa_2048",
            3072 => "rsa_3072",
            4096 => "rsa_4096",
            _ => "rsa_other",
        },
        KeyLabel::Aes { value_len } => match value_len {
            16 => "aes_128",
            24 => "aes_192",
            32 => "aes_256",
            _ => "aes_other",
        },
        KeyLabel::Ec { curve } => match curve {
            SafeCurve::Secp256r1 => "ec_p256",
            SafeCurve::Secp384r1 => "ec_p384",
            SafeCurve::Secp521r1 => "ec_p521",
            // R2 new-site: Montgomery/Edwards curve names.
            SafeCurve::X25519 => "x25519",
            SafeCurve::X448 => "x448",
            SafeCurve::Ed25519 => "ed25519",
            SafeCurve::Ed448 => "ed448",
        },
        // R2 new-site: HKDF and generic-secret sizes in bits.
        KeyLabel::Hkdf { value_len } => match value_len {
            12 => "hkdf_96",
            16 => "hkdf_128",
            24 => "hkdf_192",
            32 => "hkdf_256",
            48 => "hkdf_384",
            _ => "hkdf_other",
        },
        KeyLabel::GenericSecret { value_len } => match value_len {
            12 => "generic_96",
            16 => "generic_128",
            24 => "generic_192",
            32 => "generic_256",
            48 => "generic_384",
            _ => "generic_other",
        },
        // F16 (7.05 PQC): the closed eighteen-value vocabulary,
        // exhaustive by construction (see `PqcCode`).
        KeyLabel::Pqc(code) => PQC_SETS[code as usize].1,
    }
}

/// The usable metadata-at-use label (H9 §72): resolved-only (own
/// established or pair-inherited size), valid attribution,
/// non-conflicting required fields. Decides
/// admission: usable receipts reserve proved aggregate buckets;
/// unusable ones count in fixed unknown summaries. Later-learned
/// metadata never rewrites a bucket's label: receipts carry the
/// join-time snapshot, and each label is its own bucket.
pub(super) fn usable_label(receipt: &KeyReceipt) -> Option<&'static str> {
    use crate::semantics_objects::KeyLabel;
    use p11scope_ebpf_common::object_policy::SafeAttributeKind;
    if !receipt.attribution_valid {
        return None;
    }
    let label = receipt.label?;
    let required = match label {
        KeyLabel::Aes { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ValueLen))
        }
        KeyLabel::Rsa { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ModulusBits))
        }
        KeyLabel::Ec { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::EcParams))
        }
        // R2 new-site: HKDF and generic-secret labels need their
        // class, key type and value length all non-conflicting.
        KeyLabel::Hkdf { .. } | KeyLabel::GenericSecret { .. } => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ValueLen))
        }
        // F16 (7.05 PQC): a usable PQC label needs its class, key
        // type and parameter set all non-conflicting.
        KeyLabel::Pqc(..) => {
            (1 << crate::semantics_objects::field_index(SafeAttributeKind::Class))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::KeyType))
                | (1 << crate::semantics_objects::field_index(SafeAttributeKind::ParameterSet))
        }
    };
    if receipt.metadata.conflicted & required != 0 {
        return None;
    }
    Some(metadata_label(label))
}

/// The metadata label a receipt rows under: its usable established
/// label, or — for any proved object (first-observed under DEMO-4
/// late attach, or created in the observed window but never given an
/// established type/size, such as a key whose creation template
/// omitted the type or whose attributes were never read back) with
/// valid attribution, no established label and no metadata conflict
/// — the honest `unknown` label. The per-key row is kept with the
/// object id and its exact counts; no type or size is guessed
/// (incomplete requested triples still never label; complete ones
/// establish on successful creation per the v3 R2 amendment). Calls
/// happened on a proved key, so its row shows. Later learned
/// metadata never rewrites this snapshot: a later use after an
/// established attribute read buckets under its own label.
pub(super) fn row_label(receipt: &KeyReceipt) -> Option<&'static str> {
    if let Some(label) = usable_label(receipt) {
        return Some(label);
    }
    if receipt.attribution_valid && receipt.label.is_none() && receipt.metadata.conflicted == 0 {
        return Some(crate::key_operation_projection::METADATA_UNKNOWN);
    }
    None
}

/// The unknown reason for an unusable label: any conflict at use
/// reports conflicting, otherwise unknown.
pub(super) fn metadata_reason(receipt: &KeyReceipt) -> &'static str {
    if receipt.metadata.conflicted != 0 {
        "metadata_conflicting"
    } else {
        "metadata_unknown"
    }
}

#[cfg(test)]
mod pqc_sets_tests {
    use super::PQC_SETS;

    #[test]
    fn pqc_sets_are_indexed_by_their_code() {
        for (index, (code, _, _)) in PQC_SETS.iter().enumerate() {
            assert_eq!(*code as usize, index, "{code:?}");
        }
    }
}
