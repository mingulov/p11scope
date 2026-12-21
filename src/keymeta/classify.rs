//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/keymeta.rs

use super::*;

/// One call's admitted length outcome: a classified-candidate value
/// or a BPF-unavailable trailer (refused shapes retain zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LengthOutcome {
    Value(u64),
    Unavailable,
}

/// Per-replay completion evidence from the seal (never reconstructed
/// from S1 shape): the settled call's length trailer outcome plus,
/// for result-creating directs, the exact-one fresh view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct CompletionEvidence {
    pub length: Option<LengthOutcome>,
    pub fresh_view: Option<u64>,
}

impl CompletionEvidence {
    pub(crate) const NONE: Self = Self {
        length: None,
        fresh_view: None,
    };
}

/// One classified size (§10.2 `detail` shapes, without the kind tag
/// and evidence tag the renderer adds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SizeDetail {
    Rsa {
        size_class: Option<u16>,
        modulus_bytes: u64,
    },
    Ec {
        /// The established curve name (`p256`/`p384`/`p521`), filled
        /// beside the standing label only — never from the length
        /// alone (P-256, secp256k1 and brainpoolP256r1 share 64
        /// octets). `None` publishes the size class.
        curve: Option<&'static str>,
        octets: u64,
    },
    Eddsa {
        curve: &'static str,
        octets: u64,
    },
    DsaClass {
        label: &'static str,
        octets: u64,
    },
    PqcSet {
        parameter_set: &'static str,
        octets: u64,
    },
    WrappedMaterial {
        material_octets: u64,
        octets: u64,
    },
}

/// One §5.2 triple outcome: a classified size, an unknown with its
/// named reason, or an unsupported subset with its named reason. A
/// length alone never maps and a family alone neither: every map
/// entry keys on (mechanism subset, evidence kind, length).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SizeOutcome {
    Inferred(SizeDetail),
    Unknown { reason: &'static str },
    Unsupported { reason: &'static str },
}

/// Classify one (mechanism, evidence kind, length) triple per §5.2.
/// `None` mechanism (no usable id) classifies unknown with the
/// unlisted-mechanism reason: a length alone never maps.
pub(crate) fn classify_size(mechanism: Option<u64>, tag: EvidenceTag, length: u64) -> SizeOutcome {
    let Some(mechanism) = mechanism else {
        // A length alone never maps.
        return SizeOutcome::Unknown {
            reason: REASON_UNLISTED_MECHANISM,
        };
    };
    // The hybrid wrap sizes neither key (family-only §5.2 row).
    if mechanism == RSA_AES_KEY_WRAP_ID {
        return SizeOutcome::Unknown {
            reason: REASON_HYBRID_WRAP_FORMAT,
        };
    }
    // The NSS vendor keygen ids are family-only (keygen carries no
    // §5.2 length map); the NSS encapsulate/decapsulate id falls
    // through to the ML-KEM row below.
    if NSS_VENDOR_KEYGEN_FAMILY_ONLY_IDS
        .binary_search(&mechanism)
        .is_ok()
    {
        return SizeOutcome::Unsupported {
            reason: REASON_FAMILY_ONLY_SUBSET,
        };
    }
    if RSA_IDS.binary_search(&mechanism).is_ok() {
        return classify_rsa(tag, length);
    }
    if ECDSA_IDS.binary_search(&mechanism).is_ok() {
        return classify_ecdsa(tag, length);
    }
    if ECDH1_FAMILY_IDS.binary_search(&mechanism).is_ok() {
        return SizeOutcome::Unsupported {
            reason: REASON_FAMILY_ONLY_SUBSET,
        };
    }
    if EDDSA_IDS.binary_search(&mechanism).is_ok() {
        return classify_eddsa(tag, length);
    }
    if XEDDSA_IDS.binary_search(&mechanism).is_ok() {
        // A 64-octet XEdDSA signature would alias Ed25519: family
        // only, and the §12.1 twin pins unknown (not unsupported).
        return SizeOutcome::Unknown {
            reason: REASON_FAMILY_ONLY_SUBSET,
        };
    }
    if ML_KEM_IDS.binary_search(&mechanism).is_ok() {
        return classify_ml_kem(tag, length);
    }
    if ML_DSA_IDS.binary_search(&mechanism).is_ok() {
        return classify_ml_dsa(tag, length);
    }
    if SLH_DSA_IDS.binary_search(&mechanism).is_ok() {
        return classify_slh_dsa(tag, length);
    }
    if DSA_IDS.binary_search(&mechanism).is_ok() {
        return classify_dsa(tag, length);
    }
    if mechanism == AES_KW_ID {
        return classify_aes_kw(tag, length);
    }
    if mechanism == AES_KW_PAD_ID || mechanism == AES_KW_KWP_ID || mechanism == AES_KW_PKCS7_ID {
        return match tag {
            EvidenceTag::WrapOutput | EvidenceTag::UnwrapInput => SizeOutcome::Unknown {
                reason: REASON_PADDING_AMBIGUITY,
            },
            _ => SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            },
        };
    }
    // Legacy ciphers sign/encrypt use into a display family with no
    // size class.
    if DES_IDS.binary_search(&mechanism).is_ok()
        || DES3_IDS.binary_search(&mechanism).is_ok()
        || CAMELLIA_IDS.binary_search(&mechanism).is_ok()
        || ARIA_IDS.binary_search(&mechanism).is_ok()
        || SEED_IDS.binary_search(&mechanism).is_ok()
        || GOST_IDS.binary_search(&mechanism).is_ok()
    {
        return SizeOutcome::Unsupported {
            reason: REASON_NO_LENGTH_MAP,
        };
    }
    // Every other triple: unlisted mechanisms name the mechanism gap,
    // listed ones without a map name the subset gap — never a
    // neighboring class.
    SizeOutcome::Unknown {
        reason: if infer_family(mechanism).is_none() {
            REASON_UNLISTED_MECHANISM
        } else {
            REASON_NO_LENGTH_MAP
        },
    }
}

/// RSA-subset lengths (§5.2): standard octets name the standard size
/// with the byte count beside them; other admitted octets mask the
/// class; anything outside the anti-alias bound is unsupported.
pub(super) fn classify_rsa(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::SignOutput
        | EvidenceTag::VerifyInput
        | EvidenceTag::EncryptOutput
        | EvidenceTag::DecryptInput
        | EvidenceTag::WrapOutput
        | EvidenceTag::UnwrapInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    let size_class = match length {
        128 => Some(1024),
        256 => Some(2048),
        384 => Some(3072),
        512 => Some(4096),
        64..=2048 => None,
        _ => {
            return SizeOutcome::Unsupported {
                reason: REASON_OUTSIDE_ADMISSION_BOUND,
            };
        }
    };
    SizeOutcome::Inferred(SizeDetail::Rsa {
        size_class,
        modulus_bytes: length,
    })
}

/// ECDSA raw r||s lengths name size classes, never curves: 64
/// octets are P-256, secp256k1 or brainpoolP256r1 (96 likewise
/// P-384/brainpoolP384r1), so the length alone publishes the class
/// and the curve fills only beside an established curve. Anything
/// else is DER or another curve (N6: the PKCS#11 result
/// representation is what was measured).
pub(super) fn classify_ecdsa(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::SignOutput | EvidenceTag::VerifyInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    match length {
        64 | 96 | 132 => SizeOutcome::Inferred(SizeDetail::Ec {
            curve: None,
            octets: length,
        }),
        _ => SizeOutcome::Unknown {
            reason: REASON_VARIABLE_LENGTH_ENCODING,
        },
    }
}

/// EdDSA fixed lengths determine the curve (RFC 8032: the mechanism
/// carries no curve parameter).
pub(super) fn classify_eddsa(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::SignOutput | EvidenceTag::VerifyInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    let curve = match length {
        64 => "ed25519",
        114 => "ed448",
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH,
            };
        }
    };
    SizeOutcome::Inferred(SizeDetail::Eddsa {
        curve,
        octets: length,
    })
}

/// ML-KEM ciphertext lengths (FIPS 203 Table 2).
pub(super) fn classify_ml_kem(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::EncapsulateOutput | EvidenceTag::DecapsulateInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    let parameter_set = match length {
        768 => "ml_kem_512",
        1088 => "ml_kem_768",
        1568 => "ml_kem_1024",
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH,
            };
        }
    };
    SizeOutcome::Inferred(SizeDetail::PqcSet {
        parameter_set,
        octets: length,
    })
}

/// ML-DSA signature lengths (FIPS 204 Table 2).
pub(super) fn classify_ml_dsa(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::SignOutput | EvidenceTag::VerifyInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    let parameter_set = match length {
        2420 => "ml_dsa_44",
        3309 => "ml_dsa_65",
        4627 => "ml_dsa_87",
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH,
            };
        }
    };
    SizeOutcome::Inferred(SizeDetail::PqcSet {
        parameter_set,
        octets: length,
    })
}

/// SLH-DSA signature lengths (FIPS 205 Table 2); SHA2-vs-SHAKE stays
/// ambiguous on shared sizes and is said so in text.
pub(super) fn classify_slh_dsa(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::SignOutput | EvidenceTag::VerifyInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    let parameter_set = match length {
        7856 => "slh_dsa_128s",
        17088 => "slh_dsa_128f",
        16224 => "slh_dsa_192s",
        35664 => "slh_dsa_192f",
        29792 => "slh_dsa_256s",
        49856 => "slh_dsa_256f",
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH,
            };
        }
    };
    SizeOutcome::Inferred(SizeDetail::PqcSet {
        parameter_set,
        octets: length,
    })
}

/// DSA legacy classes (ambiguous classes said so).
pub(super) fn classify_dsa(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::SignOutput | EvidenceTag::VerifyInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    let label = match length {
        40 => "dsa_1024",
        56 => "dsa_2048_224",
        64 => "dsa_2048_256_or_3072",
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH,
            };
        }
    };
    SizeOutcome::Inferred(SizeDetail::DsaClass {
        label,
        octets: length,
    })
}

/// AES-KW output/input lengths size the wrapped key's material
/// (L-8); outputs under 8 octets cannot map, and material above
/// [`WRAPPED_MATERIAL_MAX`] is unsupported (anti-alias admission
/// bound, the RSA precedent).
pub(super) fn classify_aes_kw(tag: EvidenceTag, length: u64) -> SizeOutcome {
    match tag {
        EvidenceTag::WrapOutput | EvidenceTag::UnwrapInput => {}
        _ => {
            return SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP,
            };
        }
    }
    let Some(material_octets) = length.checked_sub(8) else {
        return SizeOutcome::Unknown {
            reason: REASON_UNMAPPED_LENGTH,
        };
    };
    if material_octets > WRAPPED_MATERIAL_MAX {
        return SizeOutcome::Unsupported {
            reason: REASON_OUTSIDE_ADMISSION_BOUND,
        };
    }
    SizeOutcome::Inferred(SizeDetail::WrappedMaterial {
        material_octets,
        octets: length,
    })
}
