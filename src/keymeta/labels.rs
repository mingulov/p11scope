//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/keymeta.rs

use super::*;

/// The implied family of one size detail, or `None` for wrapped
/// material (which sizes the wrapped key without typing it).
pub(crate) fn size_family(detail: &SizeDetail) -> Option<KeyFamily> {
    match detail {
        SizeDetail::Rsa { .. } => Some(KeyFamily::Rsa),
        SizeDetail::Ec { .. } => Some(KeyFamily::Ec),
        SizeDetail::Eddsa { .. } => Some(KeyFamily::Eddsa),
        SizeDetail::DsaClass { .. } => Some(KeyFamily::Dsa),
        SizeDetail::PqcSet { parameter_set, .. } => Some(if parameter_set.starts_with("ml_kem") {
            KeyFamily::MlKem
        } else if parameter_set.starts_with("ml_dsa") {
            KeyFamily::MlDsa
        } else {
            KeyFamily::SlhDsa
        }),
        SizeDetail::WrappedMaterial { .. } => None,
    }
}

/// The concise parenthetical label for one size detail
/// ("RSA 2048", "EC P-256" established, "EC 256-bit class"
/// length-only, "RSA (non-standard length)", ...): family-implied
/// standalone form.
pub(crate) fn size_concise(detail: &SizeDetail) -> String {
    match detail {
        SizeDetail::Rsa {
            size_class: Some(class),
            ..
        } => format!("RSA {class}"),
        SizeDetail::Rsa { .. } => "RSA (non-standard length)".to_string(),
        SizeDetail::Ec {
            curve: Some(curve), ..
        } => format!("EC {}", ec_curve_display(curve)),
        SizeDetail::Ec {
            curve: None,
            octets,
        } => format!("EC {}", ec_size_class(*octets)),
        SizeDetail::Eddsa { curve, .. } => eddsa_curve_display(curve).to_string(),
        SizeDetail::DsaClass { label, .. } => {
            format!("DSA {}", dsa_class_display(label))
        }
        SizeDetail::PqcSet { parameter_set, .. } => pqc_set_display(parameter_set).to_string(),
        SizeDetail::WrappedMaterial {
            material_octets, ..
        } => {
            format!("wrapped material {material_octets} bytes")
        }
    }
}

/// The `-v` fragment for one size detail with its evidence tag
/// ("RSA 2048 (from signature length)", ...).
pub(crate) fn size_verbose(detail: &SizeDetail, tag: EvidenceTag) -> String {
    let noun = evidence_noun(tag);
    match detail {
        SizeDetail::Rsa {
            size_class: Some(class),
            ..
        } => format!("RSA {class} (from {noun} length)"),
        SizeDetail::Rsa { modulus_bytes, .. } => format!(
            "RSA, {}-bit class (from {noun} length)",
            masked_rsa_class(*modulus_bytes)
        ),
        SizeDetail::Ec {
            curve: Some(curve), ..
        } => {
            format!("EC {} (from {noun} length)", ec_curve_display(curve))
        }
        SizeDetail::Ec {
            curve: None,
            octets,
        } => {
            format!("EC {} (from {noun} length)", ec_size_class(*octets))
        }
        SizeDetail::Eddsa { curve, .. } => {
            format!("{} (from {noun} length)", eddsa_curve_display(curve))
        }
        SizeDetail::DsaClass { label, .. } => {
            format!("DSA {} (from {noun} length)", dsa_class_display(label))
        }
        SizeDetail::PqcSet { parameter_set, .. } => {
            let ambiguous = parameter_set.starts_with("slh_dsa");
            if ambiguous {
                format!(
                    "{} (from {noun} length; SHA-2/SHAKE ambiguous)",
                    pqc_set_display(parameter_set)
                )
            } else {
                format!("{} (from {noun} length)", pqc_set_display(parameter_set))
            }
        }
        SizeDetail::WrappedMaterial {
            material_octets,
            octets,
        } => match tag {
            EvidenceTag::WrapOutput => format!(
                "wrapped material {material_octets} bytes (from {octets}-byte wrap output, about wrapped key)"
            ),
            EvidenceTag::UnwrapInput => {
                format!("wrapped material {material_octets} bytes (from {octets}-byte wrapped key)")
            }
            _ => format!("wrapped material {material_octets} bytes (from {octets}-byte {noun})"),
        },
    }
}

/// EC curve display ("p256" to "P-256"); unknown spellings pass
/// through, never hidden.
pub(super) fn ec_curve_display(curve: &str) -> &str {
    match curve {
        "p256" => "P-256",
        "p384" => "P-384",
        "p521" => "P-521",
        curve => curve,
    }
}

/// EC size-class display for a length-only inference ("256-bit
/// class"): the 64/96/132-octet raw shapes each cover several
/// curves, so only the class publishes. The 132-octet class reads
/// 521-bit (the nominal curve size, not 528).
pub(super) fn ec_size_class(octets: u64) -> String {
    match octets {
        64 => "256-bit class".to_string(),
        96 => "384-bit class".to_string(),
        132 => "521-bit class".to_string(),
        octets => format!("{octets}-octet class"),
    }
}

/// The §10.2 curve spelling for one established NIST curve, to fill
/// a length-only EC class beside its standing label. `None` for
/// curves no ECDSA length implies (only P-256/P-384/P-521 fill, and
/// only through establishment).
pub(crate) fn established_ec_curve_name(curve: SafeCurve) -> Option<&'static str> {
    match curve {
        SafeCurve::Secp256r1 => Some("p256"),
        SafeCurve::Secp384r1 => Some("p384"),
        SafeCurve::Secp521r1 => Some("p521"),
        _ => None,
    }
}

/// Fill a length-only EC class with its established curve name when
/// the combined label establishes a NIST curve the length agrees
/// with: the published curve is established, never inferred from
/// the length alone. Every other detail returns unchanged.
pub(crate) fn with_established_curve(
    detail: SizeDetail,
    established: Option<EstablishedKind>,
    mechanism: Option<u64>,
) -> SizeDetail {
    let SizeDetail::Ec {
        curve: None,
        octets,
    } = detail
    else {
        return detail;
    };
    let (Some(EstablishedKind::Ec { curve }), Some(mechanism)) = (established, mechanism) else {
        return SizeDetail::Ec {
            curve: None,
            octets,
        };
    };
    let probe = SizeDetail::Ec {
        curve: None,
        octets,
    };
    if !size_compatible(&probe, mechanism, EstablishedKind::Ec { curve }) {
        return probe;
    }
    let Some(name) = established_ec_curve_name(curve) else {
        return probe;
    };
    SizeDetail::Ec {
        curve: Some(name),
        octets,
    }
}

/// EdDSA curve display ("ed25519" to "Ed25519").
pub(super) fn eddsa_curve_display(curve: &str) -> &str {
    match curve {
        "ed25519" => "Ed25519",
        "ed448" => "Ed448",
        curve => curve,
    }
}

/// DSA class display ("dsa_1024" to "1024-bit class").
pub(super) fn dsa_class_display(label: &str) -> &str {
    match label {
        "dsa_1024" => "1024-bit class",
        "dsa_2048_224" => "2048/224 class",
        "dsa_2048_256_or_3072" => "2048/256-or-3072 class",
        label => label,
    }
}

/// PQC parameter-set display ("ml_kem_768" to "ML-KEM-768").
pub(super) fn pqc_set_display(set: &str) -> &str {
    match set {
        // A length tells an SLH-DSA level but not its hash, so these six
        // names have no row in `PQC_SETS`.
        "slh_dsa_128s" => "SLH-DSA-128s",
        "slh_dsa_128f" => "SLH-DSA-128f",
        "slh_dsa_192s" => "SLH-DSA-192s",
        "slh_dsa_192f" => "SLH-DSA-192f",
        "slh_dsa_256s" => "SLH-DSA-256s",
        "slh_dsa_256f" => "SLH-DSA-256f",
        set => crate::semantics_key_use::PQC_SETS
            .iter()
            .find(|(_, label, _)| *label == set)
            .map_or(set, |(_, _, display)| display),
    }
}

/// The masked non-standard RSA class for `octets` (8·octets with the
/// last two digits masked: 256 → "2,0xx"). Never a range.
pub(crate) fn masked_rsa_class(octets: u64) -> String {
    let bits = octets.saturating_mul(8);
    let grouped = grouped_thousands(bits);
    let masked_len = grouped.len().saturating_sub(2);
    format!("{}xx", &grouped[..masked_len])
}

/// Thousands-grouped decimal rendering (no locale, no allocation
/// beyond the string).
pub(super) fn grouped_thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Whether two size details are the same size (§10.2): same detail
/// kind plus size params. The evidence tag never enters (it is not a
/// parameter), so same-size evidence keeps the first tag by
/// construction. The EC curve fill is established metadata, never a
/// measured param, so classes compare by octets (a class pinned
/// before its label arrived still matches the filled repeat).
pub(crate) fn same_size(a: &SizeDetail, b: &SizeDetail) -> bool {
    // Tags never enter: same kind plus same size params only.
    match (a, b) {
        (SizeDetail::Ec { octets: x, .. }, SizeDetail::Ec { octets: y, .. }) => x == y,
        _ => a == b,
    }
}

/// The concise combined label for one valued family plus one valued
/// size ("RSA 2048", "EC P-256" established, "EC 256-bit class"
/// length-only, "Ed25519", "DSA 1024-bit class", "ML-KEM-768", "AES
/// wrapped material 24 bytes"). Self-sufficient size displays (EdDSA
/// curves, PQC sets) stand alone; every other kind names the family.
pub(crate) fn concise_label(family: KeyFamily, detail: &SizeDetail) -> String {
    let fam = family_display(family);
    match detail {
        SizeDetail::Rsa {
            size_class: Some(class),
            ..
        } => format!("{fam} {class}"),
        SizeDetail::Rsa { .. } => format!("{fam} (non-standard length)"),
        SizeDetail::Ec {
            curve: Some(curve), ..
        } => format!("{fam} {}", ec_curve_display(curve)),
        SizeDetail::Ec {
            curve: None,
            octets,
        } => format!("{fam} {}", ec_size_class(*octets)),
        SizeDetail::Eddsa { curve, .. } => eddsa_curve_display(curve).to_string(),
        SizeDetail::DsaClass { label, .. } => {
            format!("{fam} {}", dsa_class_display(label))
        }
        SizeDetail::PqcSet { parameter_set, .. } => pqc_set_display(parameter_set).to_string(),
        SizeDetail::WrappedMaterial {
            material_octets, ..
        } => {
            format!("{fam} wrapped material {material_octets} bytes")
        }
    }
}
