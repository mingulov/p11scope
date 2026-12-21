
    /// Parse the registered id universe from the registry source: every
    /// `0x… => Some("CKM_…")` row. The vendor fallthrough tuples and the
    /// file's own tests never match this shape.
    fn registered_universe() -> Vec<(u64, String)> {
        let mut out = Vec::new();
        for line in crate::test_support::split_sources::read("src/mechanism_names.rs").lines() {
            let line = line.trim();
            let Some(rest) = line.strip_prefix("0x") else {
                continue;
            };
            let Some(arrow) = rest.find("=> Some(\"CKM_") else {
                continue;
            };
            let digits: String = rest[..arrow].chars().filter(|c| *c != '_').collect();
            let id = u64::from_str_radix(digits.trim(), 16).expect("registry id parses");
            let name_start = arrow + "=> Some(\"".len();
            let name_end = rest[name_start..].find('"').expect("name closes") + name_start;
            out.push((id, rest[name_start..name_end].to_string()));
        }
        out
    }

    /// Spec §4.2 catalog coverage: every registered id resolves to its
    /// expected name and classifies to its expected family; the
    /// universe is exactly the 463 pinned rows (registry growth fails
    /// loudly until the new id is classified).
    #[test]
    fn catalog_covers_every_registered_mechanism() {
        let universe = registered_universe();
        assert_eq!(universe.len(), 463, "registered universe size");
        assert_eq!(CATALOG_EXPECTED.len(), 463, "pinned catalog size");
        let mut listed = 0usize;
        for (id, name, expected) in CATALOG_EXPECTED {
            assert_eq!(
                crate::mechanism_names::official_mechanism_name(*id),
                Some(*name),
                "id 0x{id:08x} resolves to its pinned name"
            );
            assert_eq!(
                infer_family(*id),
                *expected,
                "id 0x{id:08x} ({name}) classifies"
            );
            if expected.is_some() {
                listed += 1;
            }
        }
        assert_eq!(listed, 261, "listed ids across 21 families");
        for (id, name) in &universe {
            assert!(
                CATALOG_EXPECTED.iter().any(|(pinned_id, pinned_name, _)| {
                    pinned_id == id && *pinned_name == name.as_str()
                }),
                "universe id 0x{id:08x} ({name}) is pinned",
            );
        }
    }

    /// Hand-typed infer-nothing spots (independent of the generated
    /// table): vendor, keygen/parameter-gen, CMS_SIG/PBA/PBKD2,
    /// digests, unobserved legacy, and hostile-width aliases.
    #[test]
    fn infer_nothing_spots() {
        for id in [
            0x8000_0000u64,
            0xCE53_43A9,
            u64::MAX,
            0x0000_0500,      // CKM_CMS_SIG
            0x0000_03B0,      // CKM_PKCS5_PBKD2
            0x0000_03C0,      // CKM_PBA_SHA1_WITH_SHA1_HMAC
            0x0000_0000,      // CKM_RSA_PKCS_KEY_PAIR_GEN
            0x0000_1040,      // CKM_EC_KEY_PAIR_GEN
            0x0000_0350,      // CKM_GENERIC_SECRET_KEY_GEN
            0x0000_2000,      // CKM_DSA_PARAMETER_GEN
            0x0000_2005,      // CKM_DSA_FIPS_G_GEN
            0x0000_0250,      // CKM_SHA256 (digest)
            0x0000_1020,      // CKM_FORTEZZA_TIMESTAMP
            0x0000_1201,      // CKM_GOSTR3410 (signatures stay unknown)
            0x0000_4020,      // CKM_SALSA20
            0x0000_4033,      // CKM_HSS
            0x0000_4036,      // CKM_XMSS
            0x0000_4023,      // CKM_X3DH_INITIALIZE
            0x0000_403A,      // CKM_PUB_KEY_FROM_PRIV_KEY
            0x0000_0400,      // CKM_KEY_WRAP_LYNKS
            0x0000_03A0,      // CKM_PBE_MD2_DES_CBC
            0x0000_400F,      // CKM_BLAKE2B_160_KEY_DERIVE (_DERIVE, not _DERIVATION)
            0x0000_03E4,      // CKM_TLS_MAC (MACs are not HMACs)
            0x0000_0111,      // CKM_RC4
            0x0000_1001,      // CKM_SKIPJACK_ECB64
            0x0000_1091,      // CKM_BLOWFISH_CBC
            0x0001_0000_0001, // 1<<32 OR-alias of CKM_RSA_PKCS
            0x0001_0001,      // 1<<16 OR-alias of CKM_RSA_PKCS
        ] {
            assert_eq!(infer_family(id), None, "id 0x{id:x} infers nothing");
        }
    }

    /// NSS vendor PQC key-exchange ids (NSS `lib/util/pkcs11n.h`,
    /// `CKM_NSS` = `0xCE534350`): the ML-KEM keygen (+48) and
    /// encapsulate/decapsulate (+49) ids infer ML-KEM, the legacy
    /// Kyber keygen id (+45) infers ML-KEM under its own named note,
    /// and the ECDHE keygen id (+47, every curve including X25519 —
    /// `lib/ssl/ssl3ecc.c` `ssl_CreateECDHEPrivateKey`) infers EC.
    /// Owner direction 2026-11-20 (Firefox post-quantum key exchange
    /// is the demo): these four vendor ids are the deliberate
    /// exception to the §4.2 vendor-infers-nothing rule.
    #[test]
    fn nss_vendor_pqc_ids_infer_family() {
        use KeyFamily::*;
        for (id, family) in [
            (0xCE53_4380u64, MlKem), // CKM_NSS_ML_KEM_KEY_PAIR_GEN
            (0xCE53_4381u64, MlKem), // CKM_NSS_ML_KEM
            (0xCE53_437Du64, MlKem), // CKM_NSS_KYBER_KEY_PAIR_GEN (legacy Kyber)
            (0xCE53_437Fu64, Ec),    // CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN
        ] {
            assert_eq!(infer_family(id), Some(family), "id 0x{id:08x}");
        }
        // Neighbors stay unlisted: the legacy Kyber use id is out of
        // scope, and hostile-width aliases never match (full-width
        // equality like every §4.2 set).
        for id in [
            0xCE53_437Eu64, // CKM_NSS_KYBER (out of scope)
            0xCE53_4381u64 | (1 << 32),
            0xCE53_4381u64 | (1 << 1), // 0xCE534383: adjacent unlisted id
            0xCE53_437Fu64 | (1 << 32),
            0xCE53_437Fu64 | (1 << 7), // 0xCE5343FF: unassigned NSS gap
        ] {
            assert_eq!(infer_family(id), None, "id 0x{id:x} infers nothing");
        }
    }

    /// The NSS encapsulate/decapsulate id sizes exactly like standard
    /// ML-KEM (FIPS 203 Table 2); the three vendor keygen ids are
    /// family-only (no length map — keygen carries no §5.1 position).
    #[test]
    fn nss_vendor_kem_sizes() {
        use EvidenceTag::*;
        for (octets, set) in [
            (768, "ml_kem_512"),
            (1088, "ml_kem_768"),
            (1568, "ml_kem_1024"),
        ] {
            for tag in [EncapsulateOutput, DecapsulateInput] {
                assert_eq!(
                    classify_size(Some(0xCE53_4381), tag, octets),
                    SizeOutcome::Inferred(SizeDetail::PqcSet {
                        parameter_set: set,
                        octets,
                    }),
                    "{octets} octets"
                );
            }
        }
        assert_eq!(
            classify_size(Some(0xCE53_4381), DecapsulateInput, 769),
            SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH
            }
        );
        for id in [0xCE53_437Du64, 0xCE53_437Fu64, 0xCE53_4380u64] {
            for tag in [EncapsulateOutput, DecapsulateInput] {
                assert_eq!(
                    classify_size(Some(id), tag, 1088),
                    SizeOutcome::Unsupported {
                        reason: REASON_FAMILY_ONLY_SUBSET
                    },
                    "keygen id 0x{id:08x} is family-only"
                );
            }
        }
    }

    /// §4.5 over the NSS vendor ids: the ECDHE keygen id qualifies
    /// Montgomery (NSS generates X25519 through it), and the ML-KEM
    /// vendor ids behave exactly like standard ML-KEM.
    #[test]
    fn nss_vendor_ids_under_family_compatibility() {
        use EstablishedKind as E;
        use KeyFamily as F;
        assert!(families_compatible(
            F::Ec,
            0xCE53_437F,
            E::Ec {
                curve: SafeCurve::Secp256r1
            }
        ));
        assert!(families_compatible(F::Ec, 0xCE53_437F, E::Montgomery));
        assert!(families_compatible(
            F::MlKem,
            0xCE53_4381,
            E::MlKem { set: "ml_kem_768" }
        ));
        assert!(!families_compatible(
            F::MlKem,
            0xCE53_4381,
            E::MlDsa { set: "ml_dsa_65" }
        ));
        assert!(size_compatible(
            &SizeDetail::PqcSet {
                parameter_set: "ml_kem_768",
                octets: 1088,
            },
            0xCE53_4381,
            E::MlKem { set: "ml_kem_768" }
        ));
        assert!(!size_compatible(
            &SizeDetail::PqcSet {
                parameter_set: "ml_kem_768",
                octets: 1088,
            },
            0xCE53_4381,
            E::MlKem { set: "ml_kem_512" }
        ));
    }

    /// Family value/display spellings (§10.2 enum + §10.3 fragments).
    #[test]
    fn family_spellings() {
        for (family, value, display) in [
            (KeyFamily::Rsa, "rsa", "RSA"),
            (KeyFamily::Ec, "ec", "EC"),
            (KeyFamily::Eddsa, "eddsa", "EdDSA"),
            (KeyFamily::Xeddsa, "xeddsa", "XEdDSA"),
            (KeyFamily::Secret, "secret", "secret-key"),
            (KeyFamily::Dsa, "dsa", "DSA"),
            (KeyFamily::Dh, "dh", "DH"),
            (KeyFamily::Aes, "aes", "AES"),
            (KeyFamily::GenericSecret, "generic_secret", "generic-secret"),
            (KeyFamily::Hkdf, "hkdf", "HKDF"),
            (KeyFamily::MlKem, "ml_kem", "ML-KEM"),
            (KeyFamily::MlDsa, "ml_dsa", "ML-DSA"),
            (KeyFamily::SlhDsa, "slh_dsa", "SLH-DSA"),
            (KeyFamily::Chacha20, "chacha20", "ChaCha20"),
            (KeyFamily::Poly1305, "poly1305", "Poly1305"),
            (KeyFamily::Des, "des", "DES"),
            (KeyFamily::Des3, "des3", "DES3"),
            (KeyFamily::Camellia, "camellia", "Camellia"),
            (KeyFamily::Aria, "aria", "Aria"),
            (KeyFamily::Seed, "seed", "SEED"),
            (KeyFamily::Gost, "gost", "GOST"),
        ] {
            assert_eq!(family_value(family), value);
            assert_eq!(family_display(family), display);
        }
    }

    /// [`KeyLabel`] to §4.5 kind mapping.
    #[test]
    fn established_kind_mapping() {
        use crate::semantics_objects::{KeyLabel, PqcCode};
        assert_eq!(
            established_kind(KeyLabel::Rsa { modulus_bits: 2048 }),
            EstablishedKind::Rsa { bits: 2048 }
        );
        assert_eq!(
            established_kind(KeyLabel::Aes { value_len: 32 }),
            EstablishedKind::Aes { bytes: 32 }
        );
        assert_eq!(
            established_kind(KeyLabel::Ec {
                curve: SafeCurve::Secp256r1
            }),
            EstablishedKind::Ec {
                curve: SafeCurve::Secp256r1
            }
        );
        assert_eq!(
            established_kind(KeyLabel::Ec {
                curve: SafeCurve::X25519
            }),
            EstablishedKind::Montgomery
        );
        assert_eq!(
            established_kind(KeyLabel::Ec {
                curve: SafeCurve::Ed25519
            }),
            EstablishedKind::Edwards {
                curve: SafeCurve::Ed25519
            }
        );
        assert_eq!(
            established_kind(KeyLabel::Hkdf { value_len: 32 }),
            EstablishedKind::Hkdf { bytes: 32 }
        );
        assert_eq!(
            established_kind(KeyLabel::GenericSecret { value_len: 16 }),
            EstablishedKind::GenericSecret { bytes: 16 }
        );
        assert_eq!(
            established_kind(KeyLabel::Pqc(PqcCode::MlKem768)),
            EstablishedKind::MlKem { set: "ml_kem_768" }
        );
        assert_eq!(
            established_kind(KeyLabel::Pqc(PqcCode::MlDsa65)),
            EstablishedKind::MlDsa { set: "ml_dsa_65" }
        );
        assert_eq!(
            established_kind(KeyLabel::Pqc(PqcCode::SlhDsaShake128s)),
            EstablishedKind::SlhDsa {
                set: "slh_dsa_128s"
            }
        );
    }

    /// Every §4.5 row, both directions of the qualifiers, plus the
    /// cross-name default (everything else conflicts) and the inert
    /// des2/des3 pair.
    #[test]
    fn compat_table() {
        const ECDH1: u64 = 0x1050;
        const ECDH1_COF: u64 = 0x1051;
        const ECMQV: u64 = 0x1052;
        const ECDH_AES_KW: u64 = 0x1053;
        const ECDSA: u64 = 0x1041;
        const XTS: u64 = 0x1071;
        const AES_CBC: u64 = 0x1082;
        const RSA_PKCS: u64 = 0x0001;
        const CONCAT: u64 = 0x0360;
        const HKDF: u64 = 0x402A;
        const XEDDSA: u64 = 0x4029;
        let rsa = EstablishedKind::Rsa { bits: 2048 };
        let mont = EstablishedKind::Montgomery;
        let edw = EstablishedKind::Edwards {
            curve: SafeCurve::Ed25519,
        };
        let generic = EstablishedKind::GenericSecret { bytes: 32 };
        let hkdf = EstablishedKind::Hkdf { bytes: 32 };
        let aes = EstablishedKind::Aes { bytes: 16 };
        let xts = EstablishedKind::AesXts;
        // Same-name pairs.
        assert!(families_compatible(KeyFamily::Rsa, RSA_PKCS, rsa));
        assert!(families_compatible(
            KeyFamily::Ec,
            ECDSA,
            EstablishedKind::Ec {
                curve: SafeCurve::Secp256r1
            }
        ));
        assert!(families_compatible(KeyFamily::Aes, AES_CBC, aes));
        assert!(families_compatible(KeyFamily::Hkdf, HKDF, hkdf));
        // X25519 + ECDH1 compatible (qualified); ECMQV/ECDSA are not.
        assert!(families_compatible(KeyFamily::Ec, ECDH1, mont));
        assert!(families_compatible(KeyFamily::Ec, ECDH1_COF, mont));
        assert!(families_compatible(KeyFamily::Ec, ECDH_AES_KW, mont));
        assert!(!families_compatible(KeyFamily::Ec, ECMQV, mont));
        assert!(!families_compatible(KeyFamily::Ec, ECDSA, mont));
        // Generic-secret + HKDF cross-compatible (TLS 1.3 case).
        assert!(families_compatible(KeyFamily::Hkdf, HKDF, generic));
        assert!(families_compatible(KeyFamily::GenericSecret, HKDF, hkdf));
        // XTS only under XTS.
        assert!(families_compatible(KeyFamily::Aes, XTS, xts));
        assert!(!families_compatible(KeyFamily::Aes, AES_CBC, xts));
        // XEDDSA + Montgomery compatible, + Edwards conflicting.
        assert!(families_compatible(KeyFamily::Xeddsa, XEDDSA, mont));
        assert!(!families_compatible(KeyFamily::Xeddsa, XEDDSA, edw));
        // RSA-established + ECDSA-inferred conflicting.
        assert!(!families_compatible(KeyFamily::Ec, ECDSA, rsa));
        // `secret` never flips, either direction, any established kind.
        for established in [rsa, mont, edw, generic, hkdf, aes, xts] {
            assert!(families_compatible(KeyFamily::Secret, CONCAT, established));
        }
        // des2/des3 inert: unlisted kinds never arrive, and same-name
        // pairs hold where the table names them.
        assert!(families_compatible(
            KeyFamily::Des3,
            0x132,
            EstablishedKind::Des3
        ));
        assert!(families_compatible(
            KeyFamily::Des3,
            0x132,
            EstablishedKind::Des2
        ));
        assert!(!families_compatible(
            KeyFamily::Des,
            0x121,
            EstablishedKind::Des3
        ));
        // Cross-name default: everything else conflicts.
        assert!(!families_compatible(KeyFamily::Rsa, RSA_PKCS, aes));
        assert!(!families_compatible(KeyFamily::Aes, AES_CBC, rsa));
        assert!(!families_compatible(
            KeyFamily::Chacha20,
            0x1226,
            EstablishedKind::Poly1305
        ));
    }

    /// The remaining §4.5 same-name rows (R3 top-up): every
    /// same-name-only pair holds, and cross pairs conflict.
    #[test]
    fn compat_same_name_matrix() {
        use EstablishedKind as E;
        use KeyFamily as F;
        for (family, mechanism, established) in [
            (F::Dsa, 0x0011u64, E::Dsa),
            (F::Dh, 0x0021u64, E::Dh),
            (F::Dh, 0x0031u64, E::X9_42Dh),
            (F::MlKem, 0x0017u64, E::MlKem { set: "ml_kem_768" }),
            (F::MlDsa, 0x001Du64, E::MlDsa { set: "ml_dsa_65" }),
            (
                F::SlhDsa,
                0x002Eu64,
                E::SlhDsa {
                    set: "slh_dsa_128s",
                },
            ),
            (F::Chacha20, 0x1226u64, E::Chacha20),
            (F::Poly1305, 0x1228u64, E::Poly1305),
            (F::Des, 0x0121u64, E::Des),
            (F::Des3, 0x0132u64, E::Des3),
            (F::Camellia, 0x0551u64, E::Camellia),
            (F::Aria, 0x0561u64, E::Aria),
            (F::Seed, 0x0651u64, E::Seed),
            (F::Gost, 0x1221u64, E::Gost),
            (
                F::Eddsa,
                0x1057u64,
                E::Edwards {
                    curve: SafeCurve::Ed25519,
                },
            ),
        ] {
            assert!(
                families_compatible(family, mechanism, established),
                "{family:?} holds its name"
            );
        }
        // Cross pairs conflict (same-name-only rows).
        assert!(!families_compatible(
            F::MlKem,
            0x0017,
            E::MlDsa { set: "ml_dsa_65" }
        ));
        assert!(!families_compatible(F::Des, 0x0121, E::Des3));
        assert!(!families_compatible(F::Eddsa, 0x1057, E::Montgomery));
        assert!(!families_compatible(F::Dh, 0x0021, E::Rsa { bits: 2048 }));
    }

    /// §3 size compatibility: family gate first, then exact size
    /// params; demonstrable contradiction only.
    #[test]
    fn size_compatible_matrix() {
        use EstablishedKind as E;
        let rsa_2048 = SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        };
        // RSA bytes against established bits.
        assert!(size_compatible(&rsa_2048, 0x0001, E::Rsa { bits: 2048 }));
        assert!(!size_compatible(&rsa_2048, 0x0001, E::Rsa { bits: 1024 }));
        assert!(size_compatible(&rsa_2048, 0x0001, E::Rsa { bits: 2041 }));
        assert!(!size_compatible(&rsa_2048, 0x0001, E::Aes { bytes: 16 }));
        // EC field octets against established curves (the
        // production class shape; compatibility reads octets only,
        // never the fill).
        let ec_64 = SizeDetail::Ec {
            curve: None,
            octets: 64,
        };
        assert!(size_compatible(
            &ec_64,
            0x1044,
            E::Ec {
                curve: SafeCurve::Secp256r1
            }
        ));
        assert!(!size_compatible(
            &ec_64,
            0x1044,
            E::Ec {
                curve: SafeCurve::Secp384r1
            }
        ));
        assert!(!size_compatible(&ec_64, 0x1044, E::Montgomery));
        // Edwards curves.
        let ed25519 = SizeDetail::Eddsa {
            curve: "ed25519",
            octets: 64,
        };
        assert!(size_compatible(
            &ed25519,
            0x1057,
            E::Edwards {
                curve: SafeCurve::Ed25519
            }
        ));
        assert!(!size_compatible(
            &ed25519,
            0x1057,
            E::Edwards {
                curve: SafeCurve::Ed448
            }
        ));
        // PQC sets.
        let kem_768 = SizeDetail::PqcSet {
            parameter_set: "ml_kem_768",
            octets: 1088,
        };
        assert!(size_compatible(
            &kem_768,
            0x0017,
            E::MlKem { set: "ml_kem_768" }
        ));
        assert!(!size_compatible(
            &kem_768,
            0x0017,
            E::MlKem { set: "ml_kem_512" }
        ));
        assert!(!size_compatible(
            &kem_768,
            0x0017,
            E::MlDsa { set: "ml_dsa_65" }
        ));
        // Wrapped material against exact secret lengths; unmeasurable
        // pairs stay compatible.
        let wrapped_16 = SizeDetail::WrappedMaterial {
            material_octets: 16,
            octets: 24,
        };
        assert!(size_compatible(&wrapped_16, 0x2109, E::Aes { bytes: 16 }));
        assert!(!size_compatible(&wrapped_16, 0x2109, E::Aes { bytes: 32 }));
        assert!(size_compatible(&wrapped_16, 0x2109, E::Rsa { bits: 2048 }));
        assert!(size_compatible(
            &wrapped_16,
            0x2109,
            E::Ec {
                curve: SafeCurve::Secp256r1
            }
        ));
    }

    /// Every §5.2 triple: standard RSA classes, masked non-standard
    /// octets, the hybrid exclusion, ECDSA curves + DER negative,
    /// EdDSA/XEdDSA, PQC sets, DSA classes, AES-KW wrapped material +
    /// U1 shape, padded-wrap ambiguity, and every negative family.
    #[test]
    fn size_triples() {
        use EvidenceTag::*;
        const RSA_PKCS: u64 = 0x0001;
        const RSA_AES_KW: u64 = 0x1054;
        const ECDSA: u64 = 0x1041;
        const EDDSA: u64 = 0x1057;
        const XEDDSA: u64 = 0x4029;
        const ML_KEM: u64 = 0x0017;
        const ML_DSA: u64 = 0x001D;
        const SLH_DSA: u64 = 0x002E;
        const DSA: u64 = 0x0011;
        const AES_KW: u64 = 0x2109;
        const AES_KWP: u64 = 0x210B;
        const AES_GCM: u64 = 0x1087;
        const HMAC: u64 = 0x0251;
        const DES_ECB: u64 = 0x0121;
        const CHACHA20: u64 = 0x1226;
        // Standard RSA octet lengths name the standard size.
        for (octets, class) in [(128, 1024), (256, 2048), (384, 3072), (512, 4096)] {
            assert_eq!(
                classify_size(Some(RSA_PKCS), SignOutput, octets),
                SizeOutcome::Inferred(SizeDetail::Rsa {
                    size_class: Some(class),
                    modulus_bytes: octets,
                }),
                "{octets} octets"
            );
        }
        // The 2041-bit control shape: 256 bytes classifies 2048 with
        // the byte count beside it (the metadata_at_use pin is at the
        // reducer seam).
        assert_eq!(
            classify_size(Some(RSA_PKCS), SignOutput, 256),
            SizeOutcome::Inferred(SizeDetail::Rsa {
                size_class: Some(2048),
                modulus_bytes: 256,
            })
        );
        // Non-standard admitted octets mask the class, byte count only.
        assert_eq!(
            classify_size(Some(RSA_PKCS), SignOutput, 257),
            SizeOutcome::Inferred(SizeDetail::Rsa {
                size_class: None,
                modulus_bytes: 257,
            })
        );
        assert_eq!(
            classify_size(Some(RSA_PKCS), VerifyInput, 192),
            SizeOutcome::Inferred(SizeDetail::Rsa {
                size_class: None,
                modulus_bytes: 192,
            })
        );
        // Outside 64..=2048 is unsupported (anti-alias bound).
        assert_eq!(
            classify_size(Some(RSA_PKCS), SignOutput, 63),
            SizeOutcome::Unsupported {
                reason: REASON_OUTSIDE_ADMISSION_BOUND
            }
        );
        assert_eq!(
            classify_size(Some(RSA_PKCS), SignOutput, 2049),
            SizeOutcome::Unsupported {
                reason: REASON_OUTSIDE_ADMISSION_BOUND
            }
        );
        // The hybrid wrap sizes neither key.
        assert_eq!(
            classify_size(Some(RSA_AES_KW), WrapOutput, 296),
            SizeOutcome::Unknown {
                reason: REASON_HYBRID_WRAP_FORMAT
            }
        );
        // ECDSA raw lengths name size classes, never curves;
        // anything else is DER/other.
        for octets in [64, 96, 132] {
            assert_eq!(
                classify_size(Some(ECDSA), SignOutput, octets),
                SizeOutcome::Inferred(SizeDetail::Ec {
                    curve: None,
                    octets
                }),
                "{octets} octets"
            );
        }
        assert_eq!(
            classify_size(Some(ECDSA), VerifyInput, 70),
            SizeOutcome::Unknown {
                reason: REASON_VARIABLE_LENGTH_ENCODING
            }
        );
        // EdDSA fixed lengths determine the curve; XEdDSA never aliases.
        assert_eq!(
            classify_size(Some(EDDSA), SignOutput, 64),
            SizeOutcome::Inferred(SizeDetail::Eddsa {
                curve: "ed25519",
                octets: 64,
            })
        );
        assert_eq!(
            classify_size(Some(EDDSA), VerifyInput, 114),
            SizeOutcome::Inferred(SizeDetail::Eddsa {
                curve: "ed448",
                octets: 114,
            })
        );
        assert_eq!(
            classify_size(Some(EDDSA), SignOutput, 65),
            SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH
            }
        );
        assert_eq!(
            classify_size(Some(XEDDSA), SignOutput, 64),
            SizeOutcome::Unknown {
                reason: REASON_FAMILY_ONLY_SUBSET
            }
        );
        // PQC ciphertext/signature lengths name parameter sets.
        for (octets, set) in [
            (768, "ml_kem_512"),
            (1088, "ml_kem_768"),
            (1568, "ml_kem_1024"),
        ] {
            assert_eq!(
                classify_size(Some(ML_KEM), EncapsulateOutput, octets),
                SizeOutcome::Inferred(SizeDetail::PqcSet {
                    parameter_set: set,
                    octets,
                }),
                "{octets} octets"
            );
        }
        assert_eq!(
            classify_size(Some(ML_KEM), DecapsulateInput, 769),
            SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH
            }
        );
        for (octets, set) in [
            (2420, "ml_dsa_44"),
            (3309, "ml_dsa_65"),
            (4627, "ml_dsa_87"),
        ] {
            assert_eq!(
                classify_size(Some(ML_DSA), SignOutput, octets),
                SizeOutcome::Inferred(SizeDetail::PqcSet {
                    parameter_set: set,
                    octets,
                }),
                "{octets} octets"
            );
        }
        for (octets, set) in [
            (7856, "slh_dsa_128s"),
            (17088, "slh_dsa_128f"),
            (16224, "slh_dsa_192s"),
            (35664, "slh_dsa_192f"),
            (29792, "slh_dsa_256s"),
            (49856, "slh_dsa_256f"),
        ] {
            assert_eq!(
                classify_size(Some(SLH_DSA), VerifyInput, octets),
                SizeOutcome::Inferred(SizeDetail::PqcSet {
                    parameter_set: set,
                    octets,
                }),
                "{octets} octets"
            );
        }
        // DSA legacy classes.
        for (octets, label) in [
            (40, "dsa_1024"),
            (56, "dsa_2048_224"),
            (64, "dsa_2048_256_or_3072"),
        ] {
            assert_eq!(
                classify_size(Some(DSA), SignOutput, octets),
                SizeOutcome::Inferred(SizeDetail::DsaClass { label, octets }),
                "{octets} octets"
            );
        }
        // AES-KW output sizes the wrapped key (L-8); padded variants
        // are ambiguous; short outputs unmappable.
        assert_eq!(
            classify_size(Some(AES_KW), WrapOutput, 32),
            SizeOutcome::Inferred(SizeDetail::WrappedMaterial {
                material_octets: 24,
                octets: 32,
            })
        );
        assert_eq!(
            classify_size(Some(AES_KW), UnwrapInput, 40),
            SizeOutcome::Inferred(SizeDetail::WrappedMaterial {
                material_octets: 32,
                octets: 40,
            })
        );
        assert_eq!(
            classify_size(Some(AES_KWP), WrapOutput, 32),
            SizeOutcome::Unknown {
                reason: REASON_PADDING_AMBIGUITY
            }
        );
        assert_eq!(
            classify_size(Some(AES_KW), WrapOutput, 7),
            SizeOutcome::Unknown {
                reason: REASON_UNMAPPED_LENGTH
            }
        );
        // Closed negatives: HMAC/GCM/stream lengths, legacy ciphers,
        // unlisted mechanisms and kind mismatches never neighbor-map.
        assert_eq!(
            classify_size(Some(HMAC), SignOutput, 32),
            SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP
            }
        );
        assert_eq!(
            classify_size(Some(AES_GCM), EncryptOutput, 100),
            SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP
            }
        );
        assert_eq!(
            classify_size(Some(CHACHA20), EncryptOutput, 100),
            SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP
            }
        );
        assert_eq!(
            classify_size(Some(DES_ECB), EncryptOutput, 64),
            SizeOutcome::Unsupported {
                reason: REASON_NO_LENGTH_MAP
            }
        );
        assert_eq!(
            classify_size(Some(0x0500), SignOutput, 256),
            SizeOutcome::Unknown {
                reason: REASON_UNLISTED_MECHANISM
            }
        );
        assert_eq!(
            classify_size(None, SignOutput, 256),
            SizeOutcome::Unknown {
                reason: REASON_UNLISTED_MECHANISM
            }
        );
        assert_eq!(
            classify_size(Some(RSA_PKCS), EncapsulateOutput, 256),
            SizeOutcome::Unknown {
                reason: REASON_NO_LENGTH_MAP
            }
        );
    }

    /// AES-KW admission bound: material through 8191 octets (wrap
    /// output 8199) sizes the wrapped key; above it the length is
    /// unsupported with the admission-bound reason (the RSA 64..=2048
    /// anti-alias precedent). Literal values: the twin pins the
    /// boundary itself, not the constant's spelling.
    #[test]
    fn wrapped_material_admission_bound() {
        use EvidenceTag::{UnwrapInput, WrapOutput};
        assert_eq!(
            classify_size(Some(AES_KW_ID), WrapOutput, 8199),
            SizeOutcome::Inferred(SizeDetail::WrappedMaterial {
                material_octets: 8191,
                octets: 8199,
            })
        );
        assert_eq!(
            classify_size(Some(AES_KW_ID), WrapOutput, 8200),
            SizeOutcome::Unsupported {
                reason: REASON_OUTSIDE_ADMISSION_BOUND
            }
        );
        assert_eq!(
            classify_size(Some(AES_KW_ID), UnwrapInput, 8200),
            SizeOutcome::Unsupported {
                reason: REASON_OUTSIDE_ADMISSION_BOUND
            }
        );
    }

    /// Category to evidence-kind mapping (reducer seam vocabulary).
    #[test]
    fn evidence_tags() {
        use EvidenceTag::*;
        for (category, expected) in [
            ("sign", Some(SignOutput)),
            ("sign_recover", Some(SignOutput)),
            ("verify", Some(VerifyInput)),
            ("encrypt", Some(EncryptOutput)),
            ("decrypt", Some(DecryptInput)),
            ("wrap", Some(WrapOutput)),
            ("unwrap", Some(UnwrapInput)),
            ("encapsulate", Some(EncapsulateOutput)),
            ("decapsulate", Some(DecapsulateInput)),
            ("verify_recover", None),
            ("derive", None),
            ("digest", None),
            ("generate_key", None),
            ("message_sign", None),
            ("operation", None),
            ("direct", None),
            ("unknown", None),
        ] {
            assert_eq!(evidence_tag_for_category(category), expected, "{category}");
        }
    }
