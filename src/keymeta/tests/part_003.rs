
    /// The twelve parameter sets a length can name, and their display names.
    #[test]
    fn every_length_derived_pqc_set_has_its_display_name() {
        for (set, display) in [
            ("ml_kem_512", "ML-KEM-512"),
            ("ml_kem_768", "ML-KEM-768"),
            ("ml_kem_1024", "ML-KEM-1024"),
            ("ml_dsa_44", "ML-DSA-44"),
            ("ml_dsa_65", "ML-DSA-65"),
            ("ml_dsa_87", "ML-DSA-87"),
            ("slh_dsa_128s", "SLH-DSA-128s"),
            ("slh_dsa_128f", "SLH-DSA-128f"),
            ("slh_dsa_192s", "SLH-DSA-192s"),
            ("slh_dsa_192f", "SLH-DSA-192f"),
            ("slh_dsa_256s", "SLH-DSA-256s"),
            ("slh_dsa_256f", "SLH-DSA-256f"),
        ] {
            assert_eq!(pqc_set_display(set), display);
        }
    }

    /// Evidence schema spellings, `-v` nouns, and size displays.
    #[test]
    fn evidence_and_size_spellings() {
        use EvidenceTag::*;
        for (tag, value, noun) in [
            (SignOutput, "sign_output", "signature"),
            (VerifyInput, "verify_input", "signature"),
            (EncryptOutput, "encrypt_output", "ciphertext"),
            (DecryptInput, "decrypt_input", "ciphertext"),
            (WrapOutput, "wrap_output", "wrap output"),
            (UnwrapInput, "unwrap_input", "unwrap input"),
            (EncapsulateOutput, "encapsulate_output", "ciphertext"),
            (DecapsulateInput, "decapsulate_input", "ciphertext"),
        ] {
            assert_eq!(evidence_value(tag), value);
            assert_eq!(evidence_noun(tag), noun);
        }
        // Masked classes never render a range.
        assert_eq!(masked_rsa_class(256), "2,0xx");
        assert_eq!(masked_rsa_class(192), "1,5xx");
        assert_eq!(masked_rsa_class(64), "5xx");
        // Concise labels.
        let rsa = SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        };
        assert_eq!(size_concise(&rsa), "RSA 2048");
        let masked = SizeDetail::Rsa {
            size_class: None,
            modulus_bytes: 257,
        };
        assert_eq!(size_concise(&masked), "RSA (non-standard length)");
        let ec = SizeDetail::Ec {
            curve: Some("p256"),
            octets: 64,
        };
        assert_eq!(size_concise(&ec), "EC P-256");
        let ec_class = SizeDetail::Ec {
            curve: None,
            octets: 64,
        };
        assert_eq!(size_concise(&ec_class), "EC 256-bit class");
        let pqc = SizeDetail::PqcSet {
            parameter_set: "ml_kem_768",
            octets: 1088,
        };
        assert_eq!(size_concise(&pqc), "ML-KEM-768");
        let wrapped = SizeDetail::WrappedMaterial {
            material_octets: 24,
            octets: 32,
        };
        assert_eq!(size_concise(&wrapped), "wrapped material 24 bytes");
        // Verbose fragments (§10.3 pins).
        assert_eq!(
            size_verbose(&rsa, SignOutput),
            "RSA 2048 (from signature length)"
        );
        assert_eq!(
            size_verbose(&masked, SignOutput),
            "RSA, 2,0xx-bit class (from signature length)"
        );
        assert_eq!(
            size_verbose(&ec, VerifyInput),
            "EC P-256 (from signature length)"
        );
        assert_eq!(
            size_verbose(&ec_class, SignOutput),
            "EC 256-bit class (from signature length)"
        );
        assert_eq!(
            size_verbose(&pqc, EncapsulateOutput),
            "ML-KEM-768 (from ciphertext length)"
        );
        assert_eq!(
            size_verbose(&wrapped, WrapOutput),
            "wrapped material 24 bytes (from 32-byte wrap output, about wrapped key)"
        );
        // Size-implied families (wrapped material types nothing).
        assert_eq!(size_family(&rsa), Some(KeyFamily::Rsa));
        assert_eq!(size_family(&ec), Some(KeyFamily::Ec));
        assert_eq!(size_family(&ec_class), Some(KeyFamily::Ec));
        assert_eq!(size_family(&pqc), Some(KeyFamily::MlKem));
        assert_eq!(size_family(&wrapped), None);
    }

    /// Same-size comparison ignores evidence tags by construction
    /// (tags are not parameters): equal kinds with equal params match
    /// across tags; any param or kind difference does not.
    #[test]
    fn same_size_ignores_tags() {
        let rsa = || SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        };
        assert!(same_size(&rsa(), &rsa()));
        assert!(!same_size(
            &rsa(),
            &SizeDetail::Rsa {
                size_class: Some(3072),
                modulus_bytes: 384,
            }
        ));
        assert!(!same_size(
            &rsa(),
            &SizeDetail::Rsa {
                size_class: None,
                modulus_bytes: 256,
            }
        ));
        assert!(same_size(
            &SizeDetail::Ec {
                curve: None,
                octets: 64,
            },
            &SizeDetail::Ec {
                curve: None,
                octets: 64,
            }
        ));
        // The established fill never splits a size: a class pinned
        // before its label arrived still matches the filled repeat.
        assert!(same_size(
            &SizeDetail::Ec {
                curve: None,
                octets: 64,
            },
            &SizeDetail::Ec {
                curve: Some("p256"),
                octets: 64,
            }
        ));
        assert!(!same_size(
            &SizeDetail::Ec {
                curve: None,
                octets: 64,
            },
            &SizeDetail::Ec {
                curve: None,
                octets: 96,
            }
        ));
        assert!(!same_size(
            &rsa(),
            &SizeDetail::WrappedMaterial {
                material_octets: 24,
                octets: 32,
            }
        ));
    }

    /// Concise combined labels per size kind.
    #[test]
    fn concise_labels() {
        let rsa = SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        };
        assert_eq!(concise_label(KeyFamily::Rsa, &rsa), "RSA 2048");
        let masked = SizeDetail::Rsa {
            size_class: None,
            modulus_bytes: 257,
        };
        assert_eq!(
            concise_label(KeyFamily::Rsa, &masked),
            "RSA (non-standard length)"
        );
        let ec = SizeDetail::Ec {
            curve: Some("p256"),
            octets: 64,
        };
        assert_eq!(concise_label(KeyFamily::Ec, &ec), "EC P-256");
        let ec_class = SizeDetail::Ec {
            curve: None,
            octets: 64,
        };
        assert_eq!(concise_label(KeyFamily::Ec, &ec_class), "EC 256-bit class");
        let eddsa = SizeDetail::Eddsa {
            curve: "ed25519",
            octets: 64,
        };
        assert_eq!(concise_label(KeyFamily::Eddsa, &eddsa), "Ed25519");
        let dsa = SizeDetail::DsaClass {
            label: "dsa_1024",
            octets: 40,
        };
        assert_eq!(concise_label(KeyFamily::Dsa, &dsa), "DSA 1024-bit class");
        let pqc = SizeDetail::PqcSet {
            parameter_set: "ml_kem_768",
            octets: 1088,
        };
        assert_eq!(concise_label(KeyFamily::MlKem, &pqc), "ML-KEM-768");
        let wrapped = SizeDetail::WrappedMaterial {
            material_octets: 24,
            octets: 32,
        };
        assert_eq!(
            concise_label(KeyFamily::Aes, &wrapped),
            "AES wrapped material 24 bytes"
        );
    }

    /// Verbose fragments for the remaining size kinds: DSA classes,
    /// EdDSA curves, PQC sets with the SHA-2/SHAKE ambiguity said
    /// aloud, and the U1 noun.
    #[test]
    fn verbose_fragments() {
        use EvidenceTag::*;
        let dsa = SizeDetail::DsaClass {
            label: "dsa_2048_224",
            octets: 56,
        };
        assert_eq!(
            size_verbose(&dsa, SignOutput),
            "DSA 2048/224 class (from signature length)"
        );
        let eddsa = SizeDetail::Eddsa {
            curve: "ed448",
            octets: 114,
        };
        assert_eq!(
            size_verbose(&eddsa, VerifyInput),
            "Ed448 (from signature length)"
        );
        let pqc = SizeDetail::PqcSet {
            parameter_set: "slh_dsa_128s",
            octets: 7856,
        };
        assert_eq!(
            size_verbose(&pqc, SignOutput),
            "SLH-DSA-128s (from signature length; SHA-2/SHAKE ambiguous)"
        );
        let ml = SizeDetail::PqcSet {
            parameter_set: "ml_kem_768",
            octets: 1088,
        };
        assert_eq!(
            size_verbose(&ml, DecapsulateInput),
            "ML-KEM-768 (from ciphertext length)"
        );
        let wrapped = SizeDetail::WrappedMaterial {
            material_octets: 24,
            octets: 32,
        };
        assert_eq!(
            size_verbose(&wrapped, UnwrapInput),
            "wrapped material 24 bytes (from 32-byte wrapped key)"
        );
        assert_eq!(
            size_verbose(
                &SizeDetail::Rsa {
                    size_class: Some(2048),
                    modulus_bytes: 256,
                },
                UnwrapInput,
            ),
            "RSA 2048 (from unwrap input length)"
        );
    }

    /// Reason display phrases (explicit, never mechanical).
    #[test]
    fn reason_displays() {
        for (reason, display) in [
            (REASON_UNLISTED_MECHANISM, "unlisted mechanism"),
            // Ruled contract: a mechanism-less completion names its
            // family unknown with no_mechanism.
            (REASON_NO_MECHANISM, "no mechanism"),
            (
                REASON_OPERATION_KEY_ONLY,
                "mechanism types the operation key",
            ),
            (REASON_SIZE_INFERENCE_OFF, "needs --key-sizes"),
            (REASON_KEY_SIZES_UNAVAILABLE, "key sizes unavailable"),
            (REASON_NO_LENGTH_EVIDENCE, "no length evidence"),
            (REASON_LENGTH_UNAVAILABLE, "length unavailable"),
            (REASON_HYBRID_WRAP_FORMAT, "hybrid wrap format"),
            (REASON_VARIABLE_LENGTH_ENCODING, "variable-length encoding"),
            (REASON_PADDING_AMBIGUITY, "padding ambiguity"),
            (REASON_UNMAPPED_LENGTH, "unmapped length"),
            (REASON_NO_LENGTH_MAP, "no length map for this mechanism"),
            (REASON_FAMILY_ONLY_SUBSET, "family-only mechanism"),
            (REASON_OUTSIDE_ADMISSION_BOUND, "outside admission bound"),
        ] {
            assert_eq!(reason_display(reason), display, "{reason}");
        }
    }

    /// An ECDSA signature length alone never names a curve: 64-octet
    /// signatures are P-256, secp256k1 or brainpoolP256r1 (96-octet
    /// likewise P-384/brainpoolP384r1), so the inference publishes
    /// the size class and the curve appears only beside an
    /// established curve.
    #[test]
    fn ecdsa_length_alone_publishes_class_without_curve() {
        use EvidenceTag::*;
        const ECDSA: u64 = 0x1041;
        for (octets, class) in [
            (64, "EC 256-bit class"),
            (96, "EC 384-bit class"),
            (132, "EC 521-bit class"),
        ] {
            let SizeOutcome::Inferred(detail) = classify_size(Some(ECDSA), SignOutput, octets)
            else {
                panic!("{octets} octets still classifies");
            };
            assert_eq!(size_concise(&detail), class, "{octets} octets");
            assert_eq!(
                size_verbose(&detail, SignOutput),
                format!("{class} (from signature length)"),
                "{octets} octets"
            );
        }
    }

    /// The established-curve fill: a class fills only beside a
    /// combined label that establishes a NIST curve the length
    /// agrees with. A mismatching label, a non-NIST curve, a missing
    /// label or mechanism, and every non-EC detail keep the class.
    #[test]
    fn established_curve_fills_only_on_agreement() {
        use EstablishedKind as E;
        const ECDSA: u64 = 0x1041;
        let class = || SizeDetail::Ec {
            curve: None,
            octets: 64,
        };
        assert_eq!(
            with_established_curve(
                class(),
                Some(E::Ec {
                    curve: SafeCurve::Secp256r1
                }),
                Some(ECDSA)
            ),
            SizeDetail::Ec {
                curve: Some("p256"),
                octets: 64,
            }
        );
        // A mismatching label never fills (the conflict arm, not the
        // fill, owns the disagreement).
        assert_eq!(
            with_established_curve(
                class(),
                Some(E::Ec {
                    curve: SafeCurve::Secp384r1
                }),
                Some(ECDSA)
            ),
            class()
        );
        // A non-NIST established curve never fills.
        assert_eq!(
            with_established_curve(class(), Some(E::Montgomery), Some(ECDSA)),
            class()
        );
        // No label or no mechanism never fills.
        assert_eq!(with_established_curve(class(), None, Some(ECDSA)), class());
        assert_eq!(
            with_established_curve(
                class(),
                Some(E::Ec {
                    curve: SafeCurve::Secp256r1
                }),
                None
            ),
            class()
        );
        // Non-EC details pass through untouched.
        let rsa = SizeDetail::Rsa {
            size_class: Some(2048),
            modulus_bytes: 256,
        };
        assert_eq!(
            with_established_curve(
                rsa.clone(),
                Some(E::Ec {
                    curve: SafeCurve::Secp256r1
                }),
                Some(ECDSA)
            ),
            rsa
        );
    }
