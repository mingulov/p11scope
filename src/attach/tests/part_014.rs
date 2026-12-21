
/// Production unsafe probe reads the bytes, not the feature: planting
/// every unsafe marker into default bytes reports present; stripping
/// every marker from unsafe bytes reports absent. Fails while the
/// probe returns the build feature.
#[test]
fn production_unsafe_probe_reads_bytes_not_feature() {
    let mut parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        for name in super::UNSAFE_PROGRAMS {
            assert!(
                parsed.programs.remove(name).is_some(),
                "unsafe bytes lack {name}"
            );
        }
        for (name, _) in super::FEATURE_POLICY_MAPS {
            assert!(
                parsed.maps.remove(name).is_some(),
                "unsafe bytes lack {name}"
            );
        }
        assert_eq!(super::probed_unsafe_is_present(&parsed), Ok(false));
    } else {
        let program = parsed
            .programs
            .values()
            .next()
            .expect("detailed bytes carry programs")
            .clone();
        for name in super::UNSAFE_PROGRAMS {
            assert!(
                !parsed.programs.contains_key(name),
                "default bytes carry {name}"
            );
            parsed.programs.insert(name.to_string(), program.clone());
        }
        let map = parsed
            .maps
            .values()
            .next()
            .expect("detailed bytes carry maps")
            .clone();
        for (name, _) in super::FEATURE_POLICY_MAPS {
            assert!(
                !parsed.maps.contains_key(name),
                "default bytes carry {name}"
            );
            parsed.maps.insert(name.to_string(), map.clone());
        }
        assert_eq!(super::probed_unsafe_is_present(&parsed), Ok(true));
    }
}

/// Production unsafe probe, half-wired control: a single planted
/// marker in default bytes (or a single stripped marker in unsafe
/// bytes) is an error, never a flavor.
#[test]
fn production_unsafe_probe_refuses_half_wired() {
    let mut parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        parsed.programs.remove(super::UNSAFE_PROGRAMS[0]);
    } else {
        let program = parsed
            .programs
            .values()
            .next()
            .expect("detailed bytes carry programs")
            .clone();
        parsed
            .programs
            .insert(super::UNSAFE_PROGRAMS[0].to_string(), program);
    }
    let error = super::probed_unsafe_is_present(&parsed)
        .expect_err("half-wired unsafe evidence must be refused");
    assert!(error.reason().contains("half-wired"), "{}", error.reason());
}

/// The flavor check accepts agreeing bytes in every flavor.
#[test]
fn flavor_check_accepts_agreeing_bytes() {
    let probed = super::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    assert_eq!(super::check_flavor_against_build(probed).unwrap(), probed);
}

/// The Detailed-shaped byte probe does NOT apply to counter bank
/// objects (they carry no return adapter): this pins why counter
/// sessions need their own flavor check. What that check consumes —
/// unsafe-decoder absence from the parsed object — holds on every
/// embedded bank object. Omitted-object builds (SMALL) carry
/// empty statics and skip.
#[test]
fn counter_objects_lack_the_detailed_flavor_adapter() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        return;
    }
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let bytes = super::counter_banks::counter_object_for_mode(mode);
        let error = super::embedded_flavor_from_bytes(bytes)
            .expect_err("counter bytes must not take the Detailed probe");
        assert!(
            error.reason().contains("no exact return adapter"),
            "{mode:?}: {}",
            error.reason()
        );
        let parsed = aya_obj::Object::parse(bytes).expect("counter bytes parse");
        assert!(
            !super::probed_unsafe_is_present(&parsed).unwrap(),
            "{mode:?}"
        );
    }
}

/// The counter flavor check accepts every embedded bank object: FULL
/// without unsafe decoders on every build (counter flavors never take
/// the stub or unsafe features). Omitted-object builds skip.
#[test]
fn counter_flavor_accepts_embedded_bank_objects() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        return;
    }
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let flavor = super::checked_counter_flavor(
            mode,
            super::counter_banks::counter_object_for_mode(mode),
        )
        .unwrap();
        assert_eq!(
            flavor,
            super::EmbeddedFlavor {
                stubbed: false,
                unsafe_present: false,
            },
            "{mode:?}"
        );
    }
}

/// Unparseable bytes refuse naming the mode and the reason.
#[test]
fn counter_flavor_refuses_unparseable_bytes() {
    for mode in [
        p11scope_ebpf_common::CounterMode::Counts,
        p11scope_ebpf_common::CounterMode::Timestamps,
        p11scope_ebpf_common::CounterMode::Latency,
    ] {
        let error = super::checked_counter_flavor(mode, b"not an ELF object").unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains(&format!("--counter-mode {}", mode.name())),
            "{text}"
        );
        assert!(
            text.contains("cannot determine counter BPF object flavor"),
            "{text}"
        );
        assert!(text.contains("stale or mismatched"), "{text}");
    }
}

/// The parsed-object mapping: unsafe-absent yields the FULL counter
/// flavor; unsafe-present refuses as a mismatch; half-wired evidence
/// refuses as cannot-determine. Each names the mode.
#[test]
fn counter_flavor_maps_parsed_unsafe_evidence() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        return;
    }
    let mode = p11scope_ebpf_common::CounterMode::Counts;
    let bytes = super::counter_banks::counter_object_for_mode(mode);
    let parsed = aya_obj::Object::parse(bytes).expect("counter bytes parse");
    assert_eq!(
        super::counter_flavor_from_parsed(mode, &parsed).unwrap(),
        super::EmbeddedFlavor {
            stubbed: false,
            unsafe_present: false,
        }
    );
    // Half-wired: one planted marker refuses as cannot-determine.
    let mut half = aya_obj::Object::parse(bytes).expect("counter bytes parse");
    let program = half
        .programs
        .values()
        .next()
        .expect("counter bytes carry programs")
        .clone();
    half.programs
        .insert(super::UNSAFE_PROGRAMS[0].to_string(), program);
    let error = super::counter_flavor_from_parsed(mode, &half).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains(&format!("--counter-mode {}", mode.name())),
        "{text}"
    );
    assert!(
        text.contains("cannot determine counter BPF object flavor"),
        "{text}"
    );
    assert!(text.contains("half-wired"), "{text}");
    // Present: every marker planted refuses as a mismatch.
    let mut present = aya_obj::Object::parse(bytes).expect("counter bytes parse");
    let program = present
        .programs
        .values()
        .next()
        .expect("counter bytes carry programs")
        .clone();
    for name in super::UNSAFE_PROGRAMS {
        assert!(
            !present.programs.contains_key(name),
            "counter bytes carry {name}"
        );
        present.programs.insert(name.to_string(), program.clone());
    }
    let map = present
        .maps
        .values()
        .next()
        .expect("counter bytes carry maps")
        .clone();
    for (name, _) in super::FEATURE_POLICY_MAPS {
        assert!(
            !present.maps.contains_key(name),
            "counter bytes carry {name}"
        );
        present.maps.insert(name.to_string(), map.clone());
    }
    let error = super::counter_flavor_from_parsed(mode, &present).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains(&format!("--counter-mode {}", mode.name())),
        "{text}"
    );
    assert!(
        text.contains("counter BPF object flavor mismatch"),
        "{text}"
    );
    assert!(text.contains("unsafe-unvalidated-metadata"), "{text}");
}

/// Real unsafe-present evidence refuses as a mismatch: in an
/// unsafe-compiled build the Detailed bytes carry every unsafe
/// marker, so they must fail the counter check. Unsafe lane only.
#[cfg(feature = "unsafe-unvalidated-metadata")]
#[test]
fn counter_flavor_refuses_unsafe_present_bytes() {
    let mode = p11scope_ebpf_common::CounterMode::Latency;
    let error = super::checked_counter_flavor(mode, crate::EBPF_OBJECT).unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.contains(&format!("--counter-mode {}", mode.name())),
        "{text}"
    );
    assert!(
        text.contains("counter BPF object flavor mismatch"),
        "{text}"
    );
}

/// A stubbed parse in a wired build (or the reverse) refuses with one
/// plain message naming both values.
#[test]
fn flavor_check_refuses_stub_mismatch() {
    let probed = super::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let error = super::check_flavor_against_build(probed).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("FULL"), "{message}");
    assert!(message.contains("P0"), "{message}");
}

/// An unsafe-presence disagreement refuses naming both values.
#[test]
fn flavor_check_refuses_unsafe_mismatch() {
    let probed = super::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let error = super::check_flavor_against_build(probed).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("unsafe-unvalidated-metadata"), "{message}");
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        assert!(message.contains("lack"), "{message}");
    } else {
        assert!(message.contains("contain"), "{message}");
    }
}

/// The checked flavor honors a planted mismatch with the refusal
/// message, and agreeing bytes pass through.
#[test]
fn checked_flavor_honors_planted_mismatch() {
    let planted = super::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
    let error = super::checked_embedded_flavor().unwrap_err();
    assert!(
        format!("{error:#}").contains("stale or mismatched"),
        "{error:#}"
    );
}

/// The test seam plants a flavor for the guard's lifetime and clears
/// it on drop, so ordinary reads see real bytes again.
#[test]
fn flavor_override_holds_planted_value_until_drop() {
    let planted = super::EmbeddedFlavor {
        stubbed: true,
        unsafe_present: true,
    };
    {
        let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
        assert_eq!(super::embedded_flavor().unwrap(), planted);
        assert_eq!(super::embedded_flavor().unwrap(), planted);
    }
    assert_eq!(
        super::embedded_flavor().unwrap().stubbed,
        super::embedded_flavor_from_bytes(crate::EBPF_OBJECT)
            .unwrap()
            .stubbed
    );
}

/// A planted stub mismatch refuses capture setup before any attach:
/// `diagnostic` fails with the mismatch message without loading BPF,
/// so this passes unprivileged. Fails while setup derives the flavor
/// from the feature.
#[test]
fn mismatched_flavor_refuses_setup_before_attach() {
    let planted = super::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
    let error = super::Session::diagnostic()
        .err()
        .expect("mismatched flavor must refuse setup");
    let message = format!("{error:#}");
    assert!(message.contains("stale or mismatched"), "{message}");
    assert!(message.contains("FULL"), "{message}");
    assert!(message.contains("P0"), "{message}");
}

/// Undeterminable bytes refuse setup the same way, with the probe
/// reason attached. Fails while setup ignores the probe.
#[test]
fn undeterminable_flavor_refuses_setup_before_attach() {
    let _guard = super::hold_embedded_flavor_for_test(Err(super::FlavorProbeError::new(
        "no exact return adapter",
    )));
    let error = super::Session::diagnostic()
        .err()
        .expect("undeterminable flavor must refuse setup");
    let message = format!("{error:#}");
    assert!(
        message.contains("cannot determine embedded BPF object flavor"),
        "{message}"
    );
    assert!(message.contains("no exact return adapter"), "{message}");
}

/// Extract one top-level function body from this file's source for the
/// wiring pins below (the uretprobe loader-contract shape).
fn pin_body<'a>(
    source: &'a str,
    signature: &str,
    end: &str,
) -> std::result::Result<&'a str, String> {
    source
        .split_once(signature)
        .ok_or_else(|| format!("{signature} not found"))?
        .1
        .split_once(end)
        .map(|(body, _)| body)
        .ok_or_else(|| format!("{signature} body end not found"))
}

/// The planted-flavor seam is per thread: the holder's own thread reads
/// the planted value while a sibling thread keeps reading the real
/// bytes, so planting tests never leak a mismatch into tests running
/// beside them. Fails while the hook is process-global.
#[test]
fn flavor_override_stays_on_the_planting_thread() {
    let bytes = super::embedded_flavor_from_bytes(crate::EBPF_OBJECT)
        .expect("embedded Detailed bytes must probe");
    let planted = super::EmbeddedFlavor {
        stubbed: !bytes.stubbed,
        unsafe_present: !bytes.unsafe_present,
    };
    let _guard = super::hold_embedded_flavor_for_test(Ok(planted));
    assert_eq!(
        super::embedded_flavor().expect("own thread reads the planted value"),
        planted
    );
    let seen = std::thread::spawn(|| super::embedded_flavor().expect("sibling reads bytes"))
        .join()
        .expect("sibling thread joins");
    assert_eq!(
        seen, bytes,
        "a sibling thread must see bytes, not the plant"
    );
}

/// The cache initializer is pinned to the object bytes: `embedded_flavor`
/// must initialize from `embedded_flavor_from_bytes(crate::EBPF_OBJECT)`,
/// and no step of the probe path may read the Cargo features. A normal
/// test build cannot hold mismatched bytes, so the planted twins cannot
/// tell a feature-reading initializer apart; this pin can. Non-vacuity:
/// the feature-reading mutant fails below on the mutated source, and in
/// the mutant build log with the test hook kept.
#[test]
fn embedded_flavor_cache_initializes_from_object_bytes() {
    fn contract(source: &str) -> std::result::Result<(), String> {
        let flavor = pin_body(source, "pub(crate) fn embedded_flavor()", "\n}\n")?;
        if !flavor.contains("embedded_flavor_from_bytes(crate::EBPF_OBJECT)") {
            return Err("embedded_flavor must initialize from the object bytes".to_string());
        }
        for signature in [
            "pub(crate) fn embedded_flavor()",
            "pub(crate) fn embedded_flavor_from_bytes(",
            "fn probed_capture_entry(",
            "fn probed_capture_return(",
            "fn probed_entry_reaches_reader(",
            "fn probed_capture_is_stubbed(",
            "fn probed_unsafe_is_present(",
        ] {
            let probed = pin_body(source, signature, "\n}\n")?;
            if probed.contains("cfg!(feature") {
                return Err(format!("{signature} must probe bytes, not features"));
            }
        }
        Ok(())
    }

    let source = crate::test_support::split_sources::read("src/attach.rs");
    contract(source).unwrap();
    let mutant = source.replacen(
            ".get_or_init(|| embedded_flavor_from_bytes(crate::EBPF_OBJECT))",
            ".get_or_init(|| Ok(super::EmbeddedFlavor { stubbed: cfg!(feature = \"stub-object-attributes\"), unsafe_present: cfg!(feature = \"unsafe-unvalidated-metadata\") }))",
            1,
        );
    assert_ne!(mutant, source, "the mutant changes the initializer");
    assert!(contract(&mutant).is_err());
}

/// Attach grouping and output evidence read the flavor the session was
/// set up with, never a re-read of the global cache: the three grouping
/// bodies pass the stored flavor and the evidence method reads it, with
/// no silent fallback. Fails while any site re-reads the cache.
#[test]
fn session_flavor_feeds_grouping_and_evidence() {
    fn contract(source: &str) -> std::result::Result<(), String> {
        // Methods close indented, so each window ends at the next
        // method's signature instead of a column-zero brace. The
        // boundary proof keeps the end honest: the window must
        // not reach the follower's own signature.
        for (signature, end, follower) in [
            (
                "pub(crate) fn attach_targets(",
                "pub fn downgrade_in_place(",
                "pub fn downgrade_in_place(",
            ),
            (
                "fn attach_targets_multi(",
                "pub(super) fn admit_dynamic(",
                "pub(super) fn admit_dynamic(",
            ),
            (
                "fn rebuild_affected_groups(",
                "pub fn detach_producers(",
                "pub fn detach_producers(",
            ),
        ] {
            let grouped = pin_body(source, signature, end)?;
            if grouped.contains(follower) {
                return Err(format!("{signature} window must end before {follower}"));
            }
            if !grouped.contains("self.embedded_flavor.unsafe_present") {
                return Err(format!("{signature} must pass the session's flavor"));
            }
            if grouped.contains("probed_unsafe_for_grouping")
                || grouped.contains("embedded_flavor()")
            {
                return Err(format!("{signature} must not re-read the global cache"));
            }
        }
        let evidence = pin_body(
            source,
            "pub(crate) fn object_capture_evidence(",
            "pub(crate) fn scope_filter(",
        )?;
        if !evidence.contains("self.embedded_flavor.stubbed") {
            return Err("output evidence must read the session's flavor".to_string());
        }
        if evidence.contains("embedded_flavor()") || evidence.contains("unwrap_or") {
            return Err("output evidence must have no silent fallback".to_string());
        }
        Ok(())
    }

    let source = crate::test_support::split_sources::read("src/attach.rs");
    contract(source).unwrap();
    let mutant = source.replacen(
        "self.embedded_flavor.unsafe_present",
        "probed_unsafe_for_grouping()",
        1,
    );
    assert_ne!(mutant, source, "the mutant reverts one grouping site");
    assert!(contract(&mutant).is_err());
    // Non-vacuity per window: moving a grouping window's flavor
    // lines into the following item must break that window's
    // contract. The paste site is a fixed source location
    // (inside the follower's body, found by the follower's own
    // signature over the whole source), deliberately never
    // derived from the end sentinel under test. One planted
    // move per window.
    for (open, close, follower) in [
        (
            "pub(crate) fn attach_targets(",
            "pub fn downgrade_in_place(",
            "pub fn downgrade_in_place(",
        ),
        (
            "fn attach_targets_multi(",
            "pub(super) fn admit_dynamic(",
            "pub(super) fn admit_dynamic(",
        ),
        (
            "fn rebuild_affected_groups(",
            "pub fn detach_producers(",
            "pub fn detach_producers(",
        ),
    ] {
        let start = source.find(open).unwrap();
        let end = start + source[start..].find(close).unwrap();
        let window = &source[start..end];
        let marker = "self.embedded_flavor.unsafe_present";
        let follower_at = source.find(follower).unwrap();
        assert!(
            follower_at >= end,
            "the {open:?} paste site must sit at or past the window end"
        );
        let paste = source[follower_at..].find('{').unwrap() + follower_at + 1;
        let moved: Vec<&str> = window.lines().filter(|l| l.contains(marker)).collect();
        assert!(!moved.is_empty(), "flavor present in the {open:?} window");
        let kept: Vec<&str> = window.lines().filter(|l| !l.contains(marker)).collect();
        let mut moved_source = String::new();
        moved_source.push_str(&source[..start]);
        moved_source.push_str(&kept.join("\n"));
        moved_source.push_str(&source[end..paste]);
        moved_source.push_str(&moved.join("\n"));
        moved_source.push('\n');
        moved_source.push_str(&source[paste..]);
        assert!(
            contract(&moved_source).is_err(),
            "a flavor moved into the follower must break the window"
        );
    }
}

/// The entry lookup refuses a detached entry key instead of panicking:
/// the program's key need not be in the function map. Fails (panics at
/// the index) while the lookup indexes the map.
#[test]
fn probed_entry_lookup_refuses_a_detached_entry_key() {
    let mut parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let key = parsed
        .programs
        .get("p11_entry")
        .expect("embedded Detailed object lacks entry")
        .function_key();
    let entry = parsed
        .functions
        .remove(&key)
        .expect("embedded entry function present");
    let address = parsed
        .functions
        .keys()
        .map(|(_, address)| *address)
        .max()
        .unwrap()
        + 8;
    parsed.functions.insert((key.0, address), entry);
    let error = super::probed_capture_entry(parsed)
        .expect_err("a detached entry key must refuse, not panic");
    assert!(
        error.reason().contains("ambiguous embedded entry function"),
        "{}",
        error.reason()
    );
}

/// The stub rule has one copy: the exact-symbol test helpers delegate to
/// the production probe, so the two cannot drift. (The agreement test
/// beside them keeps pinning the wiring.) Fails while the helpers carry
/// their own duplicated rule.
#[test]
fn stub_rule_tests_use_the_production_probe() {
    fn contract(source: &str) -> std::result::Result<(), String> {
        for (helper, production) in [
            ("fn embedded_object_capture_entry(", "probed_capture_entry("),
            (
                "fn embedded_entry_reaches_reader(",
                "probed_entry_reaches_reader(",
            ),
            (
                "fn embedded_object_capture_is_stubbed(",
                "probed_capture_is_stubbed(",
            ),
        ] {
            let delegated = pin_body(source, helper, "\n}\n")?;
            if !(delegated.contains(production) && delegated.contains(".expect(")) {
                return Err(format!("{helper} must delegate to {production}"));
            }
        }
        Ok(())
    }

    let source = crate::test_support::split_sources::read("src/attach.rs");
    contract(source).unwrap();
    let mutant = source.replacen(
        "probed_capture_is_stubbed(parsed).expect(",
        "duplicated_stub_logic(parsed).expect(",
        1,
    );
    assert_ne!(mutant, source, "the mutant reverts one helper");
    assert!(contract(&mutant).is_err());
}

/// Every flavor-mismatch refusal names the operator's fix: a clean
/// rebuild. Both `check_flavor_against_build` directions and the
/// undeterminable wrap carry the hint. Fails while the suffix names no fix.
#[test]
fn flavor_mismatch_names_a_rebuild() {
    for probed in [
        super::EmbeddedFlavor {
            stubbed: !cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        },
        super::EmbeddedFlavor {
            stubbed: cfg!(feature = "stub-object-attributes"),
            unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
        },
    ] {
        let error = super::check_flavor_against_build(probed).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("stale or mismatched"), "{message}");
        assert!(
            message.contains("rebuild p11scope from a clean target directory"),
            "{message}"
        );
    }
    let _guard = super::hold_embedded_flavor_for_test(Err(super::FlavorProbeError::new(
        "test probe reason",
    )));
    let error = super::checked_embedded_flavor().unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("cannot determine embedded BPF object flavor"),
        "{message}"
    );
    assert!(
        message.contains("rebuild p11scope from a clean target directory"),
        "{message}"
    );
}

/// The half-wired stub refusal is plain operator text, not reader/emit
/// jargon. (The rebuild hint rides the shared mismatch suffix pinned
/// beside this.) Fails while the reason names internals.
#[test]
fn half_wired_stub_refusal_is_plain_operator_text() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let emit = *parsed
        .functions
        .iter()
        .find(|(_, function)| {
            super::embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
        })
        .unwrap()
        .0;
    let mut half_wired = parsed;
    let body = &mut half_wired.functions.get_mut(&emit).unwrap().instructions;
    let instruction = *body.last().unwrap();
    body.resize(
        if cfg!(feature = "stub-object-attributes") {
            300
        } else {
            49
        },
        instruction,
    );
    let error = super::probed_capture_is_stubbed(half_wired).expect_err("half-wired must refuse");
    let reason = error.reason();
    assert!(reason.contains("half-wired"), "{reason}");
    assert!(!reason.contains("entry reader"), "{reason}");
    assert!(!reason.contains("emit "), "{reason}");
}

/// Load-refusal detector matrix: the E2BIG budget errno classifies;
/// every other errno here — and a missing errno — stays a loud
/// unrelated failure. The ENOSPC log-exhaustion twin lives beside
/// this.
#[test]
fn verifier_budget_errno_matrix() {
    assert!(super::is_verifier_budget_errno(Some(libc::E2BIG)));
    for errno in [
        libc::EINVAL,
        libc::EACCES,
        libc::EPERM,
        libc::ENOMEM,
        libc::EFAULT,
    ] {
        assert!(
            !super::is_verifier_budget_errno(Some(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_errno(None));
}

/// Errno split: ENOSPC (log exhaustion) is NOT the verifier-budget
/// errno — the counter mapping rewrites E2BIG alone — it classifies
/// as a budget refusal only at the attach/doctor seam
/// (`is_verifier_budget_refusal`). Genuine non-budget errnos —
/// including EAGAIN — stay out everywhere.
#[test]
fn verifier_budget_errno_excludes_log_exhaustion() {
    assert!(!super::is_verifier_budget_errno(Some(libc::ENOSPC)));
    for errno in [
        libc::EINVAL,
        libc::EACCES,
        libc::EPERM,
        libc::ENOMEM,
        libc::EFAULT,
        libc::EAGAIN,
    ] {
        assert!(
            !super::is_verifier_budget_errno(Some(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_errno(None));
}

/// Load-refusal detector on real error values, both directions: a
/// LoadError with E2BIG classifies; LoadErrors with other errnos —
/// and non-load errors — never do, whatever the verifier log says.
#[test]
fn verifier_budget_refusal_real_errors() {
    fn load_error(errno: i32) -> aya::programs::ProgramError {
        aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(errno),
            verifier_log: aya_obj::VerifierLog::new("verifier spew".to_string()),
        }
    }
    assert!(super::is_verifier_budget_refusal(&load_error(libc::E2BIG)));
    for errno in [libc::EINVAL, libc::EACCES, libc::EPERM] {
        assert!(
            !super::is_verifier_budget_refusal(&load_error(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_refusal(
        &aya::programs::ProgramError::NotLoaded
    ));
}

/// Log-exhaustion twin on real error values: an ENOSPC LoadError
/// classifies; EAGAIN and permission LoadErrors — and non-load
/// errors — never do, whatever the verifier log says.
#[test]
fn verifier_budget_refusal_classifies_log_exhaustion() {
    fn load_error(errno: i32) -> aya::programs::ProgramError {
        aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(errno),
            verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
        }
    }
    assert!(super::is_verifier_budget_refusal(&load_error(libc::ENOSPC)));
    for errno in [libc::EAGAIN, libc::EINVAL, libc::EACCES, libc::EPERM] {
        assert!(
            !super::is_verifier_budget_refusal(&load_error(errno)),
            "errno {errno} must not classify as a budget refusal"
        );
    }
    assert!(!super::is_verifier_budget_refusal(
        &aya::programs::ProgramError::NotLoaded
    ));
}

/// Load-refusal detector, live: a FULL root load either succeeds
/// (bigger-limit kernels) or fails with a classified refusal. The
/// classifier must agree with the real errno in both directions — a
/// misfire fails. Default builds only; featured builds pin the
/// stubbed load in `stubbed_roots_load`.
#[cfg(not(feature = "stub-object-attributes"))]
#[ignore = "root-owned BPF lane; FULL root load refusal is classified"]
#[test]
fn full_root_load_refusal_is_classified() {
    let btf = aya::Btf::from_sys_fs().expect("vmlinux BTF for typed task storage");
    let mut ebpf = super::load_capture_object(
        &btf,
        crate::run::resolve_ring_bytes(None),
        p11scope_ebpf_common::DISCOVERY_BYTES,
    )
    .expect("FULL object parses and creates maps");
    let program: &mut aya::programs::UProbe = ebpf
        .program_mut("p11_entry")
        .unwrap_or_else(|| panic!("FULL object missing p11_entry"))
        .try_into()
        .unwrap_or_else(|error| panic!("p11_entry is not an uprobe: {error}"));
    match program.load() {
        Ok(()) => println!("FULL p11_entry loads on this kernel"),
        Err(error) => {
            if let aya::programs::ProgramError::LoadError { io_error, .. } = &error {
                let errno = io_error
                    .raw_os_error()
                    .expect("a real LoadError carries the BPF_PROG_LOAD errno");
                assert_eq!(
                    super::is_verifier_budget_refusal(&error),
                    errno == libc::E2BIG || errno == libc::ENOSPC,
                    "classifier must agree with errno {errno} in both directions"
                );
                println!("FULL p11_entry refused: errno={errno}");
            } else {
                assert!(
                    !super::is_verifier_budget_refusal(&error),
                    "non-load errors never classify: {error}"
                );
            }
        }
    }
}

/// P0-only ship vehicle, live: stub-featured bytes load both object
/// roots on 1M-budget kernels, where FULL is refused with E2BIG.
/// Featured builds only; the default-build refusal control is
/// `full_root_load_refusal_is_classified`.
#[cfg(feature = "stub-object-attributes")]
#[ignore = "root-owned BPF lane; stubbed p11_entry/p11_return load on 1M kernels"]
#[test]
fn stubbed_roots_load() {
    let btf = aya::Btf::from_sys_fs().expect("vmlinux BTF for typed task storage");
    let mut ebpf = super::load_capture_object(
        &btf,
        crate::run::resolve_ring_bytes(None),
        p11scope_ebpf_common::DISCOVERY_BYTES,
    )
    .expect("stubbed object parses and creates maps");
    for root in ["p11_entry", "p11_return"] {
        let program: &mut aya::programs::UProbe = ebpf
            .program_mut(root)
            .unwrap_or_else(|| panic!("stubbed object missing {root}"))
            .try_into()
            .unwrap_or_else(|error| panic!("{root} is not an uprobe: {error}"));
        program
            .load()
            .unwrap_or_else(|error| panic!("stubbed {root} must load: {error}"));
    }
}

/// Owned provider + driver build for the real-Session retirement cells.
/// The child prints READY, then idles waiting for 'G' (60 s bound) while
/// the Session drives STOP/Q/retirement; nothing ever calls into it.
struct CollectedSessionCell {
    _directory: tempfile::TempDir,
    provider: std::path::PathBuf,
    child: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl Drop for CollectedSessionCell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
