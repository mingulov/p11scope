
fn assessment_context() -> AssessmentContext {
    AssessmentContext {
        process: 7,
        euid: 1000,
        egid: 1000,
        capabilities: Some(0),
        user_namespace: Some(42),
        seccomp: Some(SeccompMode::Disabled),
        filters: Some(0),
    }
}

#[test]
fn only_clean_assessments_are_reused_in_the_same_credential_context() {
    let cache = AssessmentCache::default();
    let context = assessment_context();
    let calls = std::cell::Cell::new(0);
    let probe = || {
        calls.set(calls.get() + 1);
        KernelVerdict::Clean
    };
    assert_eq!(cache.assess(&context, probe), KernelVerdict::Clean);
    assert_eq!(
        cache.assess(&context, || panic!("one positive probe")),
        KernelVerdict::Clean
    );
    assert_eq!(calls.get(), 1);
    for field in 0..7 {
        let mut changed = context.clone();
        match field {
            0 => changed.process += 1,
            1 => changed.euid += 1,
            2 => changed.egid += 1,
            3 => changed.capabilities = Some(1),
            4 => changed.user_namespace = Some(43),
            5 => changed.seccomp = Some(SeccompMode::Filter),
            _ => changed.filters = Some(1),
        }
        assert!(matches!(
            cache.assess(&changed, || KernelVerdict::Unknown("changed".into())),
            KernelVerdict::Unknown(_)
        ));
        assert_eq!(cache.assess(&context, probe), KernelVerdict::Clean);
    }
    assert_eq!(calls.get(), 8);
}

#[test]
fn failed_or_unreadable_assessments_never_become_a_cached_positive() {
    for verdict in [
        KernelVerdict::Affected("filtered"),
        KernelVerdict::Unknown("unreadable".into()),
        KernelVerdict::NotPermitted("denied".into()),
        KernelVerdict::FlavorMismatch("stale".into()),
    ] {
        let cache = AssessmentCache::default();
        let context = assessment_context();
        for _ in 0..2 {
            assert_eq!(cache.assess(&context, || verdict.clone()), verdict);
        }
        assert!(cache.0.lock().unwrap().is_none());
    }
    for field in 0..3 {
        let cache = AssessmentCache::default();
        let mut context = assessment_context();
        match field {
            0 => context.capabilities = None,
            1 => context.user_namespace = None,
            _ => {
                context.seccomp = Some(SeccompMode::Filter);
                context.filters = None;
            }
        }
        for _ in 0..2 {
            assert_eq!(
                cache.assess(&context, || KernelVerdict::Clean),
                KernelVerdict::Clean
            );
            assert!(cache.0.lock().unwrap().is_none());
        }
    }
}

#[test]
fn retained_admission_rechecks_context_and_never_inherits_an_override() {
    let context = assessment_context();
    for reason in [None, Some("explicitly accepted risk".to_string())] {
        let mut admission = Some(ReturnProbeAdmission {
            context: context.clone(),
            override_reason: reason.clone(),
        });
        ensure_admission_with(&mut admission, context.clone(), |_| panic!("retained fact"))
            .unwrap();
        let mut changed = context.clone();
        changed.capabilities = Some(1);
        let calls = std::cell::Cell::new(0);
        let result = ensure_admission_with(&mut admission, changed, |overridden| {
            calls.set(calls.get() + 1);
            assert_eq!(overridden, reason.is_some());
            Err(Action::NotPermitted("changed privilege".into()))
        });
        assert!(matches!(result, Err(Action::NotPermitted(_))));
        assert_eq!(calls.get(), 1);
        assert_eq!(admission.unwrap().override_reason, reason);
    }
    let mut absent = None;
    assert!(
        ensure_admission_with(&mut absent, context, |overridden| {
            assert!(
                !overridden,
                "another capture's override is not kernel evidence"
            );
            Err(Action::Refuse("unsafe".into()))
        })
        .is_err()
    );
    assert!(absent.is_none());
}

#[test]
fn override_guidance_names_only_commands_that_accept_the_existing_flag() {
    let message = refusal_error(Action::Refuse("unproven kernel".into())).to_string();
    assert!(message.contains("supported only by profile, trace and run"));
    assert!(message.contains("p11scope doctor"));
    assert!(message.contains("--allow-uretprobe-on-confined-target"));
}

#[test]
fn a_disabled_snapshot_still_requires_the_kernel_assessment() {
    for kernel in [
        KernelVerdict::Affected("filtered return"),
        KernelVerdict::Unknown("probe unavailable".into()),
    ] {
        let calls = std::cell::Cell::new(0);
        let action = evaluate_mode(Some(SeccompMode::Disabled), false, || {
            calls.set(calls.get() + 1);
            kernel.clone()
        });
        assert_eq!(calls.get(), 1, "leader status cannot bypass the probe");
        assert!(matches!(action, Action::Refuse(_)), "{action:?}");
        assert!(matches!(
            decide(&kernel, Some(SeccompMode::Disabled), false),
            Action::Refuse(_)
        ));
        assert!(matches!(
            decide(&kernel, Some(SeccompMode::Disabled), true),
            Action::ProceedUnderOverride(_)
        ));
    }
}

#[test]
fn every_snapshot_keeps_assessment_failures_non_overridable() {
    for mode in [
        Some(SeccompMode::Disabled),
        Some(SeccompMode::Strict),
        Some(SeccompMode::Filter),
        None,
    ] {
        for overridden in [false, true] {
            for kernel in [
                KernelVerdict::NotPermitted("denied".into()),
                KernelVerdict::FlavorMismatch("stale object".into()),
            ] {
                let action = evaluate_mode(mode, overridden, || kernel.clone());
                assert!(
                    matches!(
                        (kernel, action),
                        (KernelVerdict::NotPermitted(_), Action::NotPermitted(_))
                            | (KernelVerdict::FlavorMismatch(_), Action::FlavorMismatch(_))
                    ),
                    "{mode:?}, override={overridden}"
                );
            }
        }
    }
}

fn io_chain(errno: libc::c_int, context: &str) -> anyhow::Error {
    anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
        .context("map error: failed to create map `STATS`")
        .context(context.to_string())
}

/// J-DOSSIER#28: the self-probe loads the capture object exactly as a
/// capture does — one shared loader (vmlinux BTF, EVENTS and DISCOVERY
/// ring sizes) — so its verdict is about the same load, not a bare one.
#[test]
fn the_self_probe_and_the_capture_share_one_object_loader() {
    fn body<'a>(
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

    fn require(body: &str, markers: &[&str], role: &str) -> std::result::Result<(), String> {
        for marker in markers {
            if !body.contains(marker) {
                return Err(format!("{role} lacks {marker}"));
            }
        }
        if body.contains("EbpfLoader") {
            return Err(format!("{role} configures a second loader"));
        }
        Ok(())
    }

    fn contract(probe_source: &str, attach: &str) -> std::result::Result<(), String> {
        require(
            body(
                probe_source,
                "#[cfg(target_arch = \"x86_64\")]\npub(super) fn probe_kernel_inner()",
                "\n}\n",
            )?,
            &[
                "crate::attach::load_capture_object(",
                "host_btf::shared()",
                "resolve_ring_bytes(None)",
            ],
            "self-probe",
        )?;
        require(
            body(attach, "fn start_inner(", "\n    }\n")?,
            &["Self::prepare_inner_unlinked("],
            "capture preparation",
        )?;
        require(
            body(attach, "fn prepare_inner_unlinked(", "\n    }\n")?,
            &[
                "Self::prepare_inner_unlinked_with_object(",
                "            None,",
            ],
            "ordinary preparation",
        )?;
        require(
            body(
                attach,
                "fn prepare_inner_unlinked_with_object(",
                "\n    }\n",
            )?,
            &[
                "host_btf::shared()",
                "let mut ebpf = load_capture_object_bytes_with_images(",
                "host.btf()",
                "crate::run::resolve_capture_ring_bytes(policy, journal.is_some(), ring_bytes)",
                "discovery_ring_bytes(scope)",
                "policy.wants_instance_hooks()",
                ".map_or(crate::EBPF_OBJECT, |prepared| prepared.object)",
            ],
            "shared preparation",
        )?;
        require(
            body(attach, "pub(crate) fn load_capture_object(", "\n}\n")?,
            &[
                "load_capture_object_with_images(btf, events_bytes, discovery_bytes, false, stats_slots)",
            ],
            "self-probe wrapper",
        )?;
        require(
            body(attach, "fn load_capture_object_with_images(", "\n}\n")?,
            &[
                "load_capture_object_bytes_with_images(",
                "        btf,\n        events_bytes,\n        discovery_bytes,\n        full_images,\n        crate::EBPF_OBJECT,",
            ],
            "embedded-object wrapper",
        )?;
        let shared = body(attach, "fn load_capture_object_bytes_with_images(", "\n}\n")?;
        for setting in [
            "let full_image_maps = IMAGE_IDENTITY_TICKET_LIMIT as u32;",
            "let image_maps = if full_images { full_image_maps } else { 1 };",
            "EbpfLoader::new()",
            ".btf(Some(btf))",
            ".allow_unsupported_maps()",
            ".map_max_entries(\"EVENTS\", events_bytes)",
            ".map_max_entries(\"DISCOVERY\", discovery_bytes)",
            ".map_max_entries(\"IMAGE_CONTINUITY\", image_maps)",
            ".map_max_entries(\"IMAGE_TGID_INDEX\", image_maps)",
            ".map_max_entries(\"IMAGE_QUERY_REQUESTS\", if full_images { 1_024 } else { 1 })",
            "Ebpf::load(&mut loader, object)",
        ] {
            if !shared.contains(setting) {
                return Err(format!("common loader lacks {setting}"));
            }
        }
        Ok(())
    }

    let probe = crate::test_support::split_sources::read("src/uretprobe_hazard.rs");
    let attach = crate::test_support::split_sources::read("src/attach.rs");
    contract(probe, attach).unwrap();
    let bare_probe = probe.replacen(
        "crate::attach::load_capture_object(",
        "bare_probe_object(",
        1,
    );
    assert_ne!(bare_probe, probe);
    assert!(
        contract(&bare_probe, attach)
            .unwrap_err()
            .contains("self-probe")
    );
    for (original, replacement, role) in [
        (
            "let mut ebpf = load_capture_object_bytes_with_images(",
            "let mut ebpf = bare_capture_object(",
            "shared preparation",
        ),
        (
            "load_capture_object_with_images(btf, events_bytes, discovery_bytes, false, stats_slots)",
            "bare_probe_object(btf)",
            "self-probe wrapper",
        ),
        (
            ".map_or(crate::EBPF_OBJECT, |prepared| prepared.object)",
            ".map_or(other_object, |prepared| prepared.object)",
            "shared preparation",
        ),
        (
            ".map_max_entries(\"EVENTS\", events_bytes)",
            ".map_max_entries(\"EVENTS\", 1)",
            "common loader",
        ),
    ] {
        let mutant = attach.replacen(original, replacement, 1);
        assert_ne!(mutant, attach, "{role} mutation changes production source");
        let error = contract(probe, &mutant).expect_err("the changed path must be rejected");
        assert!(error.contains(role), "{role}: {error}");
    }
}

/// The self-probe must not re-verify the capture's most expensive
/// program: `p11_return` (4,960 instructions) is verified again by the
/// session seconds later, so the probe loads a cheap production return
/// probe through the same shared loader instead. Both the load site
/// and the attach site name that one program through
/// `SELF_PROBE_PROGRAM`: a mismatch would attach a program the probe
/// never loaded. Fails while either site names `p11_return`.
#[test]
fn the_self_probe_verifies_a_cheap_return_probe_not_p11_return() {
    let source = crate::test_support::split_sources::read("src/uretprobe_hazard.rs");
    for (signature, role) in [
        (
            "#[cfg(target_arch = \"x86_64\")]\npub(super) fn probe_kernel_inner()",
            "load site",
        ),
        ("fn probe_parent(", "attach site"),
    ] {
        let body = source
            .split_once(signature)
            .unwrap_or_else(|| panic!("{signature} not found"))
            .1
            .split_once("\n}\n")
            .unwrap_or_else(|| panic!("{signature} body end not found"))
            .0;
        assert!(
            !body.contains("\"p11_return\""),
            "the self-probe {role} must not name p11_return"
        );
        assert!(
            body.contains("SELF_PROBE_PROGRAM"),
            "the self-probe {role} must name SELF_PROBE_PROGRAM"
        );
    }
}

/// The self-probe attaches through an uprobe-multi link, never through
/// `perf_event_open`: the paranoid sysctl gates per-probe uprobes
/// (CAP_SYS_ADMIN at 3+), while BPF links need only CAP_BPF. The load
/// site flags the program multi-capable and the attach site creates
/// one child-filtered return link; either site regressing to the perf
/// path reintroduces the CAP_SYS_ADMIN need. Fails while the load
/// still uses `load()` or the attach still uses `UProbe::attach`.
#[test]
fn the_self_probe_attaches_through_uprobe_multi() {
    fn contract(source: &str) -> std::result::Result<(), String> {
        fn body<'a>(source: &'a str, signature: &str) -> std::result::Result<&'a str, String> {
            source
                .split_once(signature)
                .ok_or_else(|| format!("{signature} not found"))?
                .1
                .split_once("\n}\n")
                .map(|(body, _)| body)
                .ok_or_else(|| format!("{signature} body end not found"))
        }
        let load = body(
            source,
            "#[cfg(target_arch = \"x86_64\")]\npub(super) fn probe_kernel_inner()",
        )?;
        if !load.contains("load_multi()") {
            return Err("self-probe load lacks load_multi()".to_string());
        }
        if load.contains("program.load()") {
            return Err("self-probe load still uses the perf-compatible load".to_string());
        }
        let attach = body(source, "fn probe_parent(")?;
        for marker in [
            "attach_group(",
            "SELF_PROBE_PROGRAM",
            "ProbeKind::Return",
            "child",
        ] {
            if !attach.contains(marker) {
                return Err(format!("self-probe attach lacks {marker}"));
            }
        }
        for forbidden in [".attach(", "UProbeScope", "UProbeAttachPoint"] {
            if attach.contains(forbidden) {
                return Err(format!("self-probe attach still uses {forbidden}"));
            }
        }
        Ok(())
    }

    let source = crate::test_support::split_sources::read("src/uretprobe_hazard.rs");
    contract(source).unwrap();
    for (original, replacement, role) in [
        (
            ".load_multi()",
            ".load()",
            "self-probe load lacks load_multi()",
        ),
        (
            "attach_group(",
            "program.attach(",
            "self-probe attach lacks attach_group(",
        ),
    ] {
        let mutant = source.replacen(original, replacement, 1);
        assert_ne!(mutant, source, "{role} mutation changes production source");
        let error = contract(&mutant).expect_err("the changed path must be rejected");
        assert!(error.contains(role), "{role}: {error}");
    }
}

/// `SELF_PROBE_PROGRAM` must name a real `uretprobe`-section program
/// in the embedded object: aya derives return-vs-entry attach from the
/// ELF section, and only a real return trampoline exercises the hazard
/// an entry probe would miss. Parses the embedded bytes without
/// privilege. The negative controls keep the check honest: a present
/// entry program must not match, and a bogus name must be absent.
#[test]
#[cfg(target_arch = "x86_64")]
fn the_self_probe_program_is_a_return_probe_in_the_object() {
    let object = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("embedded object parses");
    let program = object
        .programs
        .get(SELF_PROBE_PROGRAM)
        .unwrap_or_else(|| panic!("{SELF_PROBE_PROGRAM} is present in the object"));
    assert!(
        matches!(program.section, aya_obj::ProgramSection::URetProbe { .. }),
        "{SELF_PROBE_PROGRAM} must be a uretprobe-section program: {:?}",
        program.section
    );
    let entry = object
        .programs
        .get("p11_entry")
        .expect("the entry control is present in the object");
    assert!(
        !matches!(entry.section, aya_obj::ProgramSection::URetProbe { .. }),
        "the control must stay entry-kind: {:?}",
        entry.section
    );
    assert!(
        !object.programs.contains_key("no_such_probe_program"),
        "a bogus name must be absent from the object"
    );
}

/// S4: the self-probe attaches, so it holds the embedded-flavor gate
/// itself instead of trusting every caller to check first. A planted
/// mismatch refuses with the same message capture setup refuses with,
/// before any load — which is also what makes this twin pass
/// unprivileged. Fails while the gate lives only at call sites.
#[test]
#[cfg(target_arch = "x86_64")]
fn the_self_probe_refuses_a_flavor_mismatch_before_loading() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let expected = format!(
        "{:#}",
        crate::attach::checked_embedded_flavor().unwrap_err()
    );
    assert!(expected.contains("stale or mismatched"), "{expected}");
    let error = probe_kernel_inner().unwrap_err();
    let message = format!("{error:#}");
    assert_eq!(
        message, expected,
        "the self-probe must refuse with the gate's message"
    );
}

/// Positive control for the self-probe gate: agreeing flavors proceed
/// past it, so whatever the probe reports (a verdict, or a downstream
/// load failure without privilege) never names a flavor mismatch.
#[test]
#[cfg(target_arch = "x86_64")]
fn the_self_probe_passes_the_gate_when_flavors_agree() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    match probe_kernel_inner() {
        Ok(_) => {}
        Err(error) => {
            let message = format!("{error:#}");
            assert!(
                !message.contains("stale or mismatched"),
                "agreeing flavors must pass the gate: {message}"
            );
        }
    }
}

/// A flavor mismatch refuses whatever the target confines and whatever
/// the override says: the build is broken, so there is no hazard to
/// accept. (The preflight twin failed first on the same behavior; this
/// pins the policy matrix directly.)
#[test]
fn a_flavor_mismatch_refuses_whatever_the_target_or_override() {
    let mismatch =
        KernelVerdict::FlavorMismatch("embedded BPF object flavor mismatch: test".to_string());
    for target in [
        Some(SeccompMode::Disabled),
        Some(SeccompMode::Strict),
        Some(SeccompMode::Filter),
        None,
    ] {
        for overridden in [false, true] {
            assert!(
                matches!(
                    decide(&mismatch, target, overridden),
                    Action::FlavorMismatch(_)
                ),
                "{target:?} overridden={overridden}"
            );
        }
    }
}

/// `probe_kernel` reports a flavor mismatch as itself, not as an
/// unknown kernel: the load is still refused, but the verdict names
/// the broken build. Fails while every gate error classifies as
/// `Unknown`.
#[test]
fn probe_kernel_reports_a_flavor_mismatch_plainly() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let verdict = probe_kernel();
    let text = format!("{verdict:?}");
    assert!(text.contains("FlavorMismatch"), "{text}");
    assert!(text.contains("stale or mismatched"), "{text}");
    assert!(!text.contains("Unknown"), "{text}");
}

/// HIGH-1: EPERM from loading the probe's BPF, or EACCES from its uprobe
/// attach, is missing privilege; a verifier EACCES or anything else stays
/// an unknown kernel verdict.
#[test]
fn a_refused_self_probe_is_classified_as_not_permitted() {
    for (errno, context, not_permitted) in [
        (libc::EPERM, "loading the BPF object", true),
        (libc::EPERM, "loading p11_return", true),
        (libc::EPERM, SELF_PROBE_ATTACH_CONTEXT, true),
        (libc::EACCES, SELF_PROBE_ATTACH_CONTEXT, true),
        (libc::EACCES, "loading p11_return", false),
        (libc::EINVAL, "loading the BPF object", false),
        (libc::ENOENT, "loading the BPF object", false),
    ] {
        let verdict = classify_probe_error(&io_chain(errno, context));
        assert_eq!(
            matches!(verdict, KernelVerdict::NotPermitted(_)),
            not_permitted,
            "{errno} in {context}: {verdict:?}"
        );
        if !not_permitted {
            assert!(matches!(verdict, KernelVerdict::Unknown(_)), "{verdict:?}");
        }
    }
}

/// A refused self-probe program load must not dump the verifier log
/// into the verdict: the self-probe loads a real Detailed return
/// probe, and the verdict reaches stderr and doctor as a plain string
/// no later seam can bound. The verdict routes through the same
/// bounded formatter the attach seam uses. Fails while the verdict
/// formats the whole chain (~300 KB).
#[test]
fn a_refused_self_probe_load_binds_the_verdict_to_the_shared_bound() {
    let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
    assert_eq!(log.len(), 300 * 1024);
    let error = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new(log),
    })
    .context("loading p11_return");
    let verdict = classify_probe_error(&error);
    let KernelVerdict::Unknown(why) = verdict else {
        panic!("a verifier E2BIG is an unknown kernel, not a privilege fact: {verdict:?}");
    };
    assert!(
        why.len() <= 1024,
        "verdict must stay bounded: {} bytes",
        why.len()
    );
    assert!(why.contains(r#"program "p11_return" refused"#), "{why}");
    assert!(why.contains("E2BIG (os error 7)"), "{why}");
    assert!(why.contains("TAIL-MARKER"), "{why}");
    assert!(why.contains("307200 verifier-log bytes"), "{why}");
    assert!(
        !why.contains(&"f".repeat(1024)),
        "the raw log must not survive classification"
    );
}

/// The same bound on the not-permitted arm: a permission load refusal
/// with a long log stays a privilege fact, but a bounded one. Fails
/// while that arm formats the whole chain.
#[test]
fn a_forbidden_self_probe_load_binds_the_verdict_to_the_shared_bound() {
    let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
    assert_eq!(log.len(), 300 * 1024);
    let error = anyhow::Error::new(aya::programs::ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::EPERM),
        verifier_log: aya_obj::VerifierLog::new(log),
    })
    .context("loading p11_return");
    let verdict = classify_probe_error(&error);
    let KernelVerdict::NotPermitted(why) = verdict else {
        panic!("an EPERM load refusal stays not-permitted: {verdict:?}");
    };
    assert!(
        why.len() <= 1024,
        "verdict must stay bounded: {} bytes",
        why.len()
    );
    assert!(why.contains(r#"program "p11_return" refused"#), "{why}");
    assert!(why.contains("EPERM (os error 1)"), "{why}");
    assert!(why.contains("307200 verifier-log bytes"), "{why}");
    assert!(
        !why.contains(&"f".repeat(1024)),
        "the raw log must not survive classification"
    );
}

/// A small non-load self-probe failure keeps its text verbatim: only a
/// genuine program-load refusal is summarized.
#[test]
fn a_small_self_probe_failure_keeps_its_text_verbatim() {
    let error = io_chain(libc::EINVAL, "loading the BPF object");
    let expected = format!("{error:#}");
    let verdict = classify_probe_error(&error);
    let KernelVerdict::Unknown(why) = verdict else {
        panic!("an EINVAL load failure stays an unknown kernel: {verdict:?}");
    };
    assert_eq!(why, expected);
}

/// A not-permitted self-probe is never a hazard verdict and never
/// something the override can accept, for any target that needed it.
#[test]
fn a_not_permitted_probe_refuses_by_privilege_whatever_the_override() {
    let refused = KernelVerdict::NotPermitted("Operation not permitted".to_string());
    for target in [Some(SeccompMode::Strict), Some(SeccompMode::Filter), None] {
        for overridden in [false, true] {
            assert_eq!(
                decide(&refused, target, overridden),
                Action::NotPermitted("Operation not permitted".to_string()),
                "{target:?} overridden={overridden}"
            );
        }
    }
    assert_eq!(
        decide(&refused, Some(SeccompMode::Disabled), false),
        Action::NotPermitted("Operation not permitted".to_string())
    );
}

fn facts(euid_root: bool, cap_eff: Option<u64>, paranoid: Option<i64>) -> PrivilegeFacts {
    PrivilegeFacts {
        rights: rights(euid_root, cap_eff, Some(true)),
        perf_event_paranoid: paranoid,
    }
}

fn rights(euid_root: bool, effective: Option<u64>, init_user_ns: Option<bool>) -> Rights {
    Rights {
        effective,
        init_user_ns,
        euid_root,
        container: false,
    }
}

/// DR-RETRO-PIDNS-2 (review 3): capabilities are user-namespace
/// relative. A uid 0 with full `CapEff` in a child user namespace is
/// told so, never blamed on a lockdown, LSM, seccomp or the sysctl; an
/// unreadable `CapEff` is never stated as a dropped capability.
#[test]
fn capability_facts_are_judged_in_the_initial_user_namespace() {
    let why = "loading the BPF object: Operation not permitted (os error 1)";
    let remapped = PrivilegeFacts {
        rights: rights(true, Some(u64::MAX), Some(false)),
        ..facts(true, Some(u64::MAX), Some(4))
    };
    for why in [
        why,
        "attaching the uretprobe self-probe: `perf_event_open` failed: Permission denied",
    ] {
        let message = not_permitted_message(why, remapped, "/usr/bin/p11scope");
        // The same sentence every other refusal uses for this cause.
        assert!(message.contains(crate::userns::CAUSE_LINE), "{message}");
        for blamed in [
            "lockdown",
            "seccomp",
            "perf_event_paranoid is",
            "without CAP_SYS_ADMIN",
        ] {
            assert!(!message.contains(blamed), "{blamed}: {message}");
        }
    }
    assert!(perf_open_restricted(remapped));
    // An unreadable user-namespace link does not invent a remap.
    let unknown_ns = PrivilegeFacts {
        rights: rights(true, Some(u64::MAX), None),
        ..facts(true, Some(u64::MAX), Some(4))
    };
    assert!(not_permitted_message(why, unknown_ns, "/usr/bin/p11scope").contains("even as root"));
    assert!(!perf_open_restricted(unknown_ns));
    // An unreadable CapEff.
    let unread = PrivilegeFacts {
        rights: rights(true, None, Some(true)),
        ..facts(true, Some(0), Some(2))
    };
    let message = not_permitted_message(why, unread, "/usr/bin/p11scope");
    assert!(message.contains("could not be read"), "{message}");
    assert!(!message.contains("without CAP_SYS_ADMIN"), "{message}");
    assert!(!message.contains("lockdown"), "{message}");
    assert_eq!(
        scopekit_procfs::ns::parse_user_ns_link("user:[4026531837]"),
        Some(crate::userns::INIT_USER_NS_INODE)
    );
    assert_eq!(
        scopekit_procfs::ns::parse_user_ns_link("user:[4026532001]"),
        Some(4_026_532_001)
    );
    assert_eq!(scopekit_procfs::ns::parse_user_ns_link("pid:[4026531837]"), None);
    assert_eq!(scopekit_procfs::ns::parse_user_ns_link(""), None);
}

#[test]
fn the_not_permitted_message_names_the_privilege_and_never_the_override() {
    let why = "loading the BPF object: Operation not permitted (os error 1)";
    let user = not_permitted_message(why, facts(false, Some(0), Some(2)), "/usr/bin/p11scope");
    let root = not_permitted_message(
        why,
        facts(true, Some(u64::MAX), Some(2)),
        "/usr/bin/p11scope",
    );
    let capless_root =
        not_permitted_message(why, facts(true, Some(0), Some(2)), "/usr/bin/p11scope");
    for message in [&user, &root, &capless_root] {
        assert!(message.contains(why), "{message}");
        assert!(message.contains("p11scope doctor"), "{message}");
        assert!(
            !message.contains("--allow-uretprobe-on-confined-target"),
            "{message}"
        );
        assert!(!message.contains("seccomp filter"), "{message}");
    }
    assert!(
        user.contains("needs CAP_BPF (load BPF programs and attach probes)"),
        "{user}"
    );
    assert!(user.contains("sudo setcap 'cap_bpf,"), "{user}");
    assert!(root.contains("even as root"), "{root}");
    // Root without capabilities (a container that dropped them) is
    // missing capabilities, not a lockdown or an LSM.
    assert!(
        capless_root.contains("needs CAP_BPF (load BPF programs and attach probes)"),
        "{capless_root}"
    );
    assert!(!capless_root.contains("lockdown"), "{capless_root}");
}

/// The privilege refusal shares the host-gate wording (`needs CAP_`,
/// `refused to load`, the one-line `setcap`), not a parallel
/// vocabulary.
#[test]
fn not_permitted_wording_matches_host_gate() {
    assert_not_permitted_wording_matches_host_gate();
}

fn assert_not_permitted_wording_matches_host_gate() {
    let why = "loading the BPF object: Operation not permitted (os error 1)";
    let user = not_permitted_message(why, facts(false, Some(0), Some(2)), "/usr/bin/p11scope");
    assert!(
        user.contains("the kernel refused to load p11scope's BPF programs"),
        "{user}"
    );
    assert!(user.contains("needs CAP_BPF"), "{user}");
    assert!(user.contains("sudo setcap 'cap_bpf,"), "{user}");
    assert!(!user.contains("requires root"), "{user}");
    assert!(!user.contains("run it with sudo"), "{user}");
    assert!(!user.contains("run with sudo"), "{user}");
    assert!(!user.contains("needs root"), "{user}");
    assert!(!user.contains("cannot load"), "{user}");
    for message in [
        not_permitted_message(
            why,
            facts(true, Some(u64::MAX), Some(2)),
            "/usr/bin/p11scope",
        ),
        not_permitted_message(why, facts(true, Some(0), Some(2)), "/usr/bin/p11scope"),
        not_permitted_message(
            why,
            PrivilegeFacts {
                rights: rights(true, None, Some(true)),
                ..facts(true, Some(0), Some(2))
            },
            "/usr/bin/p11scope",
        ),
        not_permitted_message(
            why,
            PrivilegeFacts {
                rights: rights(true, Some(u64::MAX), Some(false)),
                ..facts(true, Some(u64::MAX), Some(4))
            },
            "/usr/bin/p11scope",
        ),
    ] {
        assert!(!message.contains("requires "), "{message}");
        assert!(!message.contains("cannot load"), "{message}");
    }
}

/// Per-capability twins for the load refusal: each missing load
/// capability gives its exact `needs` clause plus the one-line
/// recipe, for a user and for root alike (DR-K8S-3: a dropped
/// capability is missing privilege, never the uid). A complete load
/// set — or CAP_SYS_ADMIN, which suffices for load — reads as other
/// enforcement, never more privilege.
#[test]
fn load_refusal_names_the_missing_load_caps_and_the_recipe() {
    use crate::caps;
    let why = "loading the BPF object: Operation not permitted (os error 1)";
    let binary = "/usr/bin/p11scope";
    let recipe = caps::setcap_command(binary);
    let full = caps::minimal_live_mask();
    for (bit, needs) in [
        (
            caps::CAP_BPF_BIT,
            "needs CAP_BPF (load BPF programs and attach probes)",
        ),
        (
            caps::CAP_PERFMON_BIT,
            "needs CAP_PERFMON (load BPF programs alongside CAP_BPF)",
        ),
    ] {
        for euid_root in [false, true] {
            let message = not_permitted_message(
                why,
                facts(euid_root, Some(full & !(1u64 << bit)), Some(2)),
                binary,
            );
            assert!(message.contains(why), "{message}");
            assert!(message.contains(needs), "{message}");
            // No file capability gives a root process more than its
            // starter left it, so root is sent to the starter.
            assert_eq!(message.contains(&recipe), !euid_root, "{message}");
            assert_eq!(message.contains("service or pod"), euid_root, "{message}");
            assert!(message.contains("p11scope doctor"), "{message}");
            assert!(!message.contains("needs root"), "{message}");
            assert!(!message.contains("run with sudo"), "{message}");
            assert!(!message.contains("Run with sudo"), "{message}");
            assert!(!message.contains("lockdown"), "{message}");
        }
    }
    // The load set complete: other enforcement, even for a user.
    let held = not_permitted_message(why, facts(false, Some(u64::MAX), Some(2)), binary);
    assert!(held.contains("lockdown"), "{held}");
    assert!(!held.contains("needs CAP_"), "{held}");
    // CAP_SYS_ADMIN suffices for load: its holder is not told to
    // grant the set.
    let sys_admin_only = not_permitted_message(
        why,
        facts(false, Some(1u64 << CAP_SYS_ADMIN_BIT), Some(2)),
        binary,
    );
    assert!(sys_admin_only.contains("lockdown"), "{sys_admin_only}");
    assert!(!sys_admin_only.contains(&recipe), "{sys_admin_only}");
}
