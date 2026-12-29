
/// DR-K8S-3: per-probe (singles) uprobes attach through
/// `perf_event_open`, which `perf_event_paranoid >= 3` refuses to anything
/// without CAP_SYS_ADMIN (CAP_PERFMON does not lift it). That refusal must
/// name the sysctl and the capability — for root too — never a lockdown,
/// LSM or seccomp. (The self-probe itself attaches through a BPF link now;
/// this arm only fires when the error chain proves perf was used.)
#[test]
fn a_paranoid_refused_self_probe_names_the_sysctl_and_cap_sys_admin() {
    let why = "attaching the uretprobe self-probe: `perf_event_open` failed: Permission \
                   denied (os error 13)";
    for euid_root in [false, true] {
        for paranoid in [3, 4] {
            let message = not_permitted_message(
                why,
                facts(euid_root, Some(0), Some(paranoid)),
                "/usr/bin/p11scope",
            );
            assert!(message.contains(why), "{message}");
            assert!(
                message.contains(&format!("kernel.perf_event_paranoid is {paranoid}")),
                "{message}"
            );
            assert!(message.contains("CAP_SYS_ADMIN"), "{message}");
            assert!(message.contains("CAP_PERFMON do not lift it"), "{message}");
            assert!(message.contains("p11scope doctor"), "{message}");
            assert!(!message.contains("lockdown"), "{message}");
            assert!(!message.contains("seccomp"), "{message}");
        }
    }
    // Not the sysctl: CAP_SYS_ADMIN held, paranoid permissive or
    // unreadable, or a refusal that was not the self-probe's attach.
    for (facts, why) in [
        (facts(true, Some(u64::MAX), Some(4)), why),
        (facts(false, Some(0), Some(2)), why),
        (facts(false, Some(0), None), why),
        (
            facts(false, Some(0), Some(4)),
            "loading the BPF object: Operation not permitted (os error 1)",
        ),
    ] {
        let message = not_permitted_message(why, facts, "/usr/bin/p11scope");
        assert!(
            !message.contains("perf_event_paranoid is"),
            "{facts:?}: {message}"
        );
    }
}

#[test]
fn only_paranoid_three_or_more_without_cap_sys_admin_restricts_perf_open() {
    assert!(!perf_open_restricted(facts(false, Some(0), Some(2))));
    assert!(perf_open_restricted(facts(false, Some(0), Some(3))));
    assert!(perf_open_restricted(facts(true, Some(0), Some(4))));
    assert!(!perf_open_restricted(facts(true, Some(u64::MAX), Some(4))));
    assert!(!perf_open_restricted(facts(false, Some(0), None)));
}

#[test]
fn privilege_facts_parse_cap_sys_admin_and_paranoid() {
    use scopekit_procfs::status::status_cap_eff;
    let status = "Name:\tx\nCapEff:\t0000000000200000\n";
    assert_eq!(status_cap_eff(status), Some(1 << 21));
    assert_eq!(status_cap_eff("CapEff:\tzz\n"), None);
    assert_eq!(status_cap_eff("Name:\tx\n"), None);
    let facts = PrivilegeFacts::from_parts(
        0,
        Some(1 << 21),
        Ok("user:[4026531837]".into()),
        Ok("4\n".into()),
    );
    assert_eq!(
        facts,
        PrivilegeFacts {
            rights: Rights {
                effective: Some(1 << 21),
                init_user_ns: Some(true),
                euid_root: true,
                container: false,
            },
            perf_event_paranoid: Some(4),
        }
    );
    let facts = PrivilegeFacts::from_parts(
        1000,
        Some(!(1u64 << 21)),
        Ok("user:[4026532001]".into()),
        Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
    );
    assert_eq!(
        facts,
        PrivilegeFacts {
            rights: Rights {
                effective: Some(!(1u64 << 21)),
                init_user_ns: Some(false),
                euid_root: false,
                container: false,
            },
            perf_event_paranoid: None,
        }
    );
    assert_eq!(
        PrivilegeFacts::from_parts(
            0,
            None,
            Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
            Ok("x".into())
        ),
        PrivilegeFacts {
            rights: Rights {
                effective: None,
                init_user_ns: None,
                euid_root: true,
                container: false,
            },
            perf_event_paranoid: None,
        }
    );
}

#[test]
fn a_clean_kernel_never_refuses_however_confined_the_target_is() {
    for mode in [
        SeccompMode::Disabled,
        SeccompMode::Strict,
        SeccompMode::Filter,
    ] {
        assert_eq!(
            decide(&KernelVerdict::Clean, Some(mode), false),
            Action::Proceed,
            "{mode:?}"
        );
    }
    assert_eq!(
        decide(&KernelVerdict::Clean, None, false),
        Action::Proceed,
        "an unreadable target on a clean kernel is still safe"
    );
}

#[test]
fn an_unconfined_snapshot_does_not_make_a_bad_kernel_safe() {
    for kernel in [
        KernelVerdict::Affected("test"),
        KernelVerdict::Unknown("test".to_string()),
    ] {
        assert!(
            matches!(
                decide(&kernel, Some(SeccompMode::Disabled), false),
                Action::Refuse(_)
            ),
            "{kernel:?}"
        );
    }
}

#[test]
fn an_affected_kernel_refuses_a_confined_target() {
    for mode in [SeccompMode::Strict, SeccompMode::Filter] {
        let action = decide(
            &KernelVerdict::Affected("killed by SIGSYS"),
            Some(mode),
            false,
        );
        let Action::Refuse(reason) = action else {
            panic!("{mode:?} must be refused, got {action:?}");
        };
        assert!(
            reason.contains("would kill it") && reason.contains("killed by SIGSYS"),
            "the refusal must name the harm and the evidence: {reason}"
        );
    }
}

/// The harm lands on someone else's process and is irreversible, so an
/// unreadable target on a known-bad kernel is refused, not assumed safe.
#[test]
fn an_affected_kernel_refuses_a_target_it_cannot_read() {
    assert!(matches!(
        decide(&KernelVerdict::Affected("killed by SIGSYS"), None, false),
        Action::Refuse(_)
    ));
}

/// No current target snapshot can establish future thread/filter state.
/// An unknown kernel therefore refuses every snapshot by default.
#[test]
fn an_unprovable_kernel_refuses_every_target_snapshot() {
    let unknown = KernelVerdict::Unknown("fork failed".to_string());
    for target in [Some(SeccompMode::Strict), Some(SeccompMode::Filter), None] {
        assert!(
            matches!(decide(&unknown, target, false), Action::Refuse(_)),
            "{target:?} must be refused"
        );
    }
    assert!(matches!(
        decide(&unknown, Some(SeccompMode::Disabled), false),
        Action::Refuse(_)
    ));
}

/// F-01: an Unknown kernel with an unspecified target (`--cgroup` /
/// `--system`, whose targets cannot be enumerated) or an unreadable
/// one must fail closed — that is the widest blast radius under the
/// weakest protection, and it used to proceed.
#[test]
fn an_unprovable_kernel_with_an_unreadable_target_refuses() {
    let Action::Refuse(reason) = decide(
        &KernelVerdict::Unknown("BPF load failed".to_string()),
        None,
        false,
    ) else {
        panic!("Unknown kernel + unreadable target must refuse");
    };
    assert!(
        reason.contains("might kill it") && reason.contains("BPF load failed"),
        "the refusal must name the harm and the evidence: {reason}"
    );
}

/// The complete policy matrix: every kernel verdict against every
/// target kind. Clean never refuses; Disabled never refuses; every
/// other combination refuses by default.
#[test]
fn the_full_verdict_target_matrix_fails_closed() {
    let affected = KernelVerdict::Affected("killed by SIGSYS");
    let unknown = KernelVerdict::Unknown("fork failed".to_string());
    for (kernel, target, refuses) in [
        (&KernelVerdict::Clean, Some(SeccompMode::Disabled), false),
        (&KernelVerdict::Clean, Some(SeccompMode::Strict), false),
        (&KernelVerdict::Clean, Some(SeccompMode::Filter), false),
        (&KernelVerdict::Clean, None, false),
        (&affected, Some(SeccompMode::Disabled), true),
        (&affected, Some(SeccompMode::Strict), true),
        (&affected, Some(SeccompMode::Filter), true),
        (&affected, None, true),
        (&unknown, Some(SeccompMode::Disabled), true),
        (&unknown, Some(SeccompMode::Strict), true),
        (&unknown, Some(SeccompMode::Filter), true),
        (&unknown, None, true),
    ] {
        let action = decide(kernel, target, false);
        assert_eq!(
            matches!(action, Action::Refuse(_)),
            refuses,
            "{kernel:?} + {target:?} -> {action:?}"
        );
    }
}

#[test]
fn the_override_converts_every_refusal_into_a_warning_with_the_same_reason() {
    for (kernel, target) in [
        (
            KernelVerdict::Affected("killed by SIGSYS"),
            Some(SeccompMode::Filter),
        ),
        (KernelVerdict::Affected("killed by SIGSYS"), None),
        (
            KernelVerdict::Unknown("x".to_string()),
            Some(SeccompMode::Filter),
        ),
        (KernelVerdict::Unknown("x".to_string()), None),
    ] {
        let Action::Refuse(refused) = decide(&kernel, target, false) else {
            panic!("{kernel:?}/{target:?} must refuse by default");
        };
        let Action::ProceedUnderOverride(warned) = decide(&kernel, target, true) else {
            panic!("{kernel:?}/{target:?} must proceed under the override");
        };
        assert_eq!(refused, warned, "the override must not soften the reason");
    }
}

/// The override is a safety valve, not a mode: it must not manufacture a
/// warning where there was no hazard.
#[test]
fn the_override_is_silent_when_there_was_nothing_to_refuse() {
    assert_eq!(
        decide(&KernelVerdict::Clean, Some(SeccompMode::Filter), true),
        Action::Proceed
    );
}

/// A pid with no readable status is not unconfined: it feeds the
/// fail-closed `None` arm, never a guessed mode.
#[test]
fn a_pid_without_readable_status_has_no_mode() {
    assert_eq!(target_seccomp_mode(u32::MAX), None);
}

/// `run`'s exact call shape: an unprovable kernel refuses an owned
/// child it cannot show unconfined, and the override converts that
/// refusal into a warning with the same reason.
#[test]
fn an_owned_child_needs_positive_kernel_evidence() {
    assert!(matches!(
        evaluate_mode(None, false, || KernelVerdict::Unknown(
            "BPF load failed".to_string()
        )),
        Action::Refuse(_)
    ));
    assert!(matches!(
        evaluate_mode(None, false, || KernelVerdict::Affected(
            "the probe child was killed by SIGSYS"
        )),
        Action::Refuse(_)
    ));
    assert_eq!(
        evaluate_mode(None, false, || KernelVerdict::Clean),
        Action::Proceed
    );
    let Action::Refuse(refused) =
        evaluate_mode(None, false, || KernelVerdict::Unknown("x".to_string()))
    else {
        panic!("an unprovable kernel must refuse an owned child");
    };
    let Action::ProceedUnderOverride(warned) =
        evaluate_mode(None, true, || KernelVerdict::Unknown("x".to_string()))
    else {
        panic!("the override must convert the refusal");
    };
    assert_eq!(refused, warned, "the override must not soften the reason");
}

#[test]
fn an_ordinary_exit_is_never_described_as_a_death() {
    for code in [0, 1, 42, 127, 128] {
        assert_eq!(
            describe_owned_child_death_with(code, 136, false, || panic!("must not probe")),
            None,
            "exit {code}"
        );
    }
}

/// The whole point of layer one: a signalled death must never read as an
/// ordinary exit code.
#[test]
fn a_signalled_death_is_named_as_one() {
    let message = describe_owned_child_death_with(128 + libc::SIGTERM, 136, false, || {
        panic!("SIGTERM is not this defect's shape")
    })
    .expect("a signalled death must be described");
    assert!(
        message.contains("SIGTERM") && message.contains("not exited"),
        "{message}"
    );
}

#[test]
fn the_two_measured_shapes_consult_the_kernel_and_say_what_it_found() {
    for signal in [libc::SIGSYS, libc::SIGSEGV] {
        let affected = describe_owned_child_death_with(128 + signal, 136, false, || {
            KernelVerdict::Affected("the probe child was killed by SIGSYS")
        })
        .expect("described");
        assert!(
            affected.contains("likely cause") && affected.contains(signal_name(signal)),
            "{affected}"
        );

        let clean = describe_owned_child_death_with(128 + signal, 136, false, || KernelVerdict::Clean)
            .expect("described");
        assert!(clean.contains("not the cause"), "{clean}");

        let unknown = describe_owned_child_death_with(128 + signal, 136, false, || {
            KernelVerdict::Unknown("no bpf".into())
        })
        .expect("described");
        assert!(unknown.contains("cannot be ruled out"), "{unknown}");
    }
}

/// With hooks from a manifest in the program, no crash is called somebody
/// else's.
#[test]
fn a_crash_with_manifest_hooks_is_never_called_another_cause() {
    for signal in [libc::SIGSEGV, libc::SIGILL] {
        let message = describe_owned_child_death_with(128 + signal, 136, true, || {
            KernelVerdict::Clean
        })
        .expect("described");
        assert!(
            message.contains("cannot be ruled out") && !message.contains("not the cause"),
            "{message}"
        );
    }
}

/// The tool must not claim a kill it could not have performed — and must
/// not pay for the kernel probe to find that out.
#[test]
fn a_death_with_no_probe_attached_is_never_blamed_on_our_uretprobes() {
    for signal in [libc::SIGSYS, libc::SIGSEGV] {
        let message = describe_owned_child_death_with(128 + signal, 0, false, || {
            panic!("no probe was attached, so the kernel cannot be at issue")
        })
        .expect("described");
        assert!(
            message.contains("not the cause") && message.contains(signal_name(signal)),
            "{message}"
        );
    }
}

/// An unrelated signal must not drag the kernel probe in, or every SIGTERM
/// would fork a child and load a BPF object.
#[test]
fn only_the_defects_own_shapes_pay_for_the_kernel_probe() {
    for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGKILL, libc::SIGABRT] {
        assert!(!is_trampoline_death_shape(signal), "signal {signal}");
    }
    assert!(is_trampoline_death_shape(libc::SIGSYS));
    assert!(is_trampoline_death_shape(libc::SIGSEGV));
}

#[test]
fn the_shell_status_convention_is_read_the_way_run_writes_it() {
    assert_eq!(
        signal_from_shell_status(128 + libc::SIGSYS),
        Some(libc::SIGSYS)
    );
    assert_eq!(signal_from_shell_status(0), None);
    assert_eq!(signal_from_shell_status(128), None, "128 is an exit code");
    assert_eq!(
        signal_from_shell_status(255),
        None,
        "beyond the signal range"
    );
}

#[test]
fn seccomp_mode_is_read_from_the_status_field() {
    let status = "Name:\tsofthsm\nThreads:\t1\nSeccomp:\t2\nSpeculation_Store_Bypass:\tthread\n";
    assert_eq!(parse_seccomp_mode(status), Some(SeccompMode::Filter));
    assert_eq!(
        parse_seccomp_mode("Seccomp:\t0\n"),
        Some(SeccompMode::Disabled)
    );
    assert_eq!(
        parse_seccomp_mode("Seccomp:\t1\n"),
        Some(SeccompMode::Strict)
    );
}

/// Absent is not zero: a kernel built without `CONFIG_SECCOMP` omits the
/// field, and so does a process that exited between the two reads.
#[test]
fn an_absent_seccomp_field_is_unknown_not_unconfined() {
    assert_eq!(parse_seccomp_mode("Name:\tx\nThreads:\t1\n"), None);
}

/// A mode number this build predates must not read as unconfined.
#[test]
fn an_unrecognised_seccomp_mode_is_treated_as_confining() {
    assert_eq!(
        parse_seccomp_mode("Seccomp:\t9\n"),
        Some(SeccompMode::Filter)
    );
    assert!(
        parse_seccomp_mode("Seccomp:\t9\n")
            .expect("parsed")
            .confines_syscalls()
    );
}

#[test]
fn both_measured_death_shapes_are_affected_and_a_clean_exit_is_clean() {
    // 128+n is the shell convention; a raw wait status encodes the signal
    // in the low byte, which is what `WTERMSIG` reads.
    assert!(matches!(
        classify_probe_child(libc::SIGSYS),
        KernelVerdict::Affected(_)
    ));
    assert!(matches!(
        classify_probe_child(libc::SIGSEGV),
        KernelVerdict::Affected(_)
    ));
    assert_eq!(classify_probe_child(0), KernelVerdict::Clean);
}

/// A child that died some other way proves nothing either way.
#[test]
fn an_unexpected_child_end_is_unknown() {
    assert!(matches!(
        classify_probe_child(libc::SIGKILL),
        KernelVerdict::Unknown(_)
    ));
    // exit code 90: the child could not arm its own filter.
    assert!(matches!(
        classify_probe_child(90 << 8),
        KernelVerdict::Unknown(_)
    ));
}

/// Without a real return there is no trampoline, and the probe would call
/// every kernel clean. Cheap guard that the call is not folded away.
#[test]
fn the_probe_point_is_a_real_call_that_returns() {
    assert_eq!(probe_point(41), 42);
}

/// After the post-setup shed changes this thread's capability sets, the
/// stored return-probe approval must be re-keyed to the post-shed
/// context: otherwise the next attach's `ensure_admission` sees a stale
/// context, re-runs the uretprobe self-probe, and forks a short-lived
/// child whose exit the live ring records but no scope walk ever lists
/// (one `pid_descendant_gaps` per capture on sm1). The shed itself is
/// driven for real (no fork, no BPF: the approval is seeded and the
/// re-probe is observed through the injected assess closure), so the
/// twin is non-vacuous as root and vacuous-but-green unprivileged (no
/// shed, no mismatch), like the `post_setup_shed` twins in attach.rs.
/// The shed leg additionally pins that the capability sets moved (and
/// that the pre- and post-shed contexts differ whenever CapEff did),
/// so the twin cannot mistake a silently skipped shed for a working
/// re-key. The privileged campaign twin below is the same scenario
/// as root, where the shed is always real.
#[test]
fn post_setup_shed_rekeys_the_retained_approval_so_the_next_attach_skips_the_self_probe() {
    let sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
    let keep = crate::caps::post_setup_keep(true, true, false, sets.effective);
    let needed = crate::caps::post_setup_shed_needed(keep, sets);
    let pre_shed_context = AssessmentContext::current();
    // Seed a pre-shed approval for the live context without forking.
    let mut retained: Option<ReturnProbeAdmission> = None;
    ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
        Ok(ReturnProbeAdmission {
            context: AssessmentContext::current(),
            override_reason: None,
        })
    })
    .expect("seeding the retained approval succeeds");
    crate::attach::drop_post_setup_capabilities_for(
        crate::attach::AttachBackend::Multi,
        true,
        false,
        None,
        &mut retained,
    )
    .expect("the shed succeeds");
    let post_shed_context = AssessmentContext::current();
    let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
    // The next attach's ensure must reuse the retained approval.
    let mut probed = false;
    ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
        probed = true;
        Ok(ReturnProbeAdmission {
            context: AssessmentContext::current(),
            override_reason: None,
        })
    })
    .expect("the post-shed ensure succeeds");
    if needed {
        // `needed` plus a landed drop always moves at least one set
        // (the keep is a subset of effective, and every `needed`
        // clause names a bit the drop clears), while a silently
        // skipped shed leaves all three sets untouched: the set
        // comparison is the airtight "the shed ran" proof. The
        // capget effective comparison is the independent trigger
        // for the context check: capget reads this thread on its
        // own, not through the tracked context, so the gate cannot
        // be vacuous the way a context-self comparison is. The
        // assert pins that the tracked context's CapEff followed
        // the shed; a permitted/inheritable-only shed leaves both
        // unchanged, so the gate simply does not fire there.
        assert!(
            sets != post_sets,
            "the shed must change the live capability sets when the keep differs; \
                 otherwise this twin cannot tell the re-key from a silently skipped shed"
        );
        if sets.effective != post_sets.effective {
            assert_ne!(
                pre_shed_context.capabilities, post_shed_context.capabilities,
                "a shed that changed CapEff must change the tracked assessment context; \
                     otherwise this twin cannot tell the re-key from a silently skipped shed"
            );
        }
        assert!(
            !probed,
            "a shed capture must not re-run the self-probe on the next attach"
        );
    } else {
        assert!(
            !probed,
            "an unshed capture reuses its approval (vacuous unprivileged leg)"
        );
    }
}

/// Privileged twin of
/// `post_setup_shed_rekeys_the_retained_approval_so_the_next_attach_skips_the_self_probe`,
/// curated in the privileged campaign where the shed is always real:
/// the plain twin above runs unprivileged in CI and only exercises its
/// vacuous leg there. Requires a needed shed (fails loud without
/// privilege instead of self-skipping: a self-skip is not a pass),
/// pins that the shed moved the live capability sets (and the live
/// assessment context whenever CapEff changed), and asserts the next
/// attach reuses the re-keyed approval without re-running the
/// self-probe.
#[test]
#[ignore = "privileged: post-setup shed re-keys the retained approval as root"]
fn privileged_post_setup_shed_rekeys_the_retained_approval_as_root() {
    let sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
    let keep = crate::caps::post_setup_keep(true, true, false, sets.effective);
    let needed = crate::caps::post_setup_shed_needed(keep, sets);
    assert!(
        needed,
        "the privileged shed cell needs a real shed (run as root with capabilities to drop)"
    );
    let pre_shed_context = AssessmentContext::current();
    let mut retained: Option<ReturnProbeAdmission> = None;
    ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
        Ok(ReturnProbeAdmission {
            context: AssessmentContext::current(),
            override_reason: None,
        })
    })
    .expect("seeding the retained approval succeeds");
    crate::attach::drop_post_setup_capabilities_for(
        crate::attach::AttachBackend::Multi,
        true,
        false,
        None,
        &mut retained,
    )
    .expect("the shed succeeds");
    let post_shed_context = AssessmentContext::current();
    let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
    // Same movement proof as the plain twin: the set comparison is
    // airtight for "the shed ran", the capget effective comparison
    // is the independent trigger, and the assert pins that the
    // tracked context's CapEff followed the shed.
    assert!(
        sets != post_sets,
        "the shed must change the live capability sets; otherwise this twin cannot \
             tell the re-key from a silently skipped shed"
    );
    if sets.effective != post_sets.effective {
        assert_ne!(
            pre_shed_context.capabilities, post_shed_context.capabilities,
            "a shed that changed CapEff must change the tracked assessment context; \
                 otherwise this twin cannot tell the re-key from a silently skipped shed"
        );
    }
    let mut probed = false;
    ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
        probed = true;
        Ok(ReturnProbeAdmission {
            context: AssessmentContext::current(),
            override_reason: None,
        })
    })
    .expect("the post-shed ensure succeeds");
    assert!(
        !probed,
        "a shed capture must not re-run the self-probe on the next attach"
    );
}

/// Synthetic pre-shed context for the re-key policy twins: reusable,
/// holding two capability bits so the post-shed side can drop one.
fn rekey_pre_shed() -> AssessmentContext {
    let mut pre = assessment_context();
    pre.capabilities = Some(0b11);
    pre
}

/// The re-key moves a matching approval to the post-shed context when
/// only capabilities shrank, preserving the override reason verbatim
/// (already granted, same session); an unchanged post-shed context
/// relabels to itself.
#[test]
fn rekey_moves_a_matching_approval_when_only_capabilities_shrank() {
    for reason in [None, Some("explicitly accepted risk".to_string())] {
        for post_caps in [Some(0b01), Some(0b11)] {
            let pre = rekey_pre_shed();
            let mut post = pre.clone();
            post.capabilities = post_caps;
            let mut retained = Some(ReturnProbeAdmission {
                context: pre.clone(),
                override_reason: reason.clone(),
            });
            rekey_approval_to_post(&mut retained, &pre, &post);
            let kept = retained.expect("a matching approval stays stored");
            assert_eq!(kept.context, post, "override={reason:?}");
            assert_eq!(kept.override_reason, reason, "override={reason:?}");
        }
    }
}

/// A missing approval stays missing across the shed: the next ensure
/// admits fresh, as before.
#[test]
fn rekey_keeps_a_missing_approval_missing() {
    let pre = rekey_pre_shed();
    let mut post = pre.clone();
    post.capabilities = Some(0b01);
    let mut retained: Option<ReturnProbeAdmission> = None;
    rekey_approval_to_post(&mut retained, &pre, &post);
    assert!(retained.is_none(), "None stays None across the shed");
}

/// The re-key must refuse when the stored approval does not match the
/// pre-shed snapshot: something changed the credentials between the
/// self-probe and the shed, so the approval is stale. Fails while the
/// re-key relabels blindly.
#[test]
fn rekey_refuses_a_stored_approval_that_does_not_match_the_pre_shed_snapshot() {
    let pre = rekey_pre_shed();
    let mut stored = pre.clone();
    stored.capabilities = Some(0b100);
    let mut post = pre.clone();
    post.capabilities = Some(0b01);
    let mut retained = Some(ReturnProbeAdmission {
        context: stored.clone(),
        override_reason: None,
    });
    rekey_approval_to_post(&mut retained, &pre, &post);
    assert_eq!(
        retained
            .expect("a refused re-key keeps the approval stored")
            .context,
        stored,
        "a stale stored approval must stay untouched so the next check re-probes"
    );
}

/// The re-key must refuse when the pre-shed snapshot is not reusable:
/// an approval earned under unreadable credentials must never be
/// carried forward. Fails while the re-key relabels blindly.
#[test]
fn rekey_refuses_when_the_pre_shed_snapshot_is_not_reusable() {
    for broken in 0..3 {
        let mut pre = rekey_pre_shed();
        match broken {
            0 => pre.capabilities = None,
            1 => pre.user_namespace = None,
            _ => {
                pre.seccomp = Some(SeccompMode::Filter);
                pre.filters = None;
            }
        }
        // The post-shed side drops a capability bit, so a blind
        // relabel is observable; only reusability can refuse the
        // userns/seccomp variants (the capabilities-None variant
        // additionally fails the subset check, which is the same
        // fail-closed direction).
        let mut post = pre.clone();
        post.capabilities = Some(0b01);
        let mut retained = Some(ReturnProbeAdmission {
            context: pre.clone(),
            override_reason: None,
        });
        rekey_approval_to_post(&mut retained, &pre, &post);
        assert_eq!(
            retained
                .expect("a refused re-key keeps the approval stored")
                .context,
            pre,
            "variant {broken}: an unreusable pre-shed snapshot must refuse the re-key"
        );
    }
}

/// The re-key must refuse when the post-shed context differs from the
/// snapshot in anything but capabilities: only a pure capability shed
/// preserves the verdict. Each field flips both ways (scalars up and
/// down, options to a second `Some` and to `None`), so neither
/// direction can launder through the comparison. Fails while the
/// re-key relabels blindly.
#[test]
fn rekey_refuses_when_the_post_shed_context_differs_beyond_capabilities() {
    for field in 0..12 {
        let pre = rekey_pre_shed();
        let mut post = pre.clone();
        post.capabilities = Some(0b01);
        match field {
            0 => post.process += 1,
            1 => post.euid += 1,
            2 => post.egid += 1,
            3 => post.user_namespace = Some(43),
            4 => post.seccomp = Some(SeccompMode::Filter),
            5 => post.filters = Some(1),
            6 => post.process -= 1,
            7 => post.euid -= 1,
            8 => post.egid -= 1,
            9 => post.user_namespace = None,
            10 => post.seccomp = None,
            _ => post.filters = None,
        }
        let mut retained = Some(ReturnProbeAdmission {
            context: pre.clone(),
            override_reason: None,
        });
        rekey_approval_to_post(&mut retained, &pre, &post);
        assert_eq!(
            retained
                .expect("a refused re-key keeps the approval stored")
                .context,
            pre,
            "field {field}: a non-capability change must refuse the re-key"
        );
    }
}

/// The re-key must refuse when post-shed capabilities are not a subset
/// of the snapshot: the shed only removes, so an added bit (or an
/// unreadable post-shed set) means something else changed the thread.
/// Fails while the re-key relabels blindly.
#[test]
fn rekey_refuses_when_post_shed_capabilities_are_not_a_subset() {
    for post_caps in [Some(0b111), None] {
        let pre = rekey_pre_shed();
        let mut post = pre.clone();
        post.capabilities = post_caps;
        let mut retained = Some(ReturnProbeAdmission {
            context: pre.clone(),
            override_reason: None,
        });
        rekey_approval_to_post(&mut retained, &pre, &post);
        assert_eq!(
            retained
                .expect("a refused re-key keeps the approval stored")
                .context,
            pre,
            "post caps {post_caps:?}: a non-subset must refuse the re-key"
        );
    }
}

/// A refused re-key leaves the stored approval untouched, so the next
/// check sees the mismatch and re-probes instead of reusing stale
/// authority. Fails while the re-key relabels blindly (the next
/// ensure would reuse the laundered approval without probing).
#[test]
fn a_refused_rekey_leaves_the_next_check_to_reprobe() {
    let pre = rekey_pre_shed();
    let mut post = pre.clone();
    post.euid += 1;
    let mut retained = Some(ReturnProbeAdmission {
        context: pre.clone(),
        override_reason: None,
    });
    rekey_approval_to_post(&mut retained, &pre, &post);
    let mut probed = false;
    ensure_admission_with(&mut retained, post.clone(), |_| {
        probed = true;
        Ok(ReturnProbeAdmission {
            context: post.clone(),
            override_reason: None,
        })
    })
    .expect("the re-probe succeeds");
    assert!(
        probed,
        "after a refused re-key the next check must re-probe, not reuse"
    );
}
