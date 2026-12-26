//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests (output).
use super::*;

// SYSPLAN residual F-59 (RED): render() sanitizes newlines in details so
// one check can never forge a second output line.
#[test]
fn render_sanitizes_newlines_in_check_details() {
    let out = render(&[Check {
        name: "probe row".into(),
        status: Status::Fail("first line\nverdict: forged".into()),
    }]);
    assert!(
        !out.lines().any(|l| l == "verdict: forged"),
        "raw injected line survived render: {out:?}"
    );
    assert!(
        out.contains("first line\\nverdict: forged"),
        "detail must survive escaped on its own row: {out:?}"
    );
    assert!(
        out.lines().count() == 8,
        "one check must render six summary lines + one row + verdict: {out:?}"
    );
}
#[test]
fn counter_modes_footer_names_availability_per_verdict() {
    use crate::attach::BpfLoopVerdict;
    // Builds without embedded counter objects (WIDE, SMALL) keep the
    // not-enabled line; the ordinary build names the modes available.
    let available_marker = if cfg!(p11scope_counter_objects) {
        "counter modes: available"
    } else {
        "not enabled in this build"
    };
    for (verdict, marker) in [
        (BpfLoopVerdict::Available, available_marker),
        (
            BpfLoopVerdict::Unavailable("test old kernel".into()),
            "counter-mode-unavailable-on-kernel",
        ),
        (
            BpfLoopVerdict::Unknown("test no privilege".into()),
            "test no privilege",
        ),
    ] {
        let line = counter_modes_footer(&verdict);
        assert!(line.starts_with("counter modes: "), "{line:?}");
        assert!(line.ends_with('\n'), "{line:?}");
        assert_eq!(line.lines().count(), 1, "{line:?}");
        assert!(line.contains(marker), "{line:?}");
    }
    // The Available line states the kernel fact behind the verdict.
    assert!(
        counter_modes_footer(&BpfLoopVerdict::Available)
            .contains("the kernel provides bpf_loop (helper 181)")
    );

    // The refusal token appears only on proven absence.
    assert!(
        !counter_modes_footer(&BpfLoopVerdict::Available)
            .contains("counter-mode-unavailable-on-kernel")
    );
    assert!(
        !counter_modes_footer(&BpfLoopVerdict::Unknown("x".into()))
            .contains("counter-mode-unavailable-on-kernel")
    );
    // The ordinary build names every available mode.
    if cfg!(p11scope_counter_objects) {
        let line = counter_modes_footer(&BpfLoopVerdict::Available);
        for mode in ["counts", "timestamps", "latency"] {
            assert!(line.contains(mode), "{line:?}");
        }
        // The Available line scopes the claim: the kernel verifier
        // still has to accept the counter programs (6.1 rejects them).
        assert!(
            line.contains("subject to the kernel verifier accepting the counter programs"),
            "{line:?}"
        );
    }
}
#[test]
fn counter_modes_footer_with_preflight_reports_load_verdicts() {
    use crate::attach::BpfLoopVerdict;
    use p11scope_ebpf_common::CounterMode;
    let loads = |results: [Result<(), String>; 3]| {
        [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ]
        .into_iter()
        .zip(results)
        .collect::<Vec<_>>()
    };
    let oks = loads([Ok(()), Ok(()), Ok(())]);
    let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&oks));
    if cfg!(p11scope_counter_objects) {
        assert!(
            line.contains("counter objects load on this kernel"),
            "{line:?}"
        );
    } else {
        assert!(line.contains("not enabled in this build"), "{line:?}");
    }
    assert_eq!(line.lines().count(), 1, "{line:?}");
    // A proven old-kernel token replaces the availability sentence.
    let refused = loads([
        Err("counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)".to_string()),
        Ok(()),
        Ok(()),
    ]);
    let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&refused));
    if cfg!(p11scope_counter_objects) {
        assert!(
            line.starts_with("counter modes: counter-mode-unavailable-on-kernel:"),
            "{line:?}"
        );
        assert_eq!(line.lines().count(), 1, "{line:?}");
    } else {
        assert!(line.contains("not enabled in this build"), "{line:?}");
    }
    // A proven memory-limit refusal replaces the sentence too.
    let capped = loads([
        Err("counter-memory-limit: mode latency P 256 fixed 1 bytes per-bank 2 bytes affordable ceiling 3 endpoints (requested 4)".to_string()),
        Ok(()),
        Ok(()),
    ]);
    let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&capped));
    if cfg!(p11scope_counter_objects) {
        assert!(
            line.starts_with("counter modes: counter-memory-limit:"),
            "{line:?}"
        );
        assert_eq!(line.lines().count(), 1, "{line:?}");
    } else {
        assert!(line.contains("not enabled in this build"), "{line:?}");
    }
    // An unproven load failure names its mode and itself instead of
    // falling back to the "available" sentence (C1: the fallback hid
    // a real gate-1 load error behind the probe sentence).
    let unproven = loads([
        Err("counter object load failed (Operation not permitted (os error 1))".to_string()),
        Ok(()),
        Ok(()),
    ]);
    let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&unproven));
    if cfg!(p11scope_counter_objects) {
        assert!(
            line.starts_with("counter modes: counts: counter object load failed ("),
            "{line:?}"
        );
        assert!(!line.contains("available"), "{line:?}");
        assert_eq!(line.lines().count(), 1, "{line:?}");
    } else {
        assert!(line.contains("not enabled in this build"), "{line:?}");
    }
    // The named mode is the failed one, not always the first.
    let unproven_late = loads([
        Ok(()),
        Err("counter object load failed (broken)".to_string()),
        Ok(()),
    ]);
    let line =
        counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&unproven_late));
    if cfg!(p11scope_counter_objects) {
        assert!(
            line.starts_with("counter modes: timestamps: counter object load failed ("),
            "{line:?}"
        );
        assert_eq!(line.lines().count(), 1, "{line:?}");
    } else {
        assert!(line.contains("not enabled in this build"), "{line:?}");
    }
    // Other verdicts ignore the preflight.
    assert_eq!(
        counter_modes_footer_with_preflight(
            &BpfLoopVerdict::Unavailable("test old kernel".into()),
            Some(&oks)
        ),
        counter_modes_footer(&BpfLoopVerdict::Unavailable("test old kernel".into()))
    );
    assert_eq!(
        counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, None),
        counter_modes_footer(&BpfLoopVerdict::Available)
    );
}
#[test]
fn concise_default_shows_verdict_failures_warnings_next_and_hint() {
    let text = render_concise(&concise_checks());
    let first = text.lines().next().unwrap();
    assert_eq!(first, "Doctor: requested lane unavailable.", "{text}");
    assert!(text.contains("verdict: capture unavailable"), "{text}");
    assert!(text.contains("BPF map create"), "{text}");
    assert!(text.contains("FAIL"), "{text}");
    assert!(text.contains("kernel.yama.ptrace_scope"), "{text}");
    assert!(!text.contains("kernel release"), "{text}");
    assert!(!text.contains("capability tier:"), "{text}");
    assert!(!text.contains("Target:"), "{text}");
    assert!(!text.contains("n/a"), "{text}");
    assert!(!text.contains("target readability"), "{text}");
    assert!(
        text.contains("Next: review BPF map create in the checks below"),
        "{text}"
    );
    assert!(
        text.ends_with(&format!("{}\n", crate::cli::VERBOSE_HINT)),
        "{text}"
    );
    assert!(!text.as_bytes().contains(&0x1b), "{text}");
}
#[test]
fn concise_healthy_points_at_the_capture() {
    let checks = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        },
        Check {
            name: "target loader build".into(),
            status: Status::Warn("unbound".into()),
        },
        Check {
            name: "run initial-set capture".into(),
            status: Status::NotApplicable("not in this build".into()),
        },
    ];
    let text = render_concise(&checks);
    assert!(
        text.starts_with("Doctor: requested-lane checks passed.\n"),
        "{text}"
    );
    assert!(text.contains("target loader build"), "{text}");
    assert!(
        text.contains(&format!("Next: {ACTIONABLE_NEXT}.")),
        "{text}"
    );
    assert!(
        text.ends_with(&format!("{}\n", crate::cli::VERBOSE_HINT)),
        "{text}"
    );
}
#[test]
fn concise_healthy_without_warnings_points_at_scope_assessment() {
    // README's doctor block: a healthy host with no warning rows
    // names scope assessment, not a capture command.
    let checks = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        },
        Check {
            name: "run initial-set capture".into(),
            status: Status::NotApplicable("not in this build".into()),
        },
        Check {
            name: "target readability".into(),
            status: Status::NotApplicable("no --pid".into()),
        },
    ];
    let text = render_concise(&checks);
    assert!(
        text.starts_with("Doctor: requested-lane checks passed.\n"),
        "{text}"
    );
    assert!(
        text.contains("Next: choose --pid <PID> or --cgroup <PATH> to assess a target scope."),
        "{text}"
    );
}
#[test]
fn nested_pid_scope_warn_suggests_cgroup_not_pid() {
    let healthy = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        },
        Check {
            name: "target loader build".into(),
            status: Status::Warn("unbound".into()),
        },
    ];
    let normal = next_line(&healthy, false, None);
    assert!(normal.contains("--pid"), "{normal}");
    assert!(normal.contains(ACTIONABLE_NEXT), "{normal}");
    let nested_numbering = crate::pidns::PidNumbering {
        observer: crate::pidns::ObserverPidNs::Nested,
        proc_view: crate::pidns::ProcView::Own,
    };
    let nested_row = pid_namespace_check(&nested_numbering, false);
    assert!(
        matches!(&nested_row.status, Status::Warn(_)),
        "{nested_row:?}"
    );
    let nested = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        },
        nested_row,
    ];
    let text = next_line(&nested, false, None);
    assert!(text.contains("--cgroup"), "{text}");
    assert!(!text.contains("--pid"), "{text}");
    let concise = render_concise(&nested);
    assert!(concise.contains("PID scope unavailable"), "{concise}");
    let next = concise
        .lines()
        .find(|line| line.starts_with("Next: "))
        .unwrap();
    assert!(next.contains("--cgroup"), "{concise}");
    assert!(!next.contains("--pid"), "{concise}");
}
#[test]
fn verbose_render_keeps_every_row_and_quiet_keeps_only_doctor() {
    let checks = concise_checks();
    let verbose = render(&checks);
    assert!(verbose.contains("capability tier:"), "{verbose}");
    assert!(verbose.contains("kernel release"), "{verbose}");
    assert!(verbose.contains("run initial-set capture"), "{verbose}");
    assert!(verbose.contains("target readability"), "{verbose}");
    assert!(!verbose.contains(crate::cli::VERBOSE_HINT), "{verbose}");
    // The concise and verbose Next lines agree.
    let next = |text: &str| {
        text.lines()
            .find(|line| line.starts_with("Next: "))
            .unwrap()
            .to_string()
    };
    assert_eq!(
        next(&render_concise(&checks)),
        next(&verbose),
        "concise and verbose disagree"
    );
    assert_eq!(
        render_quiet(&checks),
        "Doctor: requested lane unavailable.\n"
    );
}
/// Twins for the userns cause in the concise default. Detected: the
/// one plain cause line heads the output, every other FAIL row stays
/// grouped beneath it, the user-namespace row itself is promoted to
/// the header (never repeated), and Next names the host remedy, never
/// a grant or sudo. Not detected: the render is exactly the old
/// shape — no cause line, no group header, the failing row's own
/// Next — and the verbose render carries the row with its detail.
#[test]
fn concise_groups_failures_under_the_proven_userns_cause() {
    use crate::userns::ObserverUserNs;
    let mut detected = concise_checks();
    detected.push(user_namespace_check(&ObserverUserNs::Nested));
    let text = render_concise(&detected);
    let cause = format!("cause: {}", crate::userns::CAUSE_LINE);
    assert!(text.contains(&cause), "{text}");
    assert!(text.contains("failing checks:\n"), "{text}");
    assert!(text.contains("BPF map create"), "{text}");
    assert!(text.contains("FAIL"), "{text}");
    assert!(
        !text.contains("user namespace ."),
        "the cause row is the header, never repeated as a dotted row: {text}"
    );
    assert!(
        text.contains("kernel.yama.ptrace_scope"),
        "warnings stay: {text}"
    );
    let next = text
        .lines()
        .find(|line| line.starts_with("Next: "))
        .unwrap();
    assert!(
        next.contains(crate::userns::NEXT_STEP),
        "Next names the host remedy: {text}"
    );
    assert!(!next.contains("sudo"), "{text}");
    assert!(!next.contains("setcap"), "{text}");
    assert!(
        text.ends_with(&format!("{}\n", crate::cli::VERBOSE_HINT)),
        "{text}"
    );
    assert_eq!(verdict(&detected), 1);
    // The verbose render keeps the row with its full detail.
    let verbose = render(&detected);
    assert!(verbose.contains(USER_NAMESPACE_ROW), "{verbose}");
    assert!(verbose.contains(crate::userns::CAUSE_LINE), "{verbose}");
    // The not-detected twin: initial and unknown namespaces render
    // the old shape, with the failing row's own Next. The Unknown
    // warning renders (the Initial Ok stays verbose-only): a
    // regression downgrading Unknown to Ok must fail here.
    for (numbering, shows_row) in [
        (ObserverUserNs::Initial, false),
        (ObserverUserNs::Unknown("probe withheld".to_string()), true),
    ] {
        let mut checks = concise_checks();
        checks.push(user_namespace_check(&numbering));
        let text = render_concise(&checks);
        assert!(!text.contains("cause: "), "{numbering:?}: {text}");
        assert!(!text.contains("failing checks:"), "{numbering:?}: {text}");
        assert_eq!(
            text.contains("user namespace"),
            shows_row,
            "{numbering:?}: {text}"
        );
        assert!(
            text.contains("Next: review BPF map create in the checks below"),
            "{numbering:?}: {text}"
        );
    }
}
/// No dangling group header: a proven userns cause with zero other
/// FAIL rows prints `cause:` without an empty `failing checks:`
/// group — a nested namespace with working BPF must not show a
/// header with no rows beneath it.
#[test]
fn userns_cause_with_no_other_failures_omits_empty_group_header() {
    use crate::userns::ObserverUserNs;
    let checks = vec![user_namespace_check(&ObserverUserNs::Nested)];
    let text = render_concise(&checks);
    assert!(
        text.contains(&format!("cause: {}", crate::userns::CAUSE_LINE)),
        "{text}"
    );
    assert!(!text.contains("failing checks:"), "{text}");
    let next = text
        .lines()
        .find(|line| line.starts_with("Next: "))
        .unwrap();
    assert!(next.contains(crate::userns::NEXT_STEP), "{text}");
    assert_eq!(verdict(&checks), 1);
}
#[test]
fn empty_capabilities_warn_while_a_read_failure_stays_distinct() {
    // Empty: every minimal capability named with what it enables,
    // never "needs root".
    let Status::Warn(detail) = capabilities_status(Ok(0), Some(true)) else {
        panic!("empty capabilities must warn");
    };
    for cap in &crate::caps::MINIMAL_LIVE {
        assert!(detail.contains(&crate::caps::needs_line(cap)), "{detail}");
    }
    assert!(!detail.contains("needs root"), "{detail}");
    assert_eq!(
        capabilities_status(Err("cannot read".into()), Some(true)),
        Status::Warn("cannot read".into())
    );
    // Partial: the missing capabilities warn, even with some held.
    assert!(matches!(
        capabilities_status(Ok((1u64 << 2) | (1u64 << 19) | (1u64 << 39)), Some(true)),
        Status::Warn(_)
    ));
}
/// The kernel accepts `CAP_SYS_ADMIN` for BPF, perf and
/// checkpoint/restore, so a set it covers reads sufficient: the
/// three covered names are never listed as missing, and the row
/// says the set is sufficient plus the narrower five-capability
/// note, in one line.
#[test]
fn admin_effective_covers_bpf_perf_and_checkpoint_restore() {
    use crate::caps;
    let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT)
        | (1u64 << caps::CAP_DAC_READ_SEARCH_BIT)
        | (1u64 << caps::CAP_SYS_PTRACE_BIT);
    let Status::Ok(detail) = capabilities_status(Ok(mask), Some(true)) else {
        panic!("an admin-covered set must read sufficient");
    };
    assert!(detail.contains("sufficient"), "{detail}");
    assert!(detail.contains("five-capability"), "{detail}");
    assert!(!detail.contains("missing"), "{detail}");
    assert_eq!(detail.lines().count(), 1, "{detail}");
}
/// The cover is exact: `CAP_SYS_ADMIN` alone still warns, naming
/// only the two capabilities it does not cover.
#[test]
fn admin_alone_still_warns_for_dac_and_ptrace_only() {
    use crate::caps;
    let needs = |bit: u32| {
        let cap = caps::MINIMAL_LIVE
            .iter()
            .find(|cap| cap.bit == bit)
            .unwrap();
        caps::needs_line(cap)
    };
    let Status::Warn(detail) = capabilities_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true))
    else {
        panic!("admin alone must warn");
    };
    assert!(
        detail.contains(&needs(caps::CAP_DAC_READ_SEARCH_BIT)),
        "{detail}"
    );
    assert!(
        detail.contains(&needs(caps::CAP_SYS_PTRACE_BIT)),
        "{detail}"
    );
    for covered in ["CAP_BPF", "CAP_PERFMON", "CAP_CHECKPOINT_RESTORE"] {
        assert!(!detail.contains(&format!("needs {covered}")), "{detail}");
    }
}
/// Per-capability twins: each missing capability warns with its
/// exact `needs` clause; only the complete set reads Ok.
#[test]
fn partial_capabilities_warn_with_each_missing_capability() {
    use crate::caps;
    let full = caps::minimal_live_mask();
    assert!(matches!(
        capabilities_status(Ok(full), Some(true)),
        Status::Ok(_)
    ));
    assert!(matches!(
        capabilities_status(Ok(u64::MAX), Some(true)),
        Status::Ok(_)
    ));
    for cap in &caps::MINIMAL_LIVE {
        let Status::Warn(detail) = capabilities_status(Ok(full & !(1u64 << cap.bit)), Some(true))
        else {
            panic!("{} missing must warn", cap.name);
        };
        assert!(detail.contains(&caps::needs_line(cap)), "{detail}");
        for other in &caps::MINIMAL_LIVE {
            if other.bit != cap.bit {
                assert!(!detail.contains(&caps::needs_line(other)), "{detail}");
            }
        }
    }
}
/// The recipe row: the exact one-line setcap command, warning
/// while any minimal-live capability is missing.
#[test]
fn setcap_row_renders_the_one_line_recipe() {
    use crate::caps;
    let binary = "/usr/bin/p11scope";
    let recipe = caps::setcap_command(binary);
    assert_eq!(
        setcap_status(Ok(caps::minimal_live_mask()), binary, Some(true)),
        Status::Ok(recipe.clone())
    );
    assert_eq!(
        setcap_status(Ok(u64::MAX), binary, Some(true)),
        Status::Ok(recipe.clone())
    );
    let Status::Warn(detail) = setcap_status(Ok(0), binary, Some(true)) else {
        panic!("empty capabilities must warn the recipe");
    };
    for cap in &caps::MINIMAL_LIVE {
        assert!(detail.contains(cap.name), "{detail}");
    }
    assert!(detail.contains(&recipe), "{detail}");
    assert_eq!(
        setcap_status(Err("cannot read".into()), binary, Some(true)),
        Status::Warn("cannot read".into())
    );
}
/// The recipe row agrees with the capabilities row: an
/// admin-covered set reads Ok, never Warn — while an admin-only
/// mask warns with exactly the uncovered names.
#[test]
fn setcap_row_ok_when_admin_covers_the_live_set() {
    use crate::caps;
    let binary = "/usr/bin/p11scope";
    let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT)
        | (1u64 << caps::CAP_DAC_READ_SEARCH_BIT)
        | (1u64 << caps::CAP_SYS_PTRACE_BIT);
    assert_eq!(
        setcap_status(Ok(mask), binary, Some(true)),
        Status::Ok(caps::setcap_command(binary))
    );
    let Status::Warn(detail) =
        setcap_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), binary, Some(true))
    else {
        panic!("admin alone must warn the recipe");
    };
    assert!(
        detail.contains("CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE"),
        "{detail}"
    );
    assert!(!detail.contains("CAP_BPF"), "{detail}");
    assert!(!detail.contains("CAP_PERFMON"), "{detail}");
    assert!(!detail.contains("CAP_CHECKPOINT_RESTORE"), "{detail}");
}
/// Inside a container the recipe row names the `docker run`
/// flags, never `sudo setcap`: a container has no setcap-able host
/// binary. The missing names still list exactly the uncovered
/// capabilities, and a complete set reads Ok.
#[test]
fn container_recipe_names_docker_flags_never_setcap() {
    let Status::Warn(detail) = container_flags_status(Ok(0), Some(true)) else {
        panic!("empty capabilities must warn the flags");
    };
    assert!(detail.contains("missing CAP_BPF"), "{detail}");
    assert!(detail.contains("--cap-drop ALL --cap-add BPF"), "{detail}");
    assert!(detail.contains("--cap-add DAC_READ_SEARCH"), "{detail}");
    assert!(!detail.contains("setcap"), "{detail}");
    assert!(!detail.contains("sudo"), "{detail}");
    let Status::Ok(detail) =
        container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true))
    else {
        panic!("a complete set must read Ok");
    };
    assert!(detail.contains("--cap-drop ALL"), "{detail}");
    assert!(!detail.contains("setcap"), "{detail}");
    // An admin-covered set reads Ok here too, like the setcap row.
    let admin = (1u64 << crate::caps::CAP_SYS_ADMIN_BIT)
        | (1u64 << crate::caps::CAP_DAC_READ_SEARCH_BIT)
        | (1u64 << crate::caps::CAP_SYS_PTRACE_BIT);
    assert!(matches!(
        container_flags_status(Ok(admin), Some(true)),
        Status::Ok(_)
    ));
}
/// The container recipe names the file grants a host-owned mount
/// needs for `-o`: the live set alone cannot create or hand over
/// files there.
#[test]
fn container_recipe_names_the_file_grants_for_host_mounts() {
    let Status::Ok(detail) =
        container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true))
    else {
        panic!("a complete set must read Ok");
    };
    for grant in ["DAC_OVERRIDE", "CHOWN", "FOWNER"] {
        assert!(detail.contains(grant), "{detail}");
    }
    let Status::Warn(detail) = container_flags_status(Ok(0), Some(true)) else {
        panic!("empty capabilities must warn the flags");
    };
    for grant in ["DAC_OVERRIDE", "CHOWN", "FOWNER"] {
        assert!(detail.contains(grant), "{detail}");
    }
}
/// Container detection: the image environment wins, `/.dockerenv`
/// is the fallback for hand-rolled containers, anything else runs
/// the host path.
#[test]
fn container_detection_prefers_the_image_env_with_dockerenv_fallback() {
    assert!(in_container(Some("1"), false, false));
    assert!(in_container(Some("1"), true, false));
    assert!(in_container(None, true, false));
    assert!(!in_container(None, false, false));
    assert!(!in_container(Some("0"), false, false));
    assert!(!in_container(Some("yes"), false, false));
    assert!(!in_container(Some(""), false, false));
}
/// Podman containers carry `/run/.containerenv` instead of
/// `/.dockerenv`: either marker runs the container path.
#[test]
fn container_detection_honors_podmans_containerenv() {
    assert!(in_container(None, false, true));
    assert!(in_container(Some("0"), false, true));
    assert!(in_container(Some("1"), false, true));
    assert!(in_container(None, true, true));
    assert!(!in_container(None, false, false));
    assert!(!in_container(Some("0"), false, false));
}
/// The file-learning row follows the `CAP_SYS_ADMIN` bit: held it
/// reads Ok, otherwise not applicable with the reason — info,
/// never a warning. A read failure stays distinct like the
/// capabilities row's.
#[test]
fn file_learning_row_follows_the_admin_bit() {
    use crate::caps;
    assert!(matches!(
        file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true)),
        Status::Ok(_)
    ));
    assert_eq!(
        file_learning_status(Ok(caps::minimal_live_mask()), Some(true)),
        Status::NotApplicable("needs CAP_SYS_ADMIN".into())
    );
    assert_eq!(
        file_learning_status(Err("cannot read".into()), Some(true)),
        Status::NotApplicable("cannot read".into())
    );
}
/// The admin cover applies only in the initial user namespace: in
/// a proven child namespace an admin-covered set warns with the
/// uncovered live names (never "sufficient"), while a complete
/// set reads Ok without the sufficiency note. Unknown keeps the
/// initial-namespace behavior.
#[test]
fn admin_cover_applies_only_in_the_initial_user_namespace() {
    use crate::caps;
    let covered = (1u64 << caps::CAP_SYS_ADMIN_BIT)
        | (1u64 << caps::CAP_DAC_READ_SEARCH_BIT)
        | (1u64 << caps::CAP_SYS_PTRACE_BIT);
    let Status::Warn(detail) = capabilities_status(Ok(covered), Some(false)) else {
        panic!("a covered set in a child userns must warn, not read sufficient");
    };
    assert!(detail.contains("CAP_BPF"), "{detail}");
    assert!(!detail.contains("sufficient"), "{detail}");
    let Status::Ok(detail) = capabilities_status(Ok(u64::MAX), Some(false)) else {
        panic!("a complete set in a child userns must read Ok");
    };
    assert!(!detail.contains("sufficient"), "{detail}");
    // The recipe row agrees: no Ok via the cover in a child userns.
    let binary = "/usr/bin/p11scope";
    assert!(matches!(
        setcap_status(Ok(covered), binary, Some(false)),
        Status::Warn(_)
    ));
    // Unknown keeps the initial-namespace behavior.
    assert!(matches!(
        capabilities_status(Ok(covered), None),
        Status::Ok(_)
    ));
    assert!(matches!(
        setcap_status(Ok(covered), binary, None),
        Status::Ok(_)
    ));
}
/// In a proven child user namespace the container recipe row
/// names no flags: no container grant fixes capture there, so the
/// row stays out of the way with the true remedy — complete and
/// incomplete sets alike.
#[test]
fn container_recipe_defers_to_the_userns_cause_in_a_child_namespace() {
    for mask in [0, crate::caps::minimal_live_mask(), u64::MAX] {
        let Status::NotApplicable(detail) = container_flags_status(Ok(mask), Some(false)) else {
            panic!("mask {mask:#x} in a child userns must stay out of the way");
        };
        assert!(detail.contains("no container grant helps"), "{detail}");
        assert!(detail.contains(crate::userns::NEXT_STEP), "{detail}");
        assert!(!detail.contains("--cap-add"), "{detail}");
        assert!(!detail.contains("setcap"), "{detail}");
    }
    // A read failure still reports the failure, like the setcap row.
    assert_eq!(
        container_flags_status(Err("cannot read".into()), Some(false)),
        Status::Warn("cannot read".into())
    );
}
/// "Available" applies only in the initial user namespace: an
/// admin bit held in a proven child namespace reads not
/// applicable, never available. Unknown keeps the old behavior.
#[test]
fn file_learning_row_never_reads_available_in_a_child_user_namespace() {
    use crate::caps;
    assert_eq!(
        file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(false)),
        Status::NotApplicable("unavailable in a child user namespace".into())
    );
    assert_eq!(
        file_learning_status(Ok(caps::minimal_live_mask()), Some(false)),
        Status::NotApplicable("needs CAP_SYS_ADMIN".into())
    );
    assert!(matches!(
        file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), None),
        Status::Ok(_)
    ));
}
/// While the userns cause is proven the verdict belongs to it: a
/// sufficient set without admin stays silent about file learning
/// instead of appending grant-flavored advice.
#[test]
fn verdict_fragment_silent_while_the_userns_cause_is_proven() {
    let sufficient = vec![
        Check {
            name: "effective capabilities".into(),
            status: Status::Ok("CAP_BPF held".into()),
        },
        Check {
            name: "file learning".into(),
            status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()),
        },
    ];
    assert!(
        verdict_line(&sufficient).contains("file learning unavailable"),
        "the fragment fires without the userns cause"
    );
    let mut nested = sufficient;
    nested.push(Check {
        name: "user namespace".into(),
        status: Status::Fail(crate::userns::CAUSE_LINE.to_string()),
    });
    for line in [verdict_line(&nested), verdict_line_concise(&nested)] {
        assert!(!line.contains("file learning"), "{line}");
    }
}
/// While any minimal-live capability is missing, Next points at
/// the setcap recipe row instead of root; without that row,
/// today's guidance stands (whatever the runner's uid selects).
#[test]
fn next_step_points_at_the_setcap_row_when_caps_are_lacking() {
    let denied = Check {
        name: "BPF map create".into(),
        status: Status::Fail(
            "map error: failed to create map `DISCOVERY_STATE`: Operation not permitted (os error 1)"
                .into(),
        ),
    };
    let lacking = vec![
        denied.clone(),
        Check {
            name: MINIMAL_SETCAP_ROW.into(),
            status: Status::Warn(
                "missing CAP_BPF: sudo setcap 'cap_bpf=ep' /usr/bin/p11scope".into(),
            ),
        },
    ];
    let next = next_line(&lacking, false, None);
    assert!(next.contains("minimal setcap"), "{next}");
    let bare = next_line(&lacking[..1], false, None);
    assert!(!bare.contains("minimal setcap"), "{bare}");
}
#[test]
fn build_limit_rows_read_na_and_stay_exempt_in_extra_strict() {
    for (name, status) in [
        (
            "loader timing (initial_set)",
            Status::NotApplicable("not in this build".into()),
        ),
        (
            "loader timing (dlopen)",
            Status::NotApplicable("not in this build".into()),
        ),
        (
            "run initial-set capture",
            Status::NotApplicable("not in this build".into()),
        ),
        (
            "object-attribute capture",
            Status::NotApplicable("not in this build".into()),
        ),
        (
            JOURNAL_PAIR_ROW,
            Status::NotApplicable("not in this build".into()),
        ),
        // The legacy warning shapes stay exempt too.
        ("loader timing (dlopen)", Status::Warn("unproven".into())),
        ("run initial-set capture", Status::Warn("none".into())),
        (
            "object-attribute capture",
            Status::Warn(OBJECT_CAPTURE_P0.into()),
        ),
        (
            JOURNAL_PAIR_ROW,
            Status::Warn(JOURNAL_UNAVAILABLE_IN_BUILD.into()),
        ),
    ] {
        let check = Check {
            name: name.into(),
            status,
        };
        assert!(is_build_limit(&check), "{check:?}");
        assert!(
            extra_strict_violations(std::slice::from_ref(&check)).is_empty(),
            "{check:?}"
        );
    }
    // Any other value on those rows counts as usual.
    let future = Check {
        name: "run initial-set capture".into(),
        status: Status::Warn("degraded".into()),
    };
    assert!(!is_build_limit(&future));
    assert_eq!(
        extra_strict_violations(std::slice::from_ref(&future)).len(),
        1
    );
}
#[test]
fn denial_next_names_sudo_only_when_no_caps_are_lacking() {
    let denied = Check {
        name: "BPF map create".into(),
        status: Status::Fail("Operation not permitted".into()),
    };
    assert_eq!(
        next_step_for(&denied, false, false),
        "run as root: sudo p11scope doctor"
    );
    assert_eq!(
        next_step_for(&denied, true, false),
        "denial cause is unclassified; inspect the failed operation and launcher policy before changing privileges"
    );
    assert_eq!(
        next_step_for(&denied, false, true),
        "grant the minimal capability set (see 'minimal setcap') and retry"
    );
}
/// `doctor` reports the invoking snapshot `main` recorded before the
/// startup drop, not the dropped live set: with a snapshot set the
/// capability read returns it, and clearing restores live reads.
#[test]
fn doctor_cap_read_prefers_invoking_snapshot() {
    let _guard = crate::caps::snapshot_test_guard();
    crate::caps::clear_invoking_effective_for_test();
    crate::caps::set_invoking_effective(0xdeadbeef);
    assert_eq!(read_cap_eff(), Ok(0xdeadbeef));
    crate::caps::clear_invoking_effective_for_test();
    assert_ne!(read_cap_eff().ok(), Some(0xdeadbeef));
}
/// On an interactive stderr every phase announces exactly one short
/// `p11scope: doctor:` line, so the 10 s preflight shows movement.
#[test]
fn doctor_progress_announces_one_line_per_phase_on_a_terminal() {
    let progress = DoctorProgress::for_state(true, false);
    for (phase, label) in [
        (DoctorPhase::Host, "host checks"),
        (DoctorPhase::BpfSelfProbe, "BPF self-probe"),
        (
            DoctorPhase::UretprobeConfinement,
            "uretprobe confinement probe",
        ),
        (DoctorPhase::AttachPreflight, "attach preflight"),
        (DoctorPhase::InventoryPreflight, "inventory preflight"),
        (DoctorPhase::Target, "target checks"),
        (DoctorPhase::CounterModes, "counter modes"),
    ] {
        assert_eq!(
            progress.phase_line(phase),
            Some(format!("p11scope: doctor: {label}...")),
            "phase {phase:?} must announce",
        );
    }
}

/// A `setcap` line is offered only where it can help: not to a root
/// process started with fewer capabilities, not in a child user namespace.
#[test]
fn setcap_row_offers_setcap_only_where_it_helps() {
    use crate::caps::Rights;
    let user = Rights {
        effective: Some(0),
        init_user_ns: Some(true),
        euid_root: false,
        container: false,
    };
    let row = |rights| format!("{:?}", recipe_status(Ok(0), &rights, "/usr/bin/p11scope"));
    assert!(row(user).contains("sudo setcap"));
    for rights in [
        Rights {
            euid_root: true,
            ..user
        },
        Rights {
            init_user_ns: Some(false),
            ..user
        },
        Rights {
            container: true,
            ..user
        },
    ] {
        let row = row(rights);
        assert!(row.contains("missing CAP_BPF"), "{row}");
        assert!(!row.contains("setcap"), "{row}");
    }
}

/// In a child user namespace the sysctl row does not say what would be
/// allowed: the capture there refuses whatever is held.
#[test]
fn paranoid_row_promises_nothing_in_a_child_user_namespace() {
    for value in ["1", "4"] {
        let status = paranoid_in_child_user_ns(Ok(value.to_string()));
        assert!(matches!(status, Status::NotApplicable(_)), "{status:?}");
        let text = format!("{status:?}");
        assert!(text.contains(value) && !text.contains("suffice"), "{text}");
    }
}
