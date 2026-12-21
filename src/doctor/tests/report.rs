//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests (report).
use super::*;

/// Exit-1 derivation: a report-write failure (anything but a gone
/// reader) fails the command even though every lane passed — the
/// help line must name report writing beside lane verdicts.
#[test]
fn doctor_report_write_failure_fails_the_command() {
    struct FailingWriter;
    impl std::io::Write for FailingWriter {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected report-write failure"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let error = write_report(&mut FailingWriter, "Doctor: ok\n").unwrap_err();
    assert!(
        format!("{error:#}").contains("writing the doctor report to stdout"),
        "{error:#}"
    );
    assert!(
        format!("{error:#}").contains("injected report-write failure"),
        "{error:#}"
    );
}
/// The gone-reader twin: EPIPE keeps the verdict (HIGH-4), only a
/// real write failure fails.
#[test]
fn doctor_report_broken_pipe_keeps_the_verdict() {
    struct ClosedReader;
    impl std::io::Write for ClosedReader {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "reader went away",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    write_report(&mut ClosedReader, "Doctor: ok\n").expect("a closed reader keeps the verdict");
}
#[test]
fn correction1_failed_setup_never_invokes_active_seccomp_probe() {
    let mut active_calls = 0;
    let mut multi_calls = 0;
    let checks = bpf_checks_with_seccomp::<()>(
        Err(std::io::Error::from_raw_os_error(libc::EPERM).into()),
        |_| panic!("diagnostic after failed setup"),
        || {
            active_calls += 1;
            Check {
                name: "uretprobe vs seccomp".into(),
                status: Status::Ok("unexpected active probe".into()),
            }
        },
        || {
            multi_calls += 1;
            Check {
                name: "uprobe-multi attach (own libc)".into(),
                status: Status::Ok("unexpected active probe".into()),
            }
        },
    );
    assert_eq!(active_calls, 0);
    assert_eq!(multi_calls, 1);
    assert_eq!(verdict(&checks), 1);
    let seccomp = checks
        .iter()
        .find(|check| check.name == "uretprobe vs seccomp")
        .unwrap();
    assert!(matches!(seccomp.status, Status::NotApplicable(_)));
    assert!(status_detail(&seccomp.status).contains("shared capture setup refused"));
    let multi = checks.last().unwrap();
    assert_eq!(multi.name, "uprobe-multi attach (own libc)");
    assert!(matches!(multi.status, Status::Ok(_)));
}
#[test]
fn correction1_successful_setup_preserves_active_seccomp_result() {
    for diagnostic_ok in [true, false] {
        let mut active_calls = 0;
        let mut multi_calls = 0;
        let checks = bpf_checks_with_seccomp(
            Ok(()),
            |_| {
                if diagnostic_ok {
                    Ok(())
                } else {
                    Err("diagnostic failed".into())
                }
            },
            || {
                active_calls += 1;
                Check {
                    name: "uretprobe vs seccomp".into(),
                    status: Status::Warn("controlled hazard result".into()),
                }
            },
            || {
                multi_calls += 1;
                Check {
                    name: "uprobe-multi attach (own libc)".into(),
                    status: Status::Ok("controlled multi result".into()),
                }
            },
        );
        assert_eq!(active_calls, 1);
        assert_eq!(multi_calls, 1);
        let seccomp = checks
            .iter()
            .find(|check| check.name == "uretprobe vs seccomp")
            .unwrap();
        assert_eq!(
            seccomp.status,
            Status::Warn("controlled hazard result".into())
        );
        assert_eq!(
            checks.last().unwrap().status,
            Status::Ok("controlled multi result".into())
        );
        assert_eq!(verdict(&checks), i32::from(!diagnostic_ok));
    }
}
#[test]
fn required_multi_row_preserves_typed_refusals_and_limited_positive() {
    use crate::attach::{MultiCapableHost, MultiHostRefusal, MultiHostStage};
    let check = uprobe_multi_check(Ok(MultiCapableHost::for_test()));
    let Status::Ok(detail) = check.status else {
        panic!("positive fact must be reported")
    };
    assert!(detail.contains("self-link attached and detached"));
    assert!(detail.contains("delivery unmeasured"));
    for (stage, errno) in [
        (MultiHostStage::ProgramLoad, libc::EACCES),
        (MultiHostStage::SelfLink, libc::EPERM),
        (MultiHostStage::SelfLink, libc::EOPNOTSUPP),
        (MultiHostStage::SelfLink, libc::EINVAL),
    ] {
        let refusal = MultiHostRefusal::for_test(stage, Some(errno));
        let check = uprobe_multi_check(Err(refusal));
        assert_eq!(check.status, Status::Fail(refusal.to_string()));
        assert_eq!(verdict(&[check]), 1);
    }
}
#[test]
fn counter_footer_requires_host_before_helper_or_mode_preflights() {
    use crate::attach::{BpfLoopVerdict, MultiCapableHost, MultiHostRefusal, MultiHostStage};
    for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
        let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
        let line = counter_modes_for_host(
            Err(refusal),
            || panic!("helper probe after refused host"),
            |_| panic!("counter object load after refused host"),
        );
        assert_eq!(line, format!("counter modes: {refusal}\n"));
    }
    let line = counter_modes_for_host(
        Ok(MultiCapableHost::for_test()),
        || BpfLoopVerdict::Unavailable("helper control refused".into()),
        |_| panic!("mode preflight without its helper"),
    );
    assert!(line.contains("counter-mode-unavailable-on-kernel"));
    assert!(!line.contains("uprobe-multi-required"));
}
/// Twin of `doctor_runs_capture_loads_unless_the_kernel_itself_lacks_multi`:
/// a probe shape that proves the kernel itself lacks Multi (the
/// observed 6.1 scratch-link refusal, an explicit unsupported answer,
/// or a load refusal for the unknown attach type) skips every
/// capture-object load with the named token, keeps the same rows,
/// and never reads as ready.
#[test]
fn doctor_skips_capture_loads_on_known_premulti_shapes_and_stays_not_ready() {
    use crate::attach::{MultiHostRefusal, MultiHostStage};
    for (stage, errno, errno_name, cause) in [
        (
            MultiHostStage::SelfLink,
            Some(libc::EINVAL),
            Some("Invalid argument"),
            "unproven",
        ),
        (
            MultiHostStage::ProgramLoad,
            Some(libc::EINVAL),
            Some("Invalid argument"),
            "unproven",
        ),
        (
            MultiHostStage::ProgramLoad,
            Some(libc::EOPNOTSUPP),
            Some("Operation not supported"),
            "unavailable",
        ),
        (
            MultiHostStage::SelfLink,
            Some(libc::EOPNOTSUPP),
            Some("Operation not supported"),
            "unavailable",
        ),
    ] {
        let refusal = MultiHostRefusal::for_test(stage, errno);
        assert!(refusal.is_premulti_kernel(), "{refusal}");
        assert!(!capture_loads_assessed(Err(refusal)), "{refusal}");
        let multi_detail = expected_multi_detail(stage, errno_name, cause);
        let bpf = premulti_bpf_checks(Err(refusal));
        let healthy = bpf_checks_with_seccomp(
            Ok(()),
            |_| Ok(()),
            || not_applicable("uretprobe vs seccomp", "controlled"),
            || uprobe_multi_check(Err(refusal)),
        );
        let names = |rows: &[Check]| rows.iter().map(|c| c.name.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(&bpf),
            names(&healthy),
            "same rows as the loading path"
        );
        let preflight = premulti_preflight_checks(
            true,
            journal_pair_check(crate::attach::JournalPairPreflight::Available),
        );
        assert_eq!(
            names(&preflight),
            [
                "host program preflight",
                INVENTORY_PREFLIGHT_ROW,
                JOURNAL_PAIR_ROW,
                "lifecycle preflight",
                "scope preflight",
            ]
        );
        for check in bpf.iter().chain(&preflight) {
            match check.name.as_str() {
                UPROBE_MULTI_ROW => {
                    assert_eq!(check.status, Status::Fail(multi_detail.clone()));
                }
                JOURNAL_PAIR_ROW => {
                    assert_eq!(check.status, Status::Ok("available".into()));
                }
                _ => {
                    let Status::NotApplicable(detail) = &check.status else {
                        panic!("{} must be skipped: {:?}", check.name, check.status)
                    };
                    assert!(
                        detail.contains("loads capture programs, which need uprobe-multi"),
                        "{detail}"
                    );
                    assert!(!detail.contains("uprobe-multi-required"), "{detail}");
                }
            }
        }
        let unscoped = premulti_preflight_checks(
            false,
            journal_pair_check(crate::attach::JournalPairPreflight::Available),
        );
        assert_eq!(
            unscoped.last().unwrap().status,
            Status::NotApplicable("no requested scope".into())
        );
        let mut checks = vec![Check {
            name: "kernel release".into(),
            status: Status::Ok("6.1.188".into()),
        }];
        checks.extend(bpf);
        checks.extend(preflight);
        assert_eq!(verdict(&checks), 1, "{refusal}");
        assert_eq!(capability_tier(&checks).tier, CapabilityTier::T0);
        // The typed render names a Multi host, in both modes; the
        // untyped render of the same rows must not invent that claim
        // from the row text alone.
        let text = render_with_host(&checks, Err(refusal));
        assert_eq!(
            text.lines().next(),
            Some("Doctor: requested lane unavailable."),
            "{text}"
        );
        assert!(
            verdict_line(&checks).contains("capture unavailable"),
            "{text}"
        );
        let next = text
            .lines()
            .find(|line| line.starts_with("Next: "))
            .unwrap();
        assert_eq!(next, format!("Next: {PREMULTI_KERNEL_NEXT}."), "{text}");
        let strict = render_extra_strict_with_host(&checks, Some(Err(refusal)));
        let next = strict
            .lines()
            .find(|line| line.starts_with("Next: "))
            .unwrap();
        assert_eq!(next, format!("Next: {PREMULTI_KERNEL_NEXT}."), "{strict}");
        let untyped = render(&checks);
        assert!(
            !untyped.contains("Linux 6.6"),
            "untyped render must not claim a kernel age: {untyped}"
        );
    }
}
/// Twin of the skip test: permission, resource and ENOSYS probe states
/// (at any stage) run the capture-object loads as before, and the Next
/// step for the Multi row never claims a newer kernel.
#[test]
fn doctor_runs_capture_loads_unless_the_kernel_itself_lacks_multi() {
    use crate::attach::{MultiCapableHost, MultiHostRefusal, MultiHostStage};
    assert!(capture_loads_assessed(Ok(MultiCapableHost::for_test())));
    for (stage, errno, errno_name, cause, next) in [
        (
            MultiHostStage::ProgramLoad,
            Some(libc::EACCES),
            Some("Permission denied"),
            "unproven",
            GENERIC_MULTI_NEXT,
        ),
        (
            MultiHostStage::Anchor,
            Some(libc::EPERM),
            Some("Operation not permitted"),
            "unproven",
            RUN_AS_ROOT_NEXT,
        ),
        (
            MultiHostStage::Anchor,
            Some(libc::EACCES),
            Some("Permission denied"),
            "unproven",
            GENERIC_MULTI_NEXT,
        ),
        (
            MultiHostStage::ProgramLoad,
            Some(libc::EPERM),
            Some("Operation not permitted"),
            "denied",
            RUN_AS_ROOT_NEXT,
        ),
        (
            MultiHostStage::SelfLink,
            Some(libc::EPERM),
            Some("Operation not permitted"),
            "denied",
            RUN_AS_ROOT_NEXT,
        ),
        (
            MultiHostStage::SelfLink,
            Some(libc::EACCES),
            Some("Permission denied"),
            "denied",
            GENERIC_MULTI_NEXT,
        ),
        (
            MultiHostStage::SelfLink,
            Some(libc::EMFILE),
            Some("Too many open files"),
            "unproven",
            GENERIC_MULTI_NEXT,
        ),
        (
            MultiHostStage::ProgramLoad,
            Some(libc::ENOMEM),
            Some("Cannot allocate memory"),
            "unproven",
            GENERIC_MULTI_NEXT,
        ),
        (
            MultiHostStage::ProgramLoad,
            Some(libc::ENOSYS),
            Some("Function not implemented"),
            "unavailable",
            "use a host with the required BPF/uprobe support; check the failed feature below",
        ),
        (
            MultiHostStage::SelfLink,
            Some(libc::ENOSYS),
            Some("Function not implemented"),
            "unavailable",
            "use a host with the required BPF/uprobe support; check the failed feature below",
        ),
        (
            MultiHostStage::Anchor,
            None,
            None,
            "unproven",
            GENERIC_MULTI_NEXT,
        ),
    ] {
        let refusal = MultiHostRefusal::for_test(stage, errno);
        assert!(!refusal.is_premulti_kernel(), "{refusal}");
        assert!(capture_loads_assessed(Err(refusal)), "{refusal}");
        let multi = uprobe_multi_check(Err(refusal));
        assert_eq!(multi.name, UPROBE_MULTI_ROW);
        assert_eq!(
            multi.status,
            Status::Fail(expected_multi_detail(stage, errno_name, cause)),
            "{refusal}"
        );
        // Privilege is explicit, never read from the test runner's
        // own uid: the same assertions hold as root and as a user.
        assert_eq!(
            next_step_with_host(&multi, Some(Err(refusal)), false, false),
            next,
            "{refusal}"
        );
        let privileged_next = if next == RUN_AS_ROOT_NEXT {
            UNCLASSIFIED_DENIAL_NEXT
        } else {
            next
        };
        assert_eq!(
            next_step_with_host(&multi, Some(Err(refusal)), true, false),
            privileged_next,
            "{refusal}"
        );
        assert!(
            !next_step_for(&multi, process_is_privileged(), false).contains("Linux 6.6"),
            "untyped Next must not claim a kernel age: {refusal}"
        );
    }
}
#[test]
fn multi_host_refusal_gates_live_tier_and_exit_without_a_version_gate() {
    let mut checks = vec![
        Check {
            name: "kernel release".into(),
            status: Status::Warn("5.14 with a working backport".into()),
        },
        Check {
            name: "BPF map create".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: UPROBE_ATTACH_SELF_ROW.into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "host program preflight".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "target readability".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "lifecycle preflight".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "scope preflight".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "uprobe-multi attach (own libc)".into(),
            status: Status::Ok("self-link only".into()),
        },
    ];
    assert_eq!(capability_tier(&checks).tier, CapabilityTier::T4);
    assert_eq!(verdict(&checks), 0);
    for reason in [
        "unavailable",
        "permission or policy denied",
        "unproven probe",
    ] {
        checks.last_mut().unwrap().status =
            Status::Fail(format!("uprobe-multi-required: {reason}"));
        assert_eq!(verdict(&checks), 1, "{reason}");
        assert_eq!(
            capability_tier(&checks).tier,
            CapabilityTier::T0,
            "{reason}"
        );
        assert!(verdict_line(&checks).contains("capture unavailable"));
    }
}
#[test]
fn correction1_wrapped_ordinary_errors_preserve_named_stage_and_errno() {
    for (stage, outer, errno, expected) in [
        (
            "freezing THREAD_OWNER",
            "preparing required image identity and thread ownership",
            libc::EPERM,
            "Operation not permitted",
        ),
        (
            "loading required vmlinux BTF for typed task_newtask",
            "capture setup",
            libc::ENOENT,
            "No such file or directory",
        ),
    ] {
        let error = anyhow::Error::from(std::io::Error::from_raw_os_error(errno))
            .context(stage)
            .context(outer);
        let checks = bpf_checks_with::<()>(Err(error), |_| panic!("diagnostic after failure"));
        let detail = status_detail(&checks[0].status);
        assert!(detail.contains(stage), "{detail}");
        assert!(detail.contains(outer), "{detail}");
        assert!(detail.contains(expected), "{detail}");
        assert_eq!(verdict(&checks), 1);
    }
}
#[test]
fn correction1_wrapped_verifier_errors_preserve_program_and_bound_output() {
    let error = anyhow::Error::new(ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::EPERM),
        verifier_log: aya_obj::VerifierLog::new(format!("denied\u{1b}[2J{}", "é".repeat(4096))),
    })
    .context("loading required typed task_newtask")
    .context("capture\npreflight");
    let checks = bpf_checks_with::<()>(Err(error), |_| panic!("diagnostic after verifier failure"));
    let detail = status_detail(&checks[0].status);
    assert!(
        detail.contains("loading required typed task_newtask"),
        "{detail}"
    );
    assert!(detail.contains(r"capture\npreflight"), "{detail}");
    assert!(detail.contains(r"verifier: denied\u{1b}[2J"));
    assert!(!detail.contains('\u{1b}') && !detail.contains('\n'));
    assert!(detail.len() <= 512 + 2 + 4096);
    assert!(detail.contains(" [middle omitted] "));
    assert!(detail.ends_with('é'));
    assert!(!detail.contains('\u{fffd}'));
    assert_eq!(verdict(&checks), 1);
}
#[test]
fn correction1_long_context_is_utf8_safe_escaped_and_bounded() {
    let error = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EPERM))
        .context(format!("loading\n{}", "é".repeat(4096)));
    let detail = format_preflight_error(error.as_ref());
    assert!(detail.starts_with(r"loading\n"));
    assert!(detail.len() <= 512 + 2 + 512);
    assert!(detail.contains("Operation not permitted"));
    assert!(!detail.contains('\u{fffd}') && !detail.contains('\n'));
}
#[test]
fn loader_missing_capability_stays_distinct_and_skips_diagnostic_attachment() {
    let checks = bpf_checks_with::<()>(
        Err(std::io::Error::from_raw_os_error(libc::EPERM).into()),
        |_| panic!("diagnostic link attempted after failed setup"),
    );
    assert!(matches!(checks[0].status, Status::Fail(_)));
    assert_eq!(verdict(&checks), 1);
    assert!(status_detail(&checks[0].status).contains("Operation not permitted"));
    assert!(!status_detail(&checks[0].status).contains("development build"));
}
#[test]
fn loader_success_and_diagnostic_failure_are_reported_from_shared_setup() {
    let mut called = false;
    let checks = bpf_checks_with(Ok(7), |state| {
        assert_eq!(*state, 7);
        called = true;
        Err("diagnostic detach failure".into())
    });
    assert!(called);
    assert!(matches!(checks[0].status, Status::Ok(_)));
    assert_eq!(
        checks[1].status,
        Status::Fail("diagnostic detach failure".into())
    );
    assert_eq!(verdict(&checks), 1);
    let checks = bpf_checks_with(Ok(()), |_| Ok(()));
    assert!(
        checks
            .iter()
            .all(|check| matches!(check.status, Status::Ok(_)))
    );
    assert_eq!(verdict(&checks), 0);
}
/// F-09: the tier classifier must read the row `bpf_checks_with`
/// actually emits. The producer said `(own libc)` while the
/// classifier looked up `(self)`, so every real run with a working
/// attach classified T0 offline while unit tests with hand-built
/// `(self)` rows passed. This feeds the real rows into the real
/// classifier — and pins the user-facing row name literally, so a
/// shared constant cannot drift both ends together.
#[test]
fn tier_classification_reads_the_row_bpf_checks_actually_emits() {
    let mut checks = bpf_checks_with(Ok(()), |_| Ok(()));
    assert_eq!(checks[1].name, "uprobe attach (self)");
    checks.push(Check {
        name: "host program preflight".into(),
        status: Status::Ok("available".into()),
    });
    checks.push(Check {
        name: "uprobe-multi attach (own libc)".into(),
        status: Status::Ok("self-link proven".into()),
    });
    // Host attach works, target unassessed: T1, not T0 offline.
    assert_eq!(capability_tier(&checks).tier, CapabilityTier::T1);

    // The other direction: a failed diagnostic still classifies T0.
    let mut failed = bpf_checks_with(Ok(()), |_| Err("EACCES".into()));
    failed.push(Check {
        name: "host program preflight".into(),
        status: Status::Ok("available".into()),
    });
    assert_eq!(capability_tier(&failed).tier, CapabilityTier::T0);
}
#[test]
fn render_pads_names_and_shows_every_status_kind() {
    let checks = vec![
        Check {
            name: "kernel release".into(),
            status: Status::Ok("7.0.0 (floor 5.15)".into()),
        },
        Check {
            name: "kernel.perf_event_paranoid".into(),
            status: Status::Warn("4 - uprobes need CAP_SYS_ADMIN".into()),
        },
        Check {
            name: "uprobe attach".into(),
            status: Status::Fail("EACCES".into()),
        },
        Check {
            name: "/proc/<pid>/mem".into(),
            status: Status::NotApplicable("no --pid".into()),
        },
    ];
    let out = render(&checks);
    assert!(out.contains("kernel release"), "{out}");
    assert!(out.contains("ok"), "{out}");
    assert!(out.contains("warn"), "{out}");
    assert!(out.contains("FAIL"), "{out}");
    assert!(out.contains("n/a"), "{out}");
    // Verdict line is always last and always present.
    assert!(out.lines().last().unwrap().starts_with("verdict:"), "{out}");
}
#[test]
fn static_maps_without_libc_yield_no_anchor_while_dynamic_maps_do() {
    let dynamic = "7f0000000000-7f0000001000 r-xp 00000000 00:20 11 /lib64/libc.so.6\n\
                   7f0000001000-7f0000002000 r--p 00001000 00:20 11 /lib64/libc.so.6\n";
    assert_eq!(
        libc_path_in_maps(dynamic.as_bytes()),
        Some(PathBuf::from("/lib64/libc.so.6"))
    );
    // A statically linked observer maps no libc at all — that selects the
    // own-text fallback, never a failure.
    let static_maps = "555555554000-555555555000 r-xp 00000000 00:20 12 /usr/bin/tool\n\
                       7ffffffff000-7ffffffff010 r--p 00000000 00:00 0 [vdso]\n";
    assert_eq!(libc_path_in_maps(static_maps.as_bytes()), None);
    // A non-executable libc mapping alone is not an anchor either.
    let no_x = "7f0000001000-7f0000002000 r--p 00001000 00:20 11 /lib64/libc.so.6\n";
    assert_eq!(libc_path_in_maps(no_x.as_bytes()), None);
}
#[test]
fn static_anchor_uses_the_self_exe_link_not_the_install_path() {
    // The shipped static binary may be installed execute-only (751/711):
    // opening its resolved install path then fails EACCES without
    // CAP_DAC_READ_SEARCH — and /proc/self/exe opens no better, since
    // the kernel checks the underlying file. The static anchor must
    // derive its offset from its own mappings and attach through the
    // magic link, opening no install path at all. Live miss-DAC cells
    // cover the real EACCES; the body pin below keeps the open out of
    // CI-green code.
    let maps = std::fs::read("/proc/self/maps").expect("own maps");
    let address = self_probe_anchor as *const () as usize as u64;
    let anchor = static_probe_anchor(&maps, address);
    assert!(
        anchor.is_ok(),
        "static anchor must resolve through the self-exe link: {anchor:?}"
    );
    let anchor = anchor.unwrap();
    assert_eq!(anchor.0, PathBuf::from("/proc/self/exe"));
    let entries = p11scope_manifest::maps::parse_maps(&maps).expect("parse own maps");
    let expected = entries
        .into_iter()
        .find_map(|entry| {
            (entry.permissions[2] == b'x' && (entry.start..entry.end).contains(&address))
                .then(|| entry.file_offset + (address - entry.start))
        })
        .expect("own text mapping");
    assert_ne!(expected, 0, "offset pin would be vacuous");
    assert_eq!(anchor.1, expected);
}
#[test]
fn static_anchor_body_opens_no_install_path() {
    fn body<'a>(source: &'a str, signature: &str) -> &'a str {
        source
            .split_once(signature)
            .unwrap()
            .1
            .split_once("\n}")
            .unwrap()
            .0
    }
    // The EACCES guard the unit suite can still give: the helper takes
    // its offset from the passed mappings, so any install-path open in
    // its body is the execute-only regression back again.
    fn contract(text: &str) -> bool {
        !text.contains("File::open")
            && !text.contains("read_link")
            && !text.contains("std::fs::open")
    }
    let source = crate::test_support::split_sources::read("src/doctor.rs");
    let text = body(source, "fn static_probe_anchor(maps: &[u8], address: u64)");
    assert!(contract(text), "static anchor must open no path: {text}");
    // The pin is non-vacuous: the pre-fix open fails it.
    let mutant = format!(
        "{text}\n    let exe = std::fs::read_link(\"/proc/self/exe\")?;\n    let _ = std::fs::File::open(&exe)?;\n"
    );
    assert!(
        !contract(&mutant),
        "pin must catch an open-reintroducing mutant"
    );
}
#[test]
fn static_anchor_offset_comes_from_the_containing_executable_mapping() {
    // One executable mapping at a known range/offset, a non-executable
    // decoy, and a second executable mapping not containing the address.
    let fixture = "00400000-00401000 r--p 00000000 00:20 12 /usr/bin/tool\n\
                   00401000-00402000 r-xp 00001000 00:20 12 /usr/bin/tool\n\
                   7f0000000000-7f0000001000 r-xp 00000000 00:20 11 /lib64/libc.so.6\n";
    let address = 0x0040_1234;
    let anchor = static_probe_anchor(fixture.as_bytes(), address).expect("containing mapping");
    assert_eq!(anchor.0, PathBuf::from("/proc/self/exe"));
    assert_eq!(anchor.1, 0x1000 + 0x234);
    // No containing executable mapping: the failure twin.
    let error = static_probe_anchor(fixture.as_bytes(), 0x0060_0000).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("no executable mapping contains the self-probe anchor"),
        "{error:?}"
    );
    // The non-executable decoy alone cannot anchor either.
    let no_x = "00400000-00401000 r--p 00000000 00:20 12 /usr/bin/tool\n";
    assert!(static_probe_anchor(no_x.as_bytes(), 0x0040_0500).is_err());
}
#[test]
fn a_failed_capture_probe_is_a_nonzero_exit_but_warnings_are_not() {
    let ok = vec![Check {
        name: "uprobe attach".into(),
        status: Status::Ok("attached and detached".into()),
    }];
    assert_eq!(verdict(&ok), 0);
    let warn = vec![Check {
        name: "kernel.yama.ptrace_scope".into(),
        status: Status::Warn("1".into()),
    }];
    assert_eq!(verdict(&warn), 0, "a warning is not an unavailable lane");
    let fail = vec![Check {
        name: "BPF map create".into(),
        status: Status::Fail("EPERM".into()),
    }];
    assert_eq!(verdict(&fail), 1);

    let target = vec![Check {
        name: "target readability".into(),
        status: Status::Fail("provider identity unavailable".into()),
    }];
    assert_eq!(verdict(&target), 1);
    assert_eq!(
        verdict_line(&target),
        "verdict: capture available; target unavailable (provider identity unavailable)"
    );
}
#[test]
fn a_backported_kernel_below_the_floor_is_not_forced_offline() {
    // A synthetic working Multi backport qualifies independently of its
    // low release label; this is not a claim about a stock old kernel.
    let row = |name: &str, status: Status| Check {
        name: name.to_string(),
        status,
    };
    let checks = vec![
        row(
            "kernel release",
            Status::Ok("5.14.0 with a working Multi backport; informational".into()),
        ),
        row("BPF map create", Status::Ok("created".into())),
        row(
            "uprobe attach (self)",
            Status::Ok("attached and detached".into()),
        ),
        row("host program preflight", Status::Ok("available".into())),
        row(
            "uprobe-multi attach (own libc)",
            Status::Ok("self-link proven".into()),
        ),
        row("lifecycle preflight", Status::Ok("available".into())),
        row("scope preflight", Status::NotApplicable("no scope".into())),
    ];
    assert_ne!(
        capability_tier(&checks).tier,
        CapabilityTier::T0,
        "a warning about the version string must not override three probes that succeeded"
    );

    // The other direction: a kernel that actually cannot attach is still
    // T0, so this is not "stop checking".
    let mut broken = checks;
    broken[2].status = Status::Fail("unknown func bpf_get_attach_cookie#174".into());
    assert_eq!(capability_tier(&broken).tier, CapabilityTier::T0);
}
#[test]
fn capability_tier_is_monotonic_without_lease_authority() {
    let expected =
        |host_attach: bool, target_readable: Option<bool>, lifecycle: bool, scope: bool| {
            if !host_attach {
                CapabilityTier::T0
            } else if target_readable != Some(true) {
                CapabilityTier::T1
            } else if !lifecycle {
                CapabilityTier::T2
            } else if !scope {
                CapabilityTier::T3
            } else {
                CapabilityTier::T4
            }
        };
    for host_attach in [false, true] {
        for target_readable in [None, Some(false), Some(true)] {
            for lifecycle in [false, true] {
                for scope in [false, true] {
                    // Deliberately exhaustive: classifier authority is only
                    // H/R/L/S, with no lease, trust, uid, or root predicate.
                    let input = CapabilityTierInput {
                        host_attach,
                        target_readable,
                        lifecycle,
                        scope,
                    };
                    let result = classify_capability_tier(input);
                    assert_eq!(
                        result.tier,
                        expected(host_attach, target_readable, lifecycle, scope),
                        "{input:?}"
                    );
                    assert_eq!(result.target_assessed, target_readable.is_some());
                }
            }
        }
    }

    let mask = (1u64 << 2) | (1u64 << 19) | (1u64 << 39);
    assert_eq!(
        decode_caps(mask),
        vec!["CAP_BPF", "CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE"]
    );
    assert!(CAP_BITS.contains(&(2, "CAP_DAC_READ_SEARCH")));
    assert!(!CAP_BITS.iter().any(|(_, name)| *name == "CAP_SYS_RESOURCE"));
    assert!(decode_caps(0).is_empty());
    // A bit outside the named set must not appear.
    assert!(decode_caps(1u64 << 12).is_empty());

    for (tier, label) in [
        (CapabilityTier::T0, "T0 offline"),
        (CapabilityTier::T1, "T1 host attach"),
        (CapabilityTier::T2, "T2 target readable"),
        (CapabilityTier::T3, "T3 lifecycle"),
        (CapabilityTier::T4, "T4 current full"),
    ] {
        for (target_assessed, assessment) in [(false, "unassessed"), (true, "assessed")] {
            assert_eq!(
                capability_tier_line(CapabilityTierResult {
                    tier,
                    target_assessed,
                }),
                format!("capability tier: {label} (target {assessment})")
            );
        }
    }

    let mut operational = vec![
        Check {
            name: "uprobe-multi attach (own libc)".into(),
            status: Status::Ok("self-link proven".into()),
        },
        Check {
            name: "kernel release".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "BPF map create".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "uprobe attach (self)".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "host program preflight".into(),
            status: Status::Ok("available".into()),
        },
        Check {
            name: "target readability".into(),
            status: Status::Ok(String::new()),
        },
        Check {
            name: "lifecycle preflight".into(),
            status: Status::Ok("available".into()),
        },
        Check {
            name: "scope preflight".into(),
            status: Status::Warn("unavailable".into()),
        },
    ];
    assert_eq!(capability_tier(&operational).tier, CapabilityTier::T3);
    assert_eq!(
        render(&operational)
            .lines()
            .find(|line| line.starts_with("capability tier:")),
        Some("capability tier: T3 lifecycle (target assessed)")
    );
    operational.last_mut().unwrap().status = Status::Ok("available".into());
    assert_eq!(capability_tier(&operational).tier, CapabilityTier::T4);
    assert_eq!(
        render(&operational)
            .lines()
            .find(|line| line.starts_with("capability tier:")),
        Some("capability tier: T4 current full (target assessed)")
    );
}
