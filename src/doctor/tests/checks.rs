//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Tests (checks).
use super::*;

#[test]
fn host_lifecycle_survives_requested_scope_failure() {
    let checks = vec![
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
    assert_eq!(capability_tier(&checks).tier, CapabilityTier::T3);
}
#[test]
fn eperm_origin_requires_independent_evidence() {
    let evidence =
        |seccomp_mode, controlled_seccomp_denial, missing_required_capability| EpermEvidence {
            errno: Some(libc::EPERM),
            seccomp_mode,
            controlled_seccomp_denial,
            missing_required_capability,
        };
    assert_eq!(
        classify_eperm_origin(evidence(None, false, false)),
        EpermOrigin::Unknown
    );
    assert_eq!(
        classify_eperm_origin(evidence(Some(2), false, false)),
        EpermOrigin::Unknown,
        "seccomp mode alone is diagnostic context, not causal proof"
    );
    assert_eq!(
        classify_eperm_origin(evidence(Some(2), true, false)),
        EpermOrigin::Seccomp
    );
    assert_eq!(
        classify_eperm_origin(evidence(None, false, true)),
        EpermOrigin::Capability
    );
    assert_eq!(
        classify_eperm_origin(evidence(Some(2), true, true)),
        EpermOrigin::Unknown,
        "conflicting independent facts must not guess a cause"
    );

    let denied = std::io::Error::from_raw_os_error(libc::EPERM);
    let rendered = |mode, controlled, capability| {
        format_operation_error_with(&denied, mode, controlled, capability)
    };
    assert!(!rendered(None, false, false).contains("origin:"));
    assert!(
        !rendered(Some(2), false, false).contains("origin:"),
        "seccomp mode alone must not reach the production label"
    );
    assert!(rendered(None, false, true).contains("missing required capability"));
    assert!(
        !format_operation_error(&denied).contains("origin:"),
        "production callers must not infer an EPERM origin from CapEff"
    );
    assert!(rendered(Some(2), true, false).contains("controlled seccomp denial"));
    let non_eperm = format_operation_error_with(
        &std::io::Error::from_raw_os_error(libc::EIO),
        Some(2),
        true,
        false,
    );
    assert!(non_eperm.contains("Input/output error"), "{non_eperm}");
    assert!(
        !non_eperm.contains("origin:"),
        "non-EPERM errors remain useful without a causal label"
    );
}
#[test]
fn verifier_diagnostics_are_bounded() {
    let only_verifier_text: fn(&str) -> String = bounded_verifier_diagnostic;
    assert_eq!(
        only_verifier_text(""),
        "verifier rejected the embedded program"
    );
    let escaped = only_verifier_text("verifier\u{1b}[2J\rdenied");
    assert_eq!(escaped, r"verifier: verifier\u{1b}[2J\rdenied");

    let diagnostic = bounded_verifier_diagnostic(&"é".repeat(4096));
    assert!(diagnostic.len() <= 4096);
    assert!(diagnostic.contains(" [middle omitted] "), "{diagnostic:?}");
    assert!(diagnostic.ends_with('é'), "{diagnostic:?}");
    assert!(std::str::from_utf8(diagnostic.as_bytes()).is_ok());
    assert!(!diagnostic.contains('\u{fffd}'), "a UTF-8 scalar was split");
}
#[test]
fn verifier_diagnostics_retain_escaped_terminal_reason_after_long_middle() {
    let verifier_log = format!(
        "program start\u{1b}[2J{}terminal\rreason: invalid é",
        "é".repeat(4096)
    );

    let diagnostic = bounded_verifier_diagnostic(&verifier_log);

    assert!(diagnostic.len() <= 4096, "{diagnostic:?}");
    assert!(
        diagnostic.starts_with(r"verifier: program start\u{1b}[2J"),
        "escaped verifier-log beginning was not retained"
    );
    assert!(
        diagnostic.contains(" [middle omitted] "),
        "middle-omission marker missing"
    );
    assert!(
        diagnostic.ends_with(r"terminal\rreason: invalid é"),
        "terminal verifier reason was not retained"
    );
    assert!(!diagnostic.contains('\u{1b}') && !diagnostic.contains('\r'));
    assert!(!diagnostic.contains('\u{fffd}'));
}
/// The doctor names the build's object-capture scope: enabled in
/// FULL builds, a by-design `n/a` build limit in P0 (stub) builds
/// that extra-strict qualification excuses (no host can clear it).
/// OD33/R-50: v0.5.0 reads attributes but reports key operations
/// only from 0.6.0, so the OK detail says so.
#[test]
fn object_capture_check_matches_build() {
    let check = object_capture_check();
    assert_eq!(check.name, "object-attribute capture");
    // The session reports the bytes it was set up with; the row must
    // agree with those same bytes.
    let available = !crate::attach::embedded_object_is_stubbed();
    match available {
        true => assert_eq!(
            check.status,
            Status::Ok("enabled (read only; key operations are reported from 0.6.0)".into()),
            "{check:?}"
        ),
        false => {
            assert_eq!(
                check.status,
                Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into()),
                "{check:?}"
            );
            assert!(is_build_limit(&check), "{check:?}");
            let checks = vec![check];
            assert!(extra_strict_violations(&checks).is_empty());
        }
    }
}
/// A planted flavor mismatch fails the object-capture row with the
/// same reason capture setup refuses with, and extra-strict counts
/// it. Fails while the row derives the flavor from the feature.
#[test]
fn object_capture_check_fails_on_flavor_mismatch() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let check = object_capture_check();
    assert_eq!(check.name, "object-attribute capture");
    let Status::Fail(detail) = &check.status else {
        panic!(
            "mismatched flavor must Fail the row, got {:?}",
            check.status
        );
    };
    assert!(detail.contains("stale or mismatched"), "{detail}");
    assert!(detail.contains("FULL"), "{detail}");
    assert!(detail.contains("P0"), "{detail}");
    assert!(!extra_strict_violations(&[check]).is_empty());
}
/// Twin of the stub-direction row test: a planted unsafe-decoder
/// disagreement fails the object-capture row with the same reason
/// capture setup refuses with, naming the unsafe feature. Fails while
/// the row derives the flavor from the feature, or maps only the
/// stub direction to `Fail`.
#[test]
fn object_capture_check_fails_on_unsafe_flavor_mismatch() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: cfg!(feature = "stub-object-attributes"),
        unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let check = object_capture_check();
    assert_eq!(check.name, "object-attribute capture");
    let Status::Fail(detail) = &check.status else {
        panic!(
            "mismatched unsafe decoders must Fail the row, got {:?}",
            check.status
        );
    };
    assert!(detail.contains("stale or mismatched"), "{detail}");
    assert!(detail.contains("unsafe-unvalidated-metadata"), "{detail}");
    assert!(!extra_strict_violations(&[check]).is_empty());
}
/// A flavor mismatch exits nonzero through the object-attribute capture
/// row itself: the row's `Fail` gates the verdict without needing a
/// preflight row beside it. Fails while the row is not a capture row.
#[test]
fn object_capture_mismatch_alone_exits_nonzero() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    {
        let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
        let check = object_capture_check();
        assert!(matches!(check.status, Status::Fail(_)), "{check:?}");
        assert_eq!(verdict(&[check]), 1);
    }
    let check = object_capture_check();
    assert!(
        matches!(
            check.status,
            Status::Ok(_) | Status::Warn(_) | Status::NotApplicable(_)
        ),
        "{check:?}"
    );
    assert_eq!(verdict(&[check]), 0);
}
/// The uretprobe row fails (not warns) on a flavor mismatch with the
/// plain gate message: the build is broken, so the kernel was never
/// assessed. Fails while the mismatch classifies as an unknown kernel.
#[test]
fn uretprobe_row_fails_on_flavor_mismatch() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let check = uretprobe_seccomp_check();
    assert_eq!(check.name, "uretprobe vs seccomp");
    let Status::Fail(detail) = &check.status else {
        panic!(
            "a flavor mismatch must Fail the row, got {:?}",
            check.status
        );
    };
    assert!(detail.contains("stale or mismatched"), "{detail}");
}
/// A budget refusal names its cause: E2BIG through preflight formats
/// as a verifier-budget refusal with the bounded log excerpt.
#[test]
fn preflight_budget_refusal_names_cause() {
    let error = ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
        verifier_log: aya_obj::VerifierLog::new("BPF program is too large".to_string()),
    };
    let wrapped = anyhow::Error::new(error).context("loading p11_entry");
    let rendered = format_preflight_error(wrapped.as_ref());
    assert!(rendered.contains("verifier budget refused"), "{rendered}");
    assert!(rendered.contains("E2BIG"), "{rendered}");
    assert!(rendered.contains("BPF program is too large"), "{rendered}");
}
/// Log-exhaustion twin at the doctor seam: an ENOSPC budget refusal
/// routes to the budget row and names ENOSPC, never E2BIG.
#[test]
fn preflight_budget_refusal_names_log_exhaustion() {
    let error = ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::ENOSPC),
        verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
    };
    let wrapped = anyhow::Error::new(error).context("loading p11_entry");
    let rendered = format_preflight_error(wrapped.as_ref());
    assert!(
        rendered.contains(
            "verifier log filled during a very long check (ENOSPC); usually the complexity limit"
        ),
        "{rendered}"
    );
    assert!(!rendered.contains("verifier budget refused"), "{rendered}");
    assert!(rendered.contains("ENOSPC"), "{rendered}");
    assert!(!rendered.contains("(E2BIG)"), "{rendered}");
    assert!(rendered.contains("truncated verifier dump"), "{rendered}");
}
#[test]
fn wrapped_program_load_error_keeps_named_context_and_bounded_verifier_log() {
    let error = ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::EPERM),
        verifier_log: aya_obj::VerifierLog::new("denied\u{1b}[2J".to_string()),
    };
    let wrapped = anyhow::Error::new(error).context("loading required typed task_newtask");
    let rendered = format_preflight_error(wrapped.as_ref());
    assert_eq!(
        rendered,
        r"loading required typed task_newtask: BPF_PROG_LOAD failed with EPERM (os error 1); verifier: denied\u{1b}[2J"
    );
    assert!(!rendered.contains("Operation not permitted"));

    let long = ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::EPERM),
        verifier_log: aya_obj::VerifierLog::new("é".repeat(4096)),
    };
    let rendered = format_preflight_error(anyhow::Error::new(long).as_ref());
    assert!(rendered.len() <= 4096);
    assert!(rendered.contains(" [middle omitted] "));
    assert!(rendered.ends_with('é'));
    assert!(std::str::from_utf8(rendered.as_bytes()).is_ok());
}
#[test]
fn preflight_names_errno_for_non_budget_load_refusals() {
    // The budget arm names its errno; any other load refusal must name
    // its errno too, not just the verifier excerpt.
    let error = ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::EACCES),
        verifier_log: aya_obj::VerifierLog::new("R1 invalid mem access".to_string()),
    };
    let wrapped = anyhow::Error::new(error).context("loading p11_entry");
    let rendered = format_preflight_error(wrapped.as_ref());
    assert!(
        rendered.contains("BPF_PROG_LOAD failed with EACCES (os error 13); "),
        "{rendered}"
    );
    assert!(rendered.contains("R1 invalid mem access"), "{rendered}");
}
/// A nested map-creation refusal renders once: aya's outer
/// `EbpfError::MapError` Display (`map error: {0}`) already contains
/// the inner `MapError` Display, so joining the whole chain must not
/// print the `failed to create map` phrase twice. The row keeps
/// the map name; only the repeat goes.
#[test]
fn preflight_skips_chain_fragments_already_present() {
    let error = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EPERM))
        .context("failed to create map `DISCOVERY`")
        .context("map error: failed to create map `DISCOVERY`")
        .context("loading fresh Inventory object with exact capacity")
        .context("preparing Inventory: LoadObject");
    let rendered = format_preflight_error(error.as_ref());
    assert_eq!(
        rendered,
        "preparing Inventory: LoadObject: loading fresh Inventory object with exact capacity: \
         map error: failed to create map `DISCOVERY`: Operation not permitted (os error 1)"
    );
}
#[test]
fn preflight_names_numeric_errno_when_name_unknown() {
    // Errnos outside the short-name table stay numeric rather than
    // losing the failure's identity.
    let error = ProgramError::LoadError {
        io_error: std::io::Error::from_raw_os_error(libc::EIO),
        verifier_log: aya_obj::VerifierLog::new("i/o hiccup".to_string()),
    };
    let rendered = format_preflight_error(anyhow::Error::new(error).as_ref());
    assert!(
        rendered.contains("BPF_PROG_LOAD failed with os error 5; "),
        "{rendered}"
    );
}
#[test]
fn parse_major_minor_reads_a_real_uname_style_release() {
    assert_eq!(parse_major_minor("7.0.0-28-generic"), Some((7, 0)));
    assert_eq!(parse_major_minor("6.6.157-1-generic"), Some((6, 6)));
    assert_eq!(parse_major_minor("5.15.0"), Some((5, 15)));
    assert_eq!(parse_major_minor("not-a-version"), None);
}
/// A row that does not exist yet (`--pid`/`--cgroup` not given) is always
/// `NotApplicable`, never absent and never `Fail` — `verdict` relies on
/// this to infer requested lanes without a parameter of its own.
#[test]
fn probe_marks_unrequested_lanes_not_applicable_and_never_fails_them() {
    fn by_name_status<'a>(checks: &'a [Check], name: &str) -> &'a Status {
        &checks.iter().find(|c| c.name == name).unwrap().status
    }
    let checks = probe(None, None);
    // 13 host/target rows, eight §10.1 rows, five finite preflight rows
    // (host, inventory, journal pair, lifecycle, scope), the cgroup
    // version row, the uprobe-multi self-link row, the PID namespace
    // row, the user namespace row, the minimal-setcap recipe row,
    // the file-learning info row, the object-attribute capture build
    // row, and the process-access
    // confinement row.
    assert_eq!(checks.len(), 34, "{checks:?}");
    // Never FAIL without --pid: a nested observer only warns here.
    assert!(!matches!(
        by_name_status(&checks, PID_NAMESPACE_ROW),
        Status::Fail(_)
    ));
    let by_name = |name: &str| checks.iter().find(|c| c.name == name).unwrap();
    assert_eq!(
        by_name("/proc/<pid>/maps").status,
        Status::NotApplicable("no --pid".into())
    );
    assert_eq!(
        by_name("/proc/<pid>/mem").status,
        Status::NotApplicable("no --pid".into())
    );
    assert_eq!(
        by_name("cgroup path").status,
        Status::NotApplicable("no --cgroup".into())
    );
    assert_eq!(
        by_name("target readability").status,
        Status::NotApplicable("no --pid".into())
    );
    // Unprivileged CI legitimately fails the BPF rows (no CAP_BPF): that
    // is real host state, not asserted here. What's invariant is that no
    // *unrequested* lane ever reports Fail.
    for name in ["/proc/<pid>/maps", "/proc/<pid>/mem", "cgroup path"] {
        assert!(
            !matches!(by_name(name).status, Status::Fail(_)),
            "{name} was not requested and must not Fail"
        );
    }
}
#[test]
fn probe_reports_the_inventory_object_load_row() {
    let checks = probe(None, None);
    let row = checks
        .iter()
        .find(|c| c.name == "inventory program preflight")
        .unwrap_or_else(|| panic!("inventory preflight row is missing: {checks:?}"));
    // Host state decides Ok vs Fail (unprivileged CI legitimately
    // fails the BPF rows); what's invariant is the host row is
    // assessed, never NotApplicable.
    assert!(
        matches!(row.status, Status::Ok(_) | Status::Fail(_)),
        "unexpected status: {row:?}"
    );
}
/// Journal-pair honesty: every non-loaded shape of the pair fact
/// reports "unavailable" with a finite reason, never "available".
/// Only an actually present, flavor-clean pair reports available.
#[test]
fn journal_pair_unavailable_shapes_never_report_available() {
    use crate::attach::JournalPairPreflight;
    for (shape, needle) in [
        (
            JournalPairPreflight::PairMissing("p11_entry_journal, p11_return_journal".into()),
            "pair missing",
        ),
        (
            JournalPairPreflight::LoadError("journal object unparseable".into()),
            "load error",
        ),
        (
            JournalPairPreflight::WrongDomain("ordinary roots present".into()),
            "wrong domain",
        ),
    ] {
        let check = journal_pair_check(shape);
        assert_eq!(check.name, JOURNAL_PAIR_ROW);
        let detail = status_detail(&check.status);
        assert!(
            detail.starts_with("unavailable"),
            "must report unavailable, got {detail:?}"
        );
        assert_ne!(detail, "available");
        assert!(
            detail.contains(needle),
            "finite reason names its shape: {detail:?}"
        );
        assert!(
            matches!(check.status, Status::Warn(_)),
            "an opt-in lane warns, never fails the verdict: {check:?}"
        );
    }
    let check = journal_pair_check(JournalPairPreflight::Available);
    assert_eq!(check.status, Status::Ok("available".into()));
    // A build that omits the production journal object reads n/a:
    // identical on every host, so it never becomes an extra-strict
    // qualification violation.
    let check = journal_pair_check(JournalPairPreflight::UnavailableInBuild);
    assert_eq!(
        check.status,
        Status::NotApplicable("not in this build".into())
    );
    assert!(
        extra_strict_violations(std::slice::from_ref(&check)).is_empty(),
        "the omitted-build row is a build limit, not a host defect"
    );
}
/// The journal row is preflight only: present in every probe, but
/// never a requested/capture lane, so neither its Ok nor its Warn
/// can move the verdict or the exit code.
#[test]
fn journal_pair_row_is_preflight_only_and_never_gates() {
    let checks = probe(None, None);
    let row = checks
        .iter()
        .find(|c| c.name == JOURNAL_PAIR_ROW)
        .unwrap_or_else(|| panic!("journal pair row is missing: {checks:?}"));
    assert!(
        matches!(row.status, Status::Ok(_) | Status::Warn(_)),
        "assessed on every host, never Fail or NotApplicable: {row:?}"
    );
    assert!(!is_capture_row(JOURNAL_PAIR_ROW));
    assert!(!is_requested_lane(JOURNAL_PAIR_ROW));
    // Doctor success alone changes no verdict: an available journal
    // row beside a failed capture row still exits 1, and an
    // unavailable journal row beside healthy rows still exits 0.
    let healthy = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("available".into()),
        },
        Check {
            name: JOURNAL_PAIR_ROW.into(),
            status: Status::Warn("unavailable-in-build".into()),
        },
    ];
    assert_eq!(verdict(&healthy), 0);
    let refused = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Fail("denied".into()),
        },
        Check {
            name: JOURNAL_PAIR_ROW.into(),
            status: Status::Ok("available".into()),
        },
    ];
    assert_eq!(verdict(&refused), 1);
}
/// The reported fact comes from the actual load inputs, not a
/// build flag: ordinary embedded bytes miss the pair by name,
/// garbage bytes refuse as a load error, and this build's live
/// preflight agrees with its embedded journal selection.
#[test]
fn journal_pair_preflight_derives_from_actual_object_bytes() {
    use crate::attach::JournalPairPreflight;
    for bytes in [b"not an ELF object".as_slice(), b""] {
        assert!(
            matches!(
                crate::attach::journal_pair_preflight_from_bytes(bytes),
                JournalPairPreflight::LoadError(_)
            ),
            "unparseable bytes are a load error"
        );
    }
    let ordinary = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
    match crate::attach::journal_pair_preflight_from_parsed(&ordinary) {
        JournalPairPreflight::PairMissing(names) => {
            assert!(names.contains("p11_entry_journal"), "{names}");
            assert!(names.contains("p11_return_journal"), "{names}");
        }
        other => panic!("ordinary bytes must miss the pair, got {other:?}"),
    }
    if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
        assert!(matches!(
            crate::attach::journal_pair_preflight(),
            JournalPairPreflight::Available
        ));
        // A planted ordinary root is the wrong program domain even
        // though both journal roots are present.
        let mut mixed = aya_obj::Object::parse(crate::attach::journal::journal_object())
            .expect("journal bytes parse");
        let program = mixed
            .programs
            .values()
            .next()
            .expect("journal bytes carry programs")
            .clone();
        mixed.programs.insert("p11_entry".to_string(), program);
        assert!(matches!(
            crate::attach::journal_pair_preflight_from_parsed(&mixed),
            JournalPairPreflight::WrongDomain(_)
        ));
    } else {
        assert!(matches!(
            crate::attach::journal_pair_preflight(),
            JournalPairPreflight::UnavailableInBuild
        ));
    }
}
#[test]
fn inventory_preflight_failure_fails_the_requested_lane_verdict() {
    let row = |name: &str, status: Status| Check {
        name: name.into(),
        status,
    };
    let mut checks = vec![
        row("BPF map create", Status::Ok("available".into())),
        row("host program preflight", Status::Ok("available".into())),
        row(
            "inventory program preflight",
            Status::Fail("verifier budget refused the program (E2BIG); verifier: denied".into()),
        ),
    ];
    assert_eq!(verdict(&checks), 1);
    assert_eq!(
        verdict_line(&checks),
        "verdict: capture available; inventory capture unavailable \
         (verifier budget refused the program (E2BIG); verifier: denied)"
    );
    assert_eq!(
        render(&checks).lines().next(),
        Some("Doctor: requested lane unavailable.")
    );
    checks[2].status = Status::Ok("available".into());
    assert_eq!(verdict(&checks), 0);
    assert!(
        !verdict_line(&checks).contains("inventory capture"),
        "{}",
        verdict_line(&checks)
    );
}
#[test]
fn verdict_names_inventory_failure_beside_host_failure() {
    // Twin: when the host lanes fail too, the verdict names both the
    // capture failure and the inventory lane's own reason. The exit
    // gating is unchanged: any failed requested lane exits 1.
    let row = |name: &str, status: Status| Check {
        name: name.into(),
        status,
    };
    let checks = vec![
        row("BPF map create", Status::Ok("available".into())),
        row(
            "host program preflight",
            Status::Fail("BPF_PROG_LOAD failed with EPERM (os error 1); verifier: denied".into()),
        ),
        row(
            "inventory program preflight",
            Status::Fail("verifier budget refused the program (E2BIG); verifier: denied".into()),
        ),
    ];
    assert_eq!(verdict(&checks), 1);
    assert_eq!(
        verdict_line(&checks),
        "verdict: capture unavailable; inventory capture unavailable \
         (verifier budget refused the program (E2BIG); verifier: denied)"
    );
}
/// The verdict's inventory part stays categorical across loader runs:
/// aya drains its map table (a per-process `HashMap`) in an
/// unspecified order, so the same EPERM names `DISCOVERY` in one run
/// and `STACK_GUARD` in the next. The verdict drops the backticked
/// map name; the per-row diagnostic keeps it.
#[test]
fn verdict_inventory_part_drops_unstable_map_names() {
    let row = |name: &str, status: Status| Check {
        name: name.into(),
        status,
    };
    let detail = |map: &str| {
        format!(
            "preparing Inventory: LoadObject: loading fresh Inventory object with exact capacity: \
             map error: failed to create map `{map}`: Operation not permitted (os error 1)"
        )
    };
    let line = |map: &str| {
        verdict_line(&[
            row("BPF map create", Status::Ok("available".into())),
            row("host program preflight", Status::Ok("available".into())),
            row("inventory program preflight", Status::Fail(detail(map))),
        ])
    };
    assert_eq!(line("DISCOVERY"), line("STACK_GUARD"));
    assert!(
        line("DISCOVERY").contains(
            "inventory capture unavailable (preparing Inventory: LoadObject: \
             loading fresh Inventory object with exact capacity: map error: \
             failed to create map: Operation not permitted (os error 1))"
        ),
        "{}",
        line("DISCOVERY")
    );
    // Details without a map name pass through untouched.
    assert_eq!(
        verdict_inventory_reason("verifier budget refused the program (E2BIG); verifier: denied"),
        "verifier budget refused the program (E2BIG); verifier: denied"
    );
    // An unbalanced backtick keeps the remainder verbatim.
    assert_eq!(verdict_inventory_reason("broken `map"), "broken `map");
}
#[test]
fn doctor_classifies_every_live_discovery_row_finitely() {
    use crate::fixture_guard::DieWithParent as _;

    // The finite vocabulary pins the assessed (--pid) path: probe a
    // small owned child, like the extra-strict host test below.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .expect("a dynamic control process");
    let checks = probe(Some(child.id()), None);
    child.kill().expect("the control process dies");
    child.wait().expect("the control process is reaped");
    for (name, allowed) in FROZEN_ROWS {
        let check = checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
        let detail = status_detail(&check.status);
        assert!(
            allowed.contains(&detail),
            "{name} classified itself as {detail:?}, outside {allowed:?}"
        );
    }
    // Without `--pid` the per-target loader rows read not
    // applicable — never a warning, never a classification.
    let plain = probe(None, None);
    for name in [
        "target loader build",
        "debug-state hook",
        "loader-state live read",
    ] {
        let check = plain
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name} row is missing: {plain:?}"));
        assert_eq!(
            check.status,
            Status::NotApplicable("no --pid".into()),
            "{name}"
        );
    }
    // Build limits read n/a in this build, never warn: no host can
    // clear them, so they must not look like host problems.
    for name in [
        "loader timing (initial_set)",
        "loader timing (dlopen)",
        "run initial-set capture",
    ] {
        let check = checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
        assert_eq!(
            check.status,
            Status::NotApplicable("not in this build".into()),
            "{name}"
        );
    }
    // Pause: the default is stated, and an explicit policy's armability is
    // what an operator actually needs before asking for one. The
    // stated default is typed: it equals the CLI pause default,
    // so a default change fails here instead of lying in -v.
    let pause = checks
        .iter()
        .find(|c| c.name == "pause")
        .expect("pause row is missing");
    let detail = status_detail(&pause.status);
    let default = format!("{:?}", crate::cli::PausePolicy::default()).to_lowercase();
    assert!(
        detail.starts_with(&format!("{default} default")),
        "the pause row must state the CLI pause default: {detail:?}"
    );
    assert!(
        detail.contains("never|always explicit"),
        "the pause row must name the explicit policies: {detail:?}"
    );
    assert!(
        detail.contains("can arm here") || detail.contains("cannot arm here"),
        "the pause row must say whether an explicit policy can arm: {detail:?}"
    );
    // The memory scan lane keeps its existing row and its existing rules.
    assert!(plain.iter().any(|c| c.name == "/proc/<pid>/mem"));
}
#[test]
fn ordinary_doctor_output_never_prints_the_identity_behind_a_row() {
    let out = render(&probe(None, None));
    // The test binary's own path is one the test itself gave (the Binary
    // line and the setcap remedy name it); it must not trip these words.
    let own = crate::render::escape_controls(&crate::caps::current_binary()).into_owned();
    let out = out.replace(&own, "<test binary>");
    for forbidden in [
        "ld-linux", "ld-musl", "libc.so", "build_id", "sha256", "proof", "_r_debug", "0x",
    ] {
        assert!(
            !out.contains(forbidden),
            "doctor printed {forbidden:?} behind a row:\n{out}"
        );
    }
}
#[test]
fn verdict_line_names_a_failed_run_capture_lane() {
    // LOW: verdict() gates the exit code on "run initial-set capture",
    // so the verdict text must name it too — never "capture available"
    // beside exit 1.
    let failed = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        },
        Check {
            name: "run initial-set capture".into(),
            status: Status::Fail("refused".into()),
        },
    ];
    assert_eq!(verdict(&failed), 1);
    let line = verdict_line(&failed);
    assert!(
        line.contains("run capture unavailable (refused)"),
        "verdict text hides the failing lane: {line}"
    );

    let available = vec![Check {
        name: "run initial-set capture".into(),
        status: Status::Ok("eligible".into()),
    }];
    assert_eq!(verdict(&available), 0);
    let line = verdict_line(&available);
    assert!(
        line.contains("run capture available"),
        "verdict text hides the lane: {line}"
    );

    // Fable: the legacy Warn("none") shape ("never eligible while
    // the catalog is empty") must not render as "available".
    // HIGH-5: nor as "run capture not eligible" — `run` itself works on
    // a capable host; what `none` limits is its startup proof, which
    // keeps its reports partial.
    let ineligible = vec![Check {
        name: "run initial-set capture".into(),
        status: Status::Warn("none".into()),
    }];
    assert_eq!(verdict(&ineligible), 0);
    let line = verdict_line(&ineligible);
    assert!(
        line.contains("run startup capture none (run reports stay partial; run itself works)"),
        "verdict text misstates an ineligible lane: {line}"
    );
    assert!(!line.contains("not eligible"), "{line}");
    assert!(!line.contains("run capture available"), "{line}");

    // The same lane as a build-limit n/a keeps the partial note:
    // `run` itself works, only its startup proof is missing.
    let limited = vec![Check {
        name: "run initial-set capture".into(),
        status: Status::NotApplicable("not in this build".into()),
    }];
    assert_eq!(verdict(&limited), 0);
    let line = verdict_line(&limited);
    assert!(
        line.contains(
            "run startup capture not in this build (run reports stay partial; run itself works)"
        ),
        "{line}"
    );
    assert!(!line.contains("run capture available"), "{line}");
}
/// Concise verdict uses plain words and one partial spelling:
/// "startup capture", lowercase "partial" like the coverage lines.
#[test]
fn verdict_line_uses_plain_words_for_run_startup_capture() {
    let limited = vec![Check {
        name: "run initial-set capture".into(),
        status: Status::NotApplicable("not in this build".into()),
    }];
    let line = verdict_line(&limited);
    assert!(
        line.contains(
            "run startup capture not in this build (run reports stay partial; run itself works)"
        ),
        "{line}"
    );
    assert!(!line.contains("initial-set"), "{line}");
    assert!(!line.contains("PARTIAL"), "{line}");
}
/// The concise verdict leaves the run-startup-capture build note to
/// `-v`: a user of the image is not alarmed by `not in this build`
/// on the default line. The verbose verdict keeps it, and real run
/// failures and warnings still show on the concise line.
#[test]
fn concise_verdict_moves_the_run_startup_build_note_to_verbose() {
    let limited = vec![Check {
        name: "run initial-set capture".into(),
        status: Status::NotApplicable("not in this build".into()),
    }];
    let concise = verdict_line_concise(&limited);
    assert!(!concise.contains("run startup capture"), "{concise}");
    assert!(concise.contains("capture available"), "{concise}");
    assert!(
        verdict_line(&limited).contains("run startup capture not in this build"),
        "the verbose verdict keeps the build note"
    );
    let failed = vec![Check {
        name: "run initial-set capture".into(),
        status: Status::Fail("refused".into()),
    }];
    assert!(
        verdict_line_concise(&failed).contains("run capture unavailable (refused)"),
        "a real run failure still shows on the concise line"
    );
    let ineligible = vec![Check {
        name: "run initial-set capture".into(),
        status: Status::Warn("none".into()),
    }];
    assert!(
        verdict_line_concise(&ineligible).contains("run startup capture none"),
        "a real run warning still shows on the concise line"
    );
}
