use crate::discovery::scan::{
    ScannedEntry, ScannedInterface, ScannedModule, ScannedTable, Skipped,
};
use scopekit_procfs::maps::{Device, ObjectKey};

fn key(inode: u64) -> ObjectKey {
    ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode,
    }
}

fn copyup_module(key: ObjectKey, pre: Option<u32>) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: pre,
        view: crate::process::ProcessViewId::for_test(0),
        mount_namespace: crate::process::MountNamespaceId {
            device: 1,
            inode: 1,
        },
        key,
        path: "/merge/provider.so".into(),
        tables_scan_finished: true,
        tables_decode_stopped: false,
        decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
        exports: vec!["C_GetFunctionList".into()],
        tables: Vec::new(),
        interfaces: Vec::new(),
    }
}

/// One maps key naming a witness-proven copy-up pair: the plain
/// upper pin plus the lower pin marked proven, both filed under
/// the merge path like production.
fn copyup_pair_pins(upper: &std::path::Path, lower: &std::path::Path) -> PinnedObjects {
    use crate::discovery::identity::test_fixture::{
        mark_pre_copy_up, real_scan_pin, repath_single_pin,
    };
    let mut pins = PinnedObjects::empty();
    assert!(
        pins.absorb(real_scan_pin(upper, None, 1, "sha-u"))
            .is_empty()
    );
    let key = pins.pinned().next().unwrap().key;
    let mut lower_pins = real_scan_pin(lower, Some(key), 1, "sha-l");
    mark_pre_copy_up(&mut lower_pins);
    repath_single_pin(&mut lower_pins, upper.to_str().unwrap());
    assert!(pins.absorb(lower_pins).is_empty());
    assert_eq!(pins.pinned().count(), 2);
    pins
}

/// Each scanned module row reports its own side's identity under a
/// pair key: the pre-copy-up row the lower digest, the plain row
/// the upper — never the first pin filed.
#[test]
fn inspect_pin_lookup_prefers_the_matching_pre_side() {
    let dir = tempfile::tempdir().unwrap();
    let upper = dir.path().join("upper.so");
    let lower = dir.path().join("lower.so");
    std::fs::write(&upper, b"upper").unwrap();
    std::fs::write(&lower, b"lower").unwrap();
    let pins = copyup_pair_pins(&upper, &lower);
    let key = pins.pinned().next().unwrap().key;
    let pre = pin_for_module(&copyup_module(key, Some(0)), &pins).unwrap();
    assert_eq!(pre.sha256, "sha-l");
    assert!(pre.pre_copy_up);
    let plain = pin_for_module(&copyup_module(key, None), &pins).unwrap();
    assert_eq!(plain.sha256, "sha-u");
    assert!(!plain.pre_copy_up);
}

/// The inspect JSON row for a pre-copy-up module carries the finite
/// marker with the lower identity; ordinary rows keep their exact
/// key set.
#[test]
fn inspect_json_marks_only_the_pre_copy_up_row() {
    let dir = tempfile::tempdir().unwrap();
    let upper = dir.path().join("upper.so");
    let lower = dir.path().join("lower.so");
    std::fs::write(&upper, b"upper").unwrap();
    std::fs::write(&lower, b"lower").unwrap();
    let pins = copyup_pair_pins(&upper, &lower);
    let key = pins.pinned().next().unwrap().key;
    let marked = module_json(&copyup_module(key, Some(0)), &pins);
    assert_eq!(marked["layer"], "pre_copy_up", "{marked}");
    assert_eq!(marked["identity"]["sha256"], "sha-l", "{marked}");
    let plain = module_json(&copyup_module(key, None), &pins);
    assert!(
        plain.get("layer").is_none(),
        "ordinary rows carry no layer key: {plain}"
    );
    assert_eq!(plain["identity"]["sha256"], "sha-u", "{plain}");
}

/// A one-sided pin gap under a copy-up pair key never publishes the
/// opposite layer's digest as this row's identity: the lower row
/// with only the upper pin held reads unknown (null), not "sha-u".
#[test]
fn inspect_json_leaves_one_sided_copy_up_identity_unknown() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let upper = dir.path().join("upper.so");
    std::fs::write(&upper, b"upper").unwrap();
    let pins = real_scan_pin(&upper, None, 1, "sha-u");
    assert_eq!(pins.pinned().count(), 1);
    let key = pins.pinned().next().unwrap().key;
    assert!(
        !pins.pinned().next().unwrap().pre_copy_up,
        "fixture must hold only the upper side"
    );
    let lower_row = module_json(&copyup_module(key, Some(0)), &pins);
    assert_eq!(lower_row["layer"], "pre_copy_up", "{lower_row}");
    assert!(
        lower_row["identity"]["sha256"].is_null(),
        "a lower row without its own pin must not publish the upper digest: {lower_row}"
    );
}

/// The text twin of the JSON case above: the lower row with only
/// the upper pin held renders its identity unknown ("-"), not
/// the upper digest.
#[test]
fn inspect_text_leaves_one_sided_copy_up_identity_unknown() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let upper = dir.path().join("upper.so");
    std::fs::write(&upper, b"upper").unwrap();
    let pins = real_scan_pin(&upper, None, 1, "sha-u");
    let key = pins.pinned().next().unwrap().key;
    let mut out = String::new();
    render_module(&mut out, &copyup_module(key, Some(0)), &pins);
    assert!(
        out.contains("sha256 -"),
        "a lower row without its own pin reads unknown: {out}"
    );
    assert!(
        !out.contains("sha-u"),
        "the upper digest must not leak into the lower row: {out}"
    );
}

/// Verbose inspect text marks the lower file's row; the concise
/// one-line-per-provider summary shows the same counts unmarked.
#[test]
fn inspect_verbose_text_marks_the_file_before_copy_up() {
    let outcome = ScanOutcome::Scanned {
        modules: vec![copyup_module(key(11), Some(0))],
        skipped: Vec::new(),
        scan_ms: 1,
    };
    let verbose = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose.contains("module  /merge/provider.so (file before copy-up)"),
        "{verbose}"
    );
    let concise = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        !concise.contains("file before copy-up"),
        "concise stays unmarked: {concise}"
    );
    assert!(
        concise.contains("/merge/provider.so"),
        "concise keeps the provider line: {concise}"
    );
}

/// F-20: a soft diagnosis failure (the target changed mid-scan or
/// mid-pin) with `--json` prints a machine-readable failure document
/// on stdout and exits 1 — never a text line that breaks `| jq`.
#[test]
fn soft_diagnosis_failure_with_json_prints_a_failure_document() {
    let mut stdout = Vec::new();
    let code = emit_diagnosis(
        4242,
        true,
        &mut stdout,
        Err("the process ended while inspect was scanning it".into()),
    )
    .unwrap();
    assert_eq!(code, 1);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert_eq!(document["pid"], 4242);
    assert_eq!(document["scan"]["status"], "failed");
    assert_eq!(
        document["scan"]["reason"],
        "the process ended while inspect was scanning it"
    );
    assert_eq!(document["modules"], serde_json::json!([]));
    assert_eq!(document["skipped"], serde_json::json!([]));
}

/// HIGH-2: when the scan could not read the target's mappings at all
/// (another user's process: `/proc/<pid>/maps` is EACCES), inspect knows
/// nothing about its modules. That is the documented hard error — one
/// stderr line naming the cause (and a permission fix when applicable),
/// empty stdout, exit 1 — never
/// "0 provider files mapped" with `scan.status: scanned` and exit 0.
#[test]
fn unreadable_target_mappings_are_a_hard_error_not_zero_modules() {
    for (reason, permission_guidance) in [
        ("Permission denied (os error 13)", true),
        ("reversed or overlapping /proc/<pid>/maps intervals", false),
    ] {
        let unreadable = || {
            Ok((
                ScanOutcome::Scanned {
                    modules: Vec::new(),
                    skipped: vec![Skipped {
                        subject: "capture discovery".into(),
                        reason: format!(
                            "memory scan refused: initial mapping validation unavailable: {reason}"
                        ),
                    }],
                    scan_ms: 0,
                },
                (PinnedObjects::empty(), Vec::new()),
            ))
        };
        for json in [false, true] {
            let mut stdout = Vec::new();
            let result = emit_diagnosis(1379, json, &mut stdout, unreadable());
            assert!(
                stdout.is_empty(),
                "json={json}: {}",
                String::from_utf8_lossy(&stdout)
            );
            let error = format!("{:#}", result.expect_err("an unreadable target must fail"));
            assert!(error.contains("/proc/1379/maps"), "{error}");
            assert!(error.contains(reason), "{error}");
            if permission_guidance {
                let fix = crate::caps::Rights::current()
                    .read_fix(&crate::caps::current_binary(), "inspect --pid 1379");
                assert!(error.contains(&fix), "{error}");
            } else {
                assert!(!error.contains("sudo "), "{error}");
            }
            assert!(error.contains("unknown, not absent"), "{error}");
            assert!(!error.contains("0 PKCS#11 modules"), "{error}");
        }
    }
}

#[test]
fn unreadable_process_namespace_is_a_hard_error_with_guidance() {
    let reason = "cannot identify process mount namespace: Permission denied (os error 13)";
    // A live pid: the seam simulates a namespace failure after the view
    // opened, while a pid with no live process takes the missing line.
    let pid = std::process::id();
    let fix = crate::caps::Rights::current().read_fix(
        &crate::caps::current_binary(),
        &format!("inspect --pid {pid}"),
    );
    for json in [false, true] {
        let mut stdout = Vec::new();
        let error = run_with_view(
            pid,
            &[],
            &[],
            &HookRegistry::builtin(),
            json,
            &mut stdout,
            Err(reason.into()),
        )
        .expect_err("an unreadable namespace must fail")
        .to_string();
        assert!(stdout.is_empty(), "json={json}: {stdout:?}");
        assert!(error.contains(reason), "{error}");
        assert!(error.contains(&fix), "{error}");
        // A capability is enough to read it: it is named, root is not demanded.
        assert!(error.contains("CAP_SYS_PTRACE"), "{error}");
        assert!(!error.contains("needs root"), "{error}");
        assert!(error.contains("unknown, not absent"), "{error}");
        assert!(
            !error.replace(&fix, "").contains("/maps"),
            "the namespace lookup failed: {error}"
        );
    }
}

/// The scan's refusal wording is what `inspect` keys on; if the scan
/// ever renames it, this fails instead of silently reporting 0 modules.
#[test]
fn the_initial_maps_refusal_prefix_matches_the_scan() {
    let scan = crate::test_support::split_sources::read("src/discovery/scan.rs");
    assert!(
        scan.contains(&format!("\"{INITIAL_MAPS_REFUSAL}\"")),
        "src/discovery/scan.rs no longer emits {INITIAL_MAPS_REFUSAL:?}"
    );
}

/// A same-uid target whose `mem` is refused still has an inventory from
/// maps: that stays a success (`status: unavailable`, exit 0).
#[test]
fn a_readable_inventory_without_memory_is_not_an_unreadable_target() {
    let outcome = ScanOutcome::Unavailable {
        reason: "ptrace",
        modules: Vec::new(),
        skipped: Vec::new(),
    };
    assert_eq!(unreadable_mappings(&outcome), None);
    let mut stdout = Vec::new();
    let code = emit_diagnosis(
        4242,
        true,
        &mut stdout,
        Ok((outcome, (PinnedObjects::empty(), Vec::new()))),
    )
    .unwrap();
    assert_eq!(code, 0);
}

/// The text contract is unchanged: same line, same exit code.
#[test]
fn soft_diagnosis_failure_without_json_keeps_the_text_line() {
    let mut stdout = Vec::new();
    let code = emit_diagnosis(
        4242,
        false,
        &mut stdout,
        Err("the process ended while inspect was opening its libraries".into()),
    )
    .unwrap();
    assert_eq!(code, 1);
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        "p11scope: cannot inspect pid 4242: the process ended while inspect was \
             opening its libraries\n"
    );
}

/// A writer that fails every write with a distinctive error, so a
/// report-write failure is attributable to the writer, never the
/// scan.
struct FailingWriter;
impl std::io::Write for FailingWriter {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected report-write failure"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Exit-1 derivation: after a successful scan, a report-write
/// failure exits 1 even though the target was read — the help
/// line must name report writing beside target reading.
#[test]
fn successful_scan_with_failing_writer_fails_the_command() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let error = run_with_writer(
        child.id(),
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        &mut FailingWriter,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("injected report-write failure"),
        "the scan must succeed so the writer failure surfaces: {error:#}"
    );
}

/// Hard errors never reach the diagnosis renderer: a pid that names
/// nothing fails before a single byte is written, so stdout stays
/// empty and `main` reports the error on stderr instead.
#[test]
fn hard_errors_write_nothing_to_stdout() {
    let mut stdout = Vec::new();
    let error = run_with_writer(
        u32::MAX,
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        &mut stdout,
    )
    .unwrap_err();
    assert!(stdout.is_empty(), "hard errors must not touch stdout");
    assert!(!format!("{error:#}").is_empty());
}

/// The full success wiring through the writer with a stable real target.
/// A pidfd fixes process generation, not mappings: parallel libtest threads
/// can remap this process between reads of the streamed procfs maps file.
#[test]
fn successful_inspect_writes_a_parseable_success_document() {
    let child =
        crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let mut stdout = Vec::new();
    let pid = child.id();
    let code =
        run_with_writer(pid, &[], &[], &HookRegistry::builtin(), true, &mut stdout).unwrap();
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert_eq!(document["pid"], pid);
    assert!(
        document["scan"]["status"] == "scanned" || document["scan"]["status"] == "unavailable",
        "unexpected success status: {}",
        document["scan"]["status"]
    );
}

/// Mutation caught: reopening the PID for pinning, omitting the check between
/// scan and pin, or rendering after the final check fails would mix generations.
#[test]
fn inspect_uses_one_generation_through_its_final_target_operation() {
    struct Lifecycle {
        checks: usize,
        events: Vec<&'static str>,
    }
    let mut changed_after_scan = Lifecycle {
        checks: 0,
        events: Vec::new(),
    };
    let result = scan_and_pin_retained_with(
        &mut changed_after_scan,
        |state| {
            state.checks += 1;
            crate::process::Life::for_test(state.checks < 2)
        },
        |state| {
            state.events.push("scan");
            Ok(17)
        },
        |state, _| {
            state.events.push("pin");
            Ok(23)
        },
    );
    if result.is_ok() {
        changed_after_scan.events.push("render");
    }

    assert!(result.is_err(), "the post-scan mismatch must fail inspect");
    assert_eq!(changed_after_scan.events, ["scan"]);
    assert_eq!(
        changed_after_scan.checks, 2,
        "scan has a pre/post generation check"
    );

    let mut changed_after_pin = Lifecycle {
        checks: 0,
        events: Vec::new(),
    };
    let result = scan_and_pin_retained_with(
        &mut changed_after_pin,
        |state| {
            state.checks += 1;
            crate::process::Life::for_test(state.checks < 3)
        },
        |state| {
            state.events.push("scan");
            Ok(17)
        },
        |state, _| {
            state.events.push("pin");
            Ok(23)
        },
    );
    if result.is_ok() {
        changed_after_pin.events.push("render");
    }
    assert!(result.is_err(), "the post-pin mismatch must fail inspect");
    assert_eq!(changed_after_pin.events, ["scan", "pin"]);
    assert_eq!(
        changed_after_pin.checks, 3,
        "pin has a final generation check before render"
    );
}

fn sample() -> ScanOutcome {
    ScanOutcome::Scanned {
        modules: vec![ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: crate::process::ProcessViewId::for_test(0),
            mount_namespace: crate::process::MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key: key(11),
            path: "/usr/lib/softhsm/libsofthsm2.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into(), "C_GetInterfaceList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries: vec![ScannedEntry {
                    name: "C_Initialize",
                    object: key(11),
                    object_path: "/usr/lib/softhsm/libsofthsm2.so".into(),
                    file_offset: 0x1234,
                }],
                null_entries: vec!["C_GetFunctionStatus"],
                unpinned: vec![],
                address: 0x7f0000001000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![ScannedInterface {
                index: 0,
                name_class: "exact_standard",
                name_lossy: Some("PKCS 11".into()),
                name_private: Some(b"PKCS 11".to_vec()),
                flags: 0,
                table: Some(0),
            }],
        }],
        skipped: vec![],
        scan_ms: 3,
    }
}

#[test]
fn text_and_json_list_excluded_modules_and_unmatched_inputs() {
    let application = InspectApplicationResult::Unknown(InspectIdentityUnknown::NotExamined);
    let excluded = vec![crate::render::ExcludedOut {
        path: "/opt/libp11-kit.so.0.4.8".into(),
        dev: 42,
        ino: 1001,
        processes: 2,
    }];
    let unmatched = vec!["nope.so".to_string()];
    let out = render_text_with_application(
        4242,
        &sample(),
        &PinnedObjects::empty(),
        &application,
        &excluded,
        &unmatched,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("Excluded by you (1 file):"), "{out}");
    assert!(
        out.contains("/opt/libp11-kit.so.0.4.8: excluded by you (device 42 inode 1001, 2 processes mapped it)"),
        "{out}"
    );
    assert!(out.contains("Unmatched exclusions (1): nope.so"), "{out}");
    let value = render_json_with_application(
        4242,
        &sample(),
        &PinnedObjects::empty(),
        &application,
        &excluded,
        &unmatched,
    );
    assert_eq!(
        value["excluded_modules"][0]["path"],
        "/opt/libp11-kit.so.0.4.8"
    );
    assert_eq!(value["unmatched_excludes"][0], "nope.so");
}

#[test]
fn text_names_the_module_version_counts_and_null_entries() {
    let out = render_text_with_verbosity(
        4242,
        &sample(),
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains("pid 4242"), "{out}");
    assert!(out.contains("/usr/lib/softhsm/libsofthsm2.so"), "{out}");
    assert!(out.contains("2.40"), "{out}");
    assert!(out.contains("1 function (fully walked)"), "{out}");
    assert!(
        out.contains("C_GetFunctionStatus"),
        "NULL slots are evidence: {out}"
    );
    assert!(
        out.contains("PKCS 11"),
        "inspect may show interface names: {out}"
    );
}

/// Consecutive identical tables (a proxy's closure array) print once
/// with their count; a different table between them breaks the run.
#[test]
fn text_collapses_consecutive_identical_tables() {
    let mut outcome = sample();
    let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
        unreachable!()
    };
    let base = modules[0].tables[0].clone();
    let mut other = base.clone();
    other.version = (3, 2);
    modules[0].tables = vec![
        base.clone(),
        base.clone(),
        base.clone(),
        other,
        base.clone(),
    ];
    modules[0].interfaces.clear();

    let out = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    let lines: Vec<&str> = out
        .lines()
        .filter(|line| line.trim_start().starts_with("table "))
        .collect();
    assert_eq!(
        lines,
        [
            "  table      2.40, 1 function (fully walked)  (NULL: C_GetFunctionStatus)  (x3 identical)",
            "  table      3.2, 1 function (fully walked)  (NULL: C_GetFunctionStatus)",
            "  table      2.40, 1 function (fully walked)  (NULL: C_GetFunctionStatus)",
        ],
        "{out}"
    );
}

#[test]
fn text_escapes_interface_name_quotes_and_ascii_controls() {
    let mut outcome = sample();
    let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
        unreachable!()
    };
    modules[0].interfaces[0].name_lossy = Some("quote\"\\\n\r\t\u{1b}".into());

    let out = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(out.contains(r#""quote\"\\\n\r\t\u{1b}""#), "{out:?}");
    assert!(
        !out.contains("quote\"\\\n"),
        "raw controls reached text output: {out:?}"
    );
}

#[test]
fn text_escapes_module_path_controls_while_json_preserves_them() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    const HOSTILE: &str = "/opt/p\u{1b}[2Jevil\r.so";
    let mut outcome = sample();
    let ScanOutcome::Scanned { modules, .. } = &mut outcome else {
        unreachable!()
    };
    modules[0].path = HOSTILE.into();

    let text = render_text(4242, &outcome, &PinnedObjects::empty());
    assert!(
        !text.contains('\u{1b}') && !text.contains('\r'),
        "raw controls reached text: {text:?}"
    );
    assert!(text.contains(r"\u{1b}[2Jevil\r"), "{text:?}");

    let json = render_json(4242, &outcome, &PinnedObjects::empty());
    assert_eq!(
        json["modules"][0]["path"], HOSTILE,
        "JSON keeps original bytes"
    );
    assert!(
        serde_json::to_string(&json).unwrap().contains(r"\u001b"),
        "serde escapes on the wire"
    );
}

#[test]
fn an_unavailable_scan_still_lists_the_modules_and_says_why() {
    let outcome = ScanOutcome::Unavailable {
        reason: "ptrace",
        modules: vec![ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: crate::process::ProcessViewId::for_test(0),
            mount_namespace: crate::process::MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key: key(11),
            path: "/usr/lib/softhsm/libsofthsm2.so".into(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![],
            interfaces: vec![],
        }],
        skipped: vec![],
    };
    // Concise states the refused-scan cause once, in coverage; the
    // full paragraph stays verbose-only.
    let concise = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Concise,
    );
    assert!(
        concise.contains("libsofthsm2.so"),
        "modules are known without mem: {concise}"
    );
    assert!(
        concise.contains("cannot read process memory (it needs CAP_SYS_PTRACE)"),
        "concise names the cause once: {concise}"
    );
    assert!(
        !concise.contains("table scan unavailable"),
        "concise keeps no paragraph: {concise}"
    );
    let verbose = render_text_with_verbosity(
        4242,
        &outcome,
        &PinnedObjects::empty(),
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose.contains("ptrace"),
        "the reason must be named: {verbose}"
    );
    assert!(
        verbose.contains("CAP_SYS_PTRACE") || verbose.contains("ptrace_scope"),
        "say what would fix it: {verbose}"
    );
}

#[test]
fn json_is_stable_and_carries_the_document_id() {
    let value = render_json(4242, &sample(), &PinnedObjects::empty());
    assert_eq!(value["schema"], "p11scope/inspect/v1");
    assert_eq!(value["pid"], 4242);
    assert_eq!(
        value["modules"][0]["path"],
        "/usr/lib/softhsm/libsofthsm2.so"
    );
    assert_eq!(value["modules"][0]["tables"][0]["version"], "2.40");
    assert_eq!(value["modules"][0]["tables"][0]["entries"], 1);
}
struct ImageStage {
    image: Option<crate::discovery::caller_registry::ExeIdentity>,
    start: Option<u64>,
    alive: bool,
}
impl ImageStage {
    fn new() -> Self {
        Self {
            image: Some(crate::discovery::caller_registry::ExeIdentity {
                dev: 2,
                ino: 3,
                mtime_secs: 4,
                mtime_nanos: 5,
                path: Some("/opt/alpha/python3".into()),
            }),
            start: Some(101),
            alive: true,
        }
    }
}
impl InspectImageReader for ImageStage {
    fn exe_identity(&mut self) -> Option<crate::discovery::caller_registry::ExeIdentity> {
        self.image.clone()
    }
    fn start_time(&mut self) -> Option<u64> {
        self.start
    }
    fn still_same(&mut self) -> bool {
        self.alive
    }
}
fn staged_diagnosis(
    state: &mut ImageStage,
    before_scan: impl FnOnce(&mut ImageStage),
    during_pin: impl FnOnce(&mut ImageStage),
) -> (serde_json::Value, String) {
    let result = scan_and_pin_application_with(
        state,
        |state| crate::process::Life::for_test(state.alive),
        |state| {
            before_scan(state);
            Ok(sample())
        },
        |state, _| {
            during_pin(state);
            Ok((PinnedObjects::empty(), Vec::new()))
        },
    )
    .unwrap();
    let mut json = Vec::new();
    let mut text = Vec::new();
    let (outcome, pins, application) = result;
    assert_eq!(
        emit_application_diagnosis(
            4242,
            true,
            &mut json,
            Ok((
                outcome.clone(),
                (PinnedObjects::empty(), Vec::new()),
                application.clone()
            )),
            &[],
            &[]
        )
        .unwrap(),
        0
    );
    assert_eq!(
        emit_application_diagnosis(
            4242,
            false,
            &mut text,
            Ok((outcome, pins, application)),
            &[],
            &[]
        )
        .unwrap(),
        0
    );
    (
        serde_json::from_slice(&json).unwrap(),
        String::from_utf8(text).unwrap(),
    )
}
fn assert_changed(json: &serde_json::Value, text: &str) {
    assert!(json["application"].is_null());
    assert_eq!(json["application_status"], "changed");
    assert!(text.starts_with("Unknown executable (PID 4242)"), "{text}");
    assert!(!text.contains("/opt/alpha/python3"));
    assert_eq!(
        json["modules"][0]["path"],
        "/usr/lib/softhsm/libsofthsm2.so"
    );
    assert!(text.contains("libsofthsm2.so"));
}

// Mutations caught: sampling only after scan, finishing before provider pin,
// ignoring live-pidfd exec, or discarding modules when naming is rejected.
#[test]
fn pid_inspect_exec_before_scan_with_live_pin_is_unknown() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let (json, text) = staged_diagnosis(
        &mut ImageStage::new(),
        |s| {
            s.image.as_mut().unwrap().path = Some("/opt/beta/java".into());
            s.image.as_mut().unwrap().ino = 88;
        },
        |_| {},
    );
    assert_changed(&json, &text);
}
#[test]
fn pid_inspect_exec_during_pin_is_unknown() {
    // The level is shared by all tests: another one may have set it.
    let _level =
        crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Concise);
    let (json, text) = staged_diagnosis(
        &mut ImageStage::new(),
        |_| {},
        |s| {
            s.image.as_mut().unwrap().path = Some("/opt/beta/java".into());
            s.image.as_mut().unwrap().ino = 88;
        },
    );
    assert_changed(&json, &text);
}
#[test]
fn pid_inspect_final_exe_unreadable_is_unknown() {
    let (json, text) = staged_diagnosis(&mut ImageStage::new(), |_| {}, |s| s.image = None);
    assert!(json["application"].is_null());
    assert_eq!(json["application_status"], "unavailable");
    assert!(text.starts_with("Unknown executable (PID 4242)"));
    assert_eq!(json["modules"].as_array().unwrap().len(), 1);
}

/// A check that cannot tell must not read as an end of the process.
#[test]
fn a_process_that_cannot_be_checked_is_not_said_to_have_ended() {
    let unknown = scan_and_pin_retained_with(
        &mut (),
        |_| crate::process::Life::Unknown("/proc cannot be read".into()),
        |_| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(
        unknown.unwrap_err(),
        "could not tell whether the process had ended before inspect: /proc cannot be read"
    );
    let ended = scan_and_pin_retained_with(
        &mut (),
        |_| crate::process::Life::for_test(false),
        |_| Ok(()),
        |_, _| Ok(()),
    );
    assert_eq!(ended.unwrap_err(), "the process ended before inspect");
}
