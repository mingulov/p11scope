
#[test]
fn budgets_json_publishes_departed_retention_and_late_refusals() {
    let budgets = crate::inventory_present::BudgetView {
        callers_retired: 7,
        callers_retired_with_calls: 5,
        callers_late_refused: 3,
        edges_folded: 9,
        edges_folded_entries: 144,
        departed_mech_overflow: 1,
        departed_identities_dropped: 2,
        instances_folded: 4,
        native_pair_dropped_rows: 11,
        native_pair_dropped_base: 42,
        native_pair_prune_overflow: 2,
        native_pair_fold_memory_overflow: 3,
        native_exec_prune_overflow: 1,
        ..Default::default()
    };
    let json = super::budgets_json(&budgets);
    assert_eq!(json["callers"]["retired"], 7);
    assert_eq!(json["callers"]["retired_with_calls"], 5);
    assert_eq!(json["callers"]["late_refused"], 3);
    assert_eq!(json["edges"]["folded"], 9);
    assert_eq!(json["edges"]["folded_entries"], 144);
    assert_eq!(json["instances"]["folded"], 4);
    assert_eq!(json["departed_use"]["mech_overflow"], 1);
    assert_eq!(json["departed_use"]["identities_dropped"], 2);
    assert_eq!(json["native_departed"]["pair_dropped_rows"], 11);
    assert_eq!(json["native_departed"]["pair_dropped_base"], 42);
    assert_eq!(json["native_departed"]["pair_prune_overflow"], 2);
    assert_eq!(json["native_departed"]["pair_fold_memory_overflow"], 3);
    assert_eq!(json["native_departed"]["exec_prune_overflow"], 1);
    // Additive: the existing budget rows are untouched.
    assert_eq!(json["callers"]["limit"], 0);
    assert_eq!(json["modules"]["occupied"], 0);
}

#[test]
fn owner_terminal_error_preserves_primary_and_typed_interruption() {
    let error = super::combine_semantic_terminal_errors(
        Some(anyhow::anyhow!("capture failed")),
        Err(crate::attach::CleanupInterrupted.into()),
    )
    .unwrap_err();
    assert_eq!(crate::run::failure_exit_code(&error), 130);
    assert!(!crate::run::failure_already_reported(&error));
    assert!(format!("{error:#}").contains("capture failed"));
    let error = super::combine_semantic_terminal_errors(
        None,
        Err(crate::attach::CleanupInterrupted.into()),
    )
    .unwrap_err();
    assert_eq!(crate::run::failure_exit_code(&error), 130);
    assert!(crate::run::failure_already_reported(&error));
}

#[test]
fn cgroup_stop_acceptance_inherited_fd_child() {
    if std::env::var_os("P11SCOPE_CGROUP_STOP_TEST_CHILD").is_none() {
        return;
    }
    let _state = super::CgroupDriverState::new(None, None).unwrap();
}

#[test]
fn cgroup_stop_acceptance_inherited_controller_fd_is_armed() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    let (mut controller, observer) = UnixStream::pair().unwrap();
    controller
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    controller
            .write_all(b"{\"version\":1,\"stage\":\"traversed\",\"timeout_ms\":2000,\"pid\":0,\"start_time\":0}\n")
            .unwrap();
    let fd = observer.as_raw_fd();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "inventory::tests::cgroup_stop_acceptance_inherited_fd_child",
        ])
        .env("P11SCOPE_CGROUP_STOP_TEST_CHILD", "1")
        .env("P11SCOPE_CGROUP_STOP_FD", fd.to_string());
    // Only the selected socket is inherited by this isolated test child.
    // The parent-death guard is inlined: a second pre_exec hook would
    // replace this fd-passing hook (same body as
    // `crate::fixture_guard::DieWithParent`).
    let owner = std::process::id();
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != owner as libc::pid_t {
                libc::_exit(127);
            }
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    drop(observer);
    let mut first = [0_u8; 1];
    let observed = controller.read(&mut first);
    let status = child.wait().unwrap();
    assert!(status.success(), "observer setup child failed");
    assert!(
        matches!(observed, Ok(1)) && first[0] == b'{',
        "inherited controller socket must receive an armed stage observer, got {observed:?}"
    );
}

#[test]
fn cgroup_stop_acceptance_absent_selector_performs_no_socket_io() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    let (mut controller, mut unselected) = UnixStream::pair().unwrap();
    controller.write_all(b"untouched").unwrap();
    unselected
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let fd = unselected.as_raw_fd();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "inventory::tests::cgroup_stop_acceptance_inherited_fd_child",
        ])
        .env("P11SCOPE_CGROUP_STOP_TEST_CHILD", "1")
        .env_remove("P11SCOPE_CGROUP_STOP_FD");
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert!(command.status().unwrap().success());
    let mut bytes = [0; 9];
    unselected.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"untouched");
}

#[test]
fn cgroup_stop_acceptance_malformed_or_unavailable_descriptor_refuses() {
    for value in ["1", "-1", "not-a-descriptor", "2147483647"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inventory::tests::cgroup_stop_acceptance_inherited_fd_child",
            ])
            .env("P11SCOPE_CGROUP_STOP_TEST_CHILD", "1")
            .env("P11SCOPE_CGROUP_STOP_FD", value)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "invalid descriptor {value} was accepted"
        );
    }
}

#[test]
fn cgroup_stop_acceptance_regular_file_descriptor_refuses() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let file = tempfile::tempfile().unwrap();
    let fd = file.as_raw_fd();
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "inventory::tests::cgroup_stop_acceptance_inherited_fd_child",
        ])
        .env("P11SCOPE_CGROUP_STOP_TEST_CHILD", "1")
        .env("P11SCOPE_CGROUP_STOP_FD", fd.to_string());
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert!(!command.output().unwrap().status.success());
}

use super::*;
use crate::discovery::caller_registry::{AdmissionState, ImageAuthority, ModuleInfo, ModuleKey};

/// A tempdir the event-writer trust check accepts under any umask:
/// `tempfile` honors the process umask (0775 under the default 0002),
/// and the writer refuses group-writable ancestors.
fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    dir
}

fn coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

#[test]
fn refused_multi_host_precedes_inventory_sinks_and_auto_fallback() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let dir = private_tempdir();
    let report = dir.path().join("report.json");
    let events = dir.path().join("events.jsonl");
    let diagnostics = dir.path().join("diagnostics.jsonl");
    // Only refusals that stay fatal: denied auto, and every native
    // refusal. Auto on a host without live support (EOPNOTSUPP,
    // EINVAL) falls back to the scan lane instead (see the
    // system_auto fallback tests).
    for (mode, errno) in [
        (CaptureMode::Auto, libc::EPERM),
        (CaptureMode::Native, libc::EOPNOTSUPP),
        (CaptureMode::Native, libc::EPERM),
        (CaptureMode::Native, libc::EINVAL),
    ] {
        for backend in [
            BackendSelection::Auto,
            BackendSelection::Multi,
            BackendSelection::Singles,
        ] {
            for path in [&report, &events, &diagnostics] {
                std::fs::write(path, b"keep existing sink\n").unwrap();
            }
            let attempted = std::cell::Cell::new(false);
            let mut stdout = Vec::new();
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let error = run_with_terminal_budget(
                InspectScope::System,
                &[],
                &[],
                &[],
                &[],
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                None,
                Some(&report),
                false,
                Some(&events),
                None,
                None,
                None,
                mode,
                backend,
                None,
                false,
                &|| false,
                &|| {
                    attempted.set(true);
                    false
                },
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest {
                    path: Some(&diagnostics),
                    pid_filter: None,
                    second_signal: &|| false,
                },
                None,
                &|| Err(refusal),
                None,
                None,
                false,
                false,
                false,
                None,
            )
            .unwrap_err();
            assert_eq!(
                error.downcast_ref::<MultiHostRefusal>(),
                Some(&refusal),
                "{error:#}"
            );
            assert!(!attempted.get() && stdout.is_empty());
            for path in [&report, &events, &diagnostics] {
                assert_eq!(std::fs::read(path).unwrap(), b"keep existing sink\n");
            }
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
        }
    }
}

/// D6 through the real run: a failed native startup (an error
/// return after the coordinator exists) runs the terminal drains
/// once, and so does the scan-fallback success twin.
#[test]
fn d6_failed_native_startup_runs_the_terminal_drains() {
    let dir = private_tempdir();
    for (capture, fails) in [(CaptureMode::Native, true), (CaptureMode::Auto, false)] {
        let out = dir.path().join(format!("out-{fails}.json"));
        let mut stdout = Vec::new();
        super::terminal_drains_test::take_runs();
        let result = super::native_preparation_test::with(
            |_, _, _, _| Err(anyhow::anyhow!("injected native unavailable for test")),
            || {
                run_with_terminal_budget(
                    InspectScope::Pid(std::process::id()),
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &HookRegistry::builtin(),
                    true,
                    Some(1),
                    None,
                    inventory_endpoint_budget(None).unwrap(),
                    None,
                    Some(&out),
                    false,
                    None,
                    None,
                    None,
                    None,
                    capture,
                    crate::attach::BackendSelection::Singles,
                    None,
                    false,
                    &|| false,
                    &|| false,
                    false,
                    &mut WriterStdout(&mut stdout),
                    &DashboardIo::stdio(),
                    DiagnosticRequest::disabled(),
                    None,
                    &|| Ok(crate::attach::MultiCapableHost::for_test()),
                    None,
                    None,
                    false,
                    false,
                    false,
                    None,
                )
            },
        );
        assert_eq!(result.is_err(), fails, "{capture:?}: {result:?}");
        assert_eq!(
            super::terminal_drains_test::take_runs(),
            1,
            "{capture:?}: the terminal drains run once"
        );
    }
}

#[test]
fn inventory_run_refuses_prearm_under_scan_by_name() {
    use crate::attach::BackendSelection;
    let error = super::run(
        crate::cli::ScopeArg::Pid(std::process::id()),
        &[],
        &[],
        &[],
        &[PathBuf::from("a.so")],
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        BackendSelection::Auto,
        None,
        None,
        crate::cli::IdentityBackendSelection::Auto,
        false,
        crate::cli::CallerMetadataMode::None,
        false,
        false,
        false,
        false,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("--prearm-module requires --capture auto or native"),
        "unexpected refusal: {error:#}"
    );
}

#[test]
fn inventory_run_gaps_bad_prearm_path_and_continues() {
    // Never-stop: one bad `--prearm-module` path gaps (PARTIAL) while
    // good pins continue; a valid provider is retained instead (see the
    // positive twin below). Tested at the pinning seam (no BPF).
    let scope = InventoryRunScope::Pid(std::process::id());
    let pinning = super::pin_inventory_prearm(&[PathBuf::from("/opt/p11-provider.so")], scope)
        .expect("bad prearm path gaps, siblings continue");
    assert!(pinning.proved.is_empty());
    assert_eq!(pinning.skipped.len(), 1);
    assert!(
        pinning.skipped[0]
            .reason
            .contains("prearm object unavailable"),
        "{:?}",
        pinning.skipped
    );
}

/// Never-stop: one bad path gaps while the good provider still pins
/// and retains its held file.
#[test]
fn inventory_prearm_pinning_gaps_mixed_batch_and_keeps_good_pins() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("prearm-mixed.c");
    std::fs::write(&src, "int prearm_mixed_marker;\n").unwrap();
    let provider = dir.path().join("prearm-mixed.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&provider)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let scope = InventoryRunScope::Pid(std::process::id());
    let valid = super::pin_inventory_prearm(std::slice::from_ref(&provider), scope)
        .expect("a valid provider pins");
    assert_eq!(valid.proved.len(), 1);
    assert!(
        valid.proved[0].proved.file.metadata().is_ok(),
        "proving retains the held file"
    );
    drop(valid);
    let mixed = super::pin_inventory_prearm(
        &[provider, PathBuf::from("/nonexistent-prearm-provider.so")],
        scope,
    )
    .expect("a mixed batch gaps the bad path");
    assert_eq!(mixed.proved.len(), 1);
    assert_eq!(mixed.skipped.len(), 1);
    assert!(
        mixed.skipped[0]
            .reason
            .contains("prearm object unavailable"),
        "{:?}",
        mixed.skipped
    );
}

/// Never-stop run-level twin: a mixed `--prearm-module` batch under
/// auto publishes one scope gap naming the bad path in the finished
/// inventory document while the good provider keeps its `prearm[]`
/// row (the pinning seam alone cannot see the publication).
#[test]
fn inventory_run_publishes_gap_for_bad_prearm_path_and_keeps_good_row() {
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports_for_test(dir.path());
    let bad = PathBuf::from("/nonexistent-prearm-provider.so");
    let (code, document) =
        inventory_prearm_run_json(std::process::id(), &[provider.clone(), bad], None, None);
    assert_eq!(code, 0);
    assert_scan_fallback(&document);
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter().any(|gap| {
            gap["subject"] == "inventory prearm input unavailable"
                && gap["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("/nonexistent-prearm-provider.so")
        }),
        "the bad prearm path publishes one scope gap naming it: {gaps:?}"
    );
    let rows = document["prearm"]
        .as_array()
        .expect("the unified prearm[] section");
    assert_eq!(rows.len(), 1, "only the good pin carries a row: {rows:?}");
    assert_eq!(
        rows[0]["path"].as_str().unwrap(),
        provider.to_string_lossy(),
        "the good pin keeps its row: {rows:?}"
    );
}

/// Packet 6.13 round-2 (F5): a valid `--prearm-module` under auto/native
/// pins and retains the provider instead of refusing every mode.
/// Activation is live: the proved offsets lower into the run's
/// attach set (none for the exportless fixture below) and no
/// pending-rows gap remains.
#[test]
fn inventory_run_accepts_valid_prearm_under_auto_with_activated_attach_set() {
    // A trivial provider with no standard exports: pinning succeeds,
    // retention is real, and activation holds zero proved offsets.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("prearm-valid.c");
    std::fs::write(&src, "int prearm_valid_marker;\n").unwrap();
    let provider = dir.path().join("prearm-valid.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&provider)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    // Auto falls back to scan when native is unavailable in tests;
    // the pre-arm pin must not block that fallback. The stubbed
    // preparation fails generic (not a typed host refusal), so auto
    // continues on scan.
    let out = dir.path().join("out.json");
    let mut stdout = Vec::new();
    let code = super::native_preparation_test::with(
        |_, _, _, _| Err(anyhow::anyhow!("injected native unavailable for test")),
        || {
            run_with_terminal_budget(
                InspectScope::Pid(std::process::id()),
                &[],
                &[],
                &[],
                &[provider],
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                None,
                Some(&out),
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Auto,
                crate::attach::BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| Ok(crate::attach::MultiCapableHost::for_test()),
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .expect("inventory with a valid --prearm-module under auto must not refuse");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        !gaps.iter().any(|gap| {
            gap["subject"]
                .as_str()
                .unwrap_or_default()
                .contains("pre-arm interval rows pending")
        }),
        "activation replaced the pending-rows gap: {gaps:?}"
    );
    assert_eq!(
        document["budgets"]["inventory_endpoints"]["occupied"], 0,
        "the exportless fixture proves no offsets, so the attach set holds none"
    );
}

/// Pre-arm activation fixture: a real provider .so exporting two
/// standard-name functions (proved).
fn prearm_provider_with_proved_exports_for_test(dir: &std::path::Path) -> PathBuf {
    let src = dir.join("prearm-proved.c");
    std::fs::write(
        &src,
        "unsigned long C_Initialize(void *p){(void)p;return 0;}\n\
             unsigned long C_GetFunctionList(void *l){(void)l;return 0;}\n",
    )
    .unwrap();
    let provider = dir.join("prearm-proved.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&provider)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    provider
}

#[test]
fn inventory_run_with_prearm_holds_proved_endpoints_in_the_attach_set() {
    // Production-wiring half: a full inventory run with --prearm-module
    // holds the proved offsets in the run's attach
    // set (budgets.inventory_endpoints.occupied), even when the --module
    // filter matches nothing (R2-D1-1: filtering never drops pre-arm).
    let dir = tempfile::tempdir().unwrap();
    let provider = prearm_provider_with_proved_exports_for_test(dir.path());
    let out = dir.path().join("out.json");
    let mut stdout = Vec::new();
    let code = super::native_preparation_test::with(
        |_, _, _, _| Err(anyhow::anyhow!("injected native unavailable for test")),
        || {
            run_with_terminal_budget(
                InspectScope::Pid(std::process::id()),
                &[PathBuf::from("/definitely/not/mapped-prearm-t8.so")],
                &[],
                &[],
                &[provider],
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                None,
                Some(&out),
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Auto,
                crate::attach::BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| Ok(crate::attach::MultiCapableHost::for_test()),
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .expect("inventory with --prearm-module under auto must not refuse");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["budgets"]["inventory_endpoints"]["occupied"], 2,
        "the run's attach set holds exactly the two proved offsets"
    );
}

/// Full inventory run with `--prearm-module` under auto, through the
/// production classic path with the two documented unprivileged
/// seams: the host probe answers test-eligible and native
/// preparation is stubbed unavailable, so auto deterministically
/// takes scan fallback. (The public run cannot serve here: the host
/// gate hard-refuses unprivileged auto/native before any lane
/// opens, and scan refuses pre-arm by name.) Returns the exit code
/// and the stdout JSON document.
fn inventory_prearm_run_json(
    pid: u32,
    prearm: &[PathBuf],
    duration: Option<std::time::Duration>,
    event_log: Option<&std::path::Path>,
) -> (i32, serde_json::Value) {
    let mut stdout = Vec::new();
    let code = super::native_preparation_test::with(
        |_, _, _, _| Err(anyhow::anyhow!("injected native unavailable for test")),
        || {
            run_with_terminal_budget(
                InspectScope::Pid(pid),
                &[],
                &[],
                &[],
                prearm,
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                duration,
                None,
                false,
                event_log,
                None,
                None,
                None,
                CaptureMode::Auto,
                crate::attach::BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| Ok(crate::attach::MultiCapableHost::for_test()),
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .expect("inventory with --prearm-module under auto must not refuse");
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    (code, document)
}

/// The scan-fallback gap: the lane proof. Every JSON twin asserts
/// it, so the scan-terminal watch shapes are non-vacuous — a
/// silently native run cannot pass them.
fn assert_scan_fallback(document: &serde_json::Value) {
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "native usage feed unavailable"),
        "the stubbed run takes scan fallback: {gaps:?}"
    );
}

/// The expected whole-file digest, computed in-test from the file
/// bytes, never from the pin under test.
fn sha256_of(path: &std::path::Path) -> String {
    use sha2::Digest as _;
    let bytes = std::fs::read(path).unwrap();
    p11scope_manifest::identity::hex(&sha2::Sha256::digest(bytes))
}

/// Sorted key list of a JSON object: the exact-shape half of the row
/// pins — any renamed, added or dropped key fails.
fn sorted_keys(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

/// The `tests/fixtures/discovery-lifecycle.c` provider plus its
/// acknowledged loader driver, compiled like the engine-tests
/// fixture (inventory twins need only a pid plus a mapping).
struct PrearmLifecycle {
    _dir: tempfile::TempDir,
    provider: PathBuf,
    driver: PathBuf,
}

fn compile_prearm_lifecycle() -> PrearmLifecycle {
    let dir = tempfile::tempdir().unwrap();
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.path().join("lifecycle-provider.so");
    let driver = dir.path().join("lifecycle-driver");
    for (output, extra) in [
        (
            &provider,
            &["-shared", "-fPIC", "-DDISCOVERY_LIFECYCLE_PROVIDER"][..],
        ),
        (&driver, &[][..]),
    ] {
        assert!(
            std::process::Command::new("gcc")
                .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                .args(extra)
                .arg(&source)
                .arg("-o")
                .arg(output)
                .arg("-ldl")
                .status()
                .expect("compile the owned discovery fixture")
                .success()
        );
    }
    PrearmLifecycle {
        _dir: dir,
        provider,
        driver,
    }
}

fn poll_fd_readable(fd: i32, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let timeout_ms = i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX);
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pollfd names one initialized descriptor for this process.
        let result = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
        if result > 0 {
            return true;
        }
        if result == 0 || std::time::Instant::now() >= deadline {
            return false;
        }
        assert_eq!(
            std::io::Error::last_os_error().kind(),
            std::io::ErrorKind::Interrupted,
            "poll failed"
        );
    }
}

/// The acknowledged loader behind its pre-load barrier: `READY
/// <pid>`, `L` → `LOADED <pid> <dev> <ino> 68`, `X` → clean exit.
struct PrearmBarrier {
    child: std::process::Child,
    stdout: std::process::ChildStdout,
    pid: u32,
}
