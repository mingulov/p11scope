//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use crate::fixture_guard::DieWithParent as _;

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

impl PrearmBarrier {
    fn start(driver: &std::path::Path, provider: &std::path::Path) -> Self {
        let mut child = std::process::Command::new(driver)
            .arg(provider)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("start the owned loader behind its pre-load barrier");
        let pid = child.id();
        let stdout = child.stdout.take().unwrap();
        let mut barrier = Self { child, stdout, pid };
        assert_eq!(barrier.read_ack(), format!("READY {pid}\n"));
        barrier
    }

    fn read_ack(&mut self) -> String {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let mut ack = Vec::new();
        while !ack.ends_with(b"\n") {
            assert!(
                ack.len() < 256
                    && poll_fd_readable(
                        self.stdout.as_raw_fd(),
                        std::time::Duration::from_secs(10)
                    ),
                "bounded fixture acknowledgement: {ack:?}"
            );
            let mut byte = [0];
            assert_eq!(
                self.stdout.read(&mut byte).unwrap(),
                1,
                "fixture exited before acknowledgement: {ack:?}"
            );
            ack.push(byte[0]);
        }
        String::from_utf8(ack).unwrap()
    }

    fn load(&mut self) {
        use std::io::Write as _;
        self.child.stdin.as_mut().unwrap().write_all(b"L").unwrap();
        let ack = self.read_ack();
        assert!(
            ack.starts_with(&format!("LOADED {} ", self.pid)) && ack.ends_with(" 68\n"),
            "unexpected load acknowledgement: {ack:?}"
        );
    }

    fn shutdown(&mut self) {
        use std::io::Write as _;
        if let Some(stdin) = self.child.stdin.as_mut() {
            let _ = stdin.write_all(b"X");
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for PrearmBarrier {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Inventory JSON twin: a mapped lifecycle provider pre-armed
/// before the run renders one `prearm[]` row with its file
/// identity, `mapped` and its terminal watch.
#[test]
fn inventory_prearm_mapped_renders_terminal_watch() {
    let lifecycle = compile_prearm_lifecycle();
    let mut barrier = PrearmBarrier::start(&lifecycle.driver, &lifecycle.provider);
    barrier.load();

    let (code, document) = inventory_prearm_run_json(
        barrier.pid,
        std::slice::from_ref(&lifecycle.provider),
        None,
        None,
    );
    assert_eq!(code, 0);
    assert_scan_fallback(&document);
    let rows = document["prearm"]
        .as_array()
        .expect("the unified prearm[] section");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    // Exact row shape: any renamed, added or dropped key fails.
    assert_eq!(
        sorted_keys(row),
        ["attached_at_ns", "identity", "mapped", "path", "watch"],
        "the prearm[] row keys: {row}"
    );
    assert_eq!(
        sorted_keys(&row["identity"]),
        ["device", "inode", "sha256"],
        "the identity keys: {row}"
    );
    assert_eq!(
        sorted_keys(&row["identity"]["device"]),
        ["major", "minor"],
        "the device keys: {row}"
    );

    // Operator spelling plus the pinned file's identity (the
    // mapped-device key and an independently computed digest).
    assert_eq!(
        row["path"].as_str().unwrap(),
        lifecycle.provider.to_string_lossy()
    );
    let file = p11scope_manifest::identity::open_object(&lifecycle.provider).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    assert_eq!(
        row["identity"]["device"]["major"].as_u64(),
        Some(key.device_major)
    );
    assert_eq!(
        row["identity"]["device"]["minor"].as_u64(),
        Some(key.device_minor)
    );
    assert_eq!(row["identity"]["inode"].as_u64(), Some(key.inode));
    assert_eq!(
        row["identity"]["sha256"].as_str(),
        Some(sha256_of(&lifecycle.provider).as_str()),
        "the row carries the pinned file's whole-file digest: {row}"
    );
    assert_eq!(row["mapped"], true);
    // Every production row carries a watch; the scan lane never
    // arms it, so the terminal hook ends the unarmed wait.
    assert!(row["watch"].is_object(), "a watch interval: {row}");
    assert_eq!(
        sorted_keys(&row["watch"]),
        ["ended_by", "since_ns", "state", "until_ns"],
        "no change bracket on an unchanged watch: {row}"
    );
    assert_eq!(row["watch"]["state"], "ended");
    assert_eq!(row["watch"]["ended_by"], "scope_end");
    assert!(row["watch"]["until_ns"].as_u64().unwrap() > 0);
    assert!(row["watch"]["since_ns"].is_null());
    assert!(row["watch"].get("changed").is_none());
    assert!(row["attached_at_ns"].is_null());
    assert!(row.get("unobserved_windows").is_none());
    // The proved offsets occupy attach-set endpoints (lowering
    // precedes passes); scan may hold more beside them.
    assert!(
        document["budgets"]["inventory_endpoints"]["occupied"]
            .as_u64()
            .unwrap()
            >= 1,
        "the proved offsets occupy attach-set endpoints: {}",
        document["budgets"]["inventory_endpoints"]["occupied"]
    );
    barrier.shutdown();
}

/// Inventory JSON twin: pre-arm over a scope member that maps
/// nothing renders a bounded watch that ends at scope end — no
/// attach instant, no window (its watch speaks), no guessed
/// mapping.
#[test]
fn inventory_prearm_never_mapped_renders_bounded_watch() {
    let lifecycle = compile_prearm_lifecycle();
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let (code, document) = inventory_prearm_run_json(
        child.id(),
        std::slice::from_ref(&lifecycle.provider),
        None,
        None,
    );
    assert_eq!(code, 0);
    assert_scan_fallback(&document);
    let rows = document["prearm"]
        .as_array()
        .expect("the unified prearm[] section");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    assert_eq!(row["mapped"], false);
    assert_eq!(row["watch"]["state"], "ended");
    assert_eq!(row["watch"]["ended_by"], "scope_end");
    assert!(row["watch"]["until_ns"].as_u64().unwrap() > 0);
    assert!(row["watch"]["since_ns"].is_null());
    assert!(
        row.get("unobserved_windows").is_none(),
        "never-mapped pre-arm carries no window: {row}"
    );
    assert!(row["watch"].get("changed").is_none());
    assert!(row["attached_at_ns"].is_null());
    child.kill().unwrap();
    child.wait().unwrap();
}

/// Inventory JSON positive arm: when the engine discloses
/// unobserved windows, the `prearm[]` row carries each window with
/// its exact bounds and reason. (The scan-lane twins pin the
/// absent side; the engine seam pins the windows themselves; the
/// attaching lane that joins both needs live BPF.)
#[test]
fn inventory_prearm_json_carries_unobserved_windows_verbatim() {
    use crate::discovery::engine::inventory_coordinator::PrearmReportRow;
    let row = PrearmReportRow {
        path: "/tmp/libprearm.so".into(),
        dev: (8, 1),
        ino: 4242,
        sha256: Some("row-sha".into()),
        mapped: true,
        watch: None,
        attached_at_ns: Some(900),
        unobserved_windows: Some(vec![
            crate::render::UnobservedWindow {
                start_ns: 50,
                end_ns: 900,
                reason: crate::render::UnobservedReason::PreAttach,
            },
            crate::render::UnobservedWindow {
                start_ns: 900,
                end_ns: 950,
                reason: crate::render::UnobservedReason::MappedUnattached,
            },
        ]),
    };
    let value = prearm_json(&row);
    let windows = value["unobserved_windows"]
        .as_array()
        .expect("the windows array: {value}");
    assert_eq!(windows.len(), 2, "every window: {value}");
    assert_eq!(windows[0]["start_ns"], 50);
    assert_eq!(windows[0]["end_ns"], 900);
    assert_eq!(windows[0]["reason"], "pre_attach");
    assert_eq!(windows[1]["start_ns"], 900);
    assert_eq!(windows[1]["end_ns"], 950);
    assert_eq!(windows[1]["reason"], "mapped_unattached");
}

/// Inventory JSON twin: rename-over between pin and capture end
/// keeps the pinned inode and reports the change — the `changed`
/// uncertainty bracket, the `object_changed` end, and the
/// changed-identity gap. The replacement lands mid-run
/// (`--duration` + a rename past the run's startup, sequenced off
/// the event-log prologue the pin precedes).
#[test]
fn inventory_prearm_replacement_reports_change() {
    let lifecycle = compile_prearm_lifecycle();
    let mut child = std::process::Command::new("sleep")
        .arg("60")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let file = p11scope_manifest::identity::open_object(&lifecycle.provider).unwrap();
    let old_ino = p11scope_manifest::identity::mapping_file_key(&file)
        .unwrap()
        .inode;
    drop(file);
    let events = lifecycle._dir.path().join("events.jsonl");

    let provider = lifecycle.provider.clone();
    let events_for_run = events.clone();
    let run = std::thread::spawn(move || {
        inventory_prearm_run_json(
            pid,
            std::slice::from_ref(&provider),
            Some(std::time::Duration::from_secs(5)),
            Some(&events_for_run),
        )
    });
    // Pinning precedes the event-log prologue: the `started`
    // record proves the old inode is held before the rename lands.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let log = std::fs::read_to_string(&events).unwrap_or_default();
        if log.contains("\"started\"") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the inventory run never wrote its prologue"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(50)); // ctime granularity margin
    let src = lifecycle._dir.path().join("other.c");
    std::fs::write(&src, "int g(void){return 2;}\n").unwrap();
    let other = lifecycle._dir.path().join("other.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&other)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    std::fs::rename(&other, &lifecycle.provider).unwrap();

    let (code, document) = run.join().unwrap();
    assert_eq!(code, 0);
    assert_scan_fallback(&document);
    let rows = document["prearm"]
        .as_array()
        .expect("the unified prearm[] section");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];

    assert_eq!(row["watch"]["state"], "ended");
    assert_eq!(row["watch"]["ended_by"], "object_changed");
    // Terminal clamping: the hook ends watches at the sampled stop
    // instant, and the refresh detects microseconds later, so until
    // (clamped to the first stop) precedes the detection instant.
    assert!(row["watch"]["until_ns"].as_u64().unwrap() > 0);
    assert!(
        row["watch"]["until_ns"].as_u64().unwrap()
            <= row["watch"]["changed"]["detected_ns"].as_u64().unwrap(),
        "until is clamped to the first stop: {row}"
    );
    assert_eq!(
        row["watch"]["changed"]["previous_ino"].as_u64(),
        Some(old_ino),
        "the bracket names the pinned inode: {row}"
    );
    assert!(row["watch"]["changed"]["last_ok_ns"].as_u64().unwrap() > 0);
    assert!(
        row["watch"]["changed"]["detected_ns"].as_u64().unwrap()
            >= row["watch"]["changed"]["last_ok_ns"].as_u64().unwrap(),
        "the bracket orders last-ok before detection: {row}"
    );
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory attach target changed identity"),
        "the changed-identity gap discloses the replacement: {gaps:?}"
    );
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn genuine_inventory_scan_never_requests_live_host_admission() {
    let mut stdout = Vec::new();
    let code = run_with_terminal_budget(
        InspectScope::Pid(std::process::id()),
        &[],
        &[PathBuf::from("/missing/p11scope-provider")],
        &[],
        &[],
        &[],
        &HookRegistry::builtin(),
        true,
        Some(1),
        None,
        inventory_endpoint_budget(None).unwrap(),
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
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
        &|| panic!("a genuine scan must not probe or load capture BPF"),
        None,
        None,
        false,
        false,
        false,
        None,
    )
    .unwrap();
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["observation"]["passes"], 1);
}

#[test]
fn classic_pass_publication_reclaims_pass_heap() {
    // A `--system` pass pins hundreds of module files and buffers the
    // match; publication must hand the freed peak back to the kernel,
    // or glibc retains ~200 MiB and the soak's 256 MiB bound has no
    // margin under load. The counter is process-wide (other tests may
    // also publish), so this asserts at least one reclamation.
    reset_reclaim_pass_heap_calls();
    let mut stdout = Vec::new();
    let code = run_with_terminal_budget(
        InspectScope::Pid(std::process::id()),
        &[PathBuf::from("/missing/p11scope-provider")],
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
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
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
        &|| panic!("a genuine scan must not probe or load capture BPF"),
        None,
        None,
        false,
        false,
        false,
        None,
    )
    .unwrap();
    assert_eq!(code, 0);
    assert!(
        reclaim_pass_heap_calls() >= 1,
        "a published pass reclaims its transient heap"
    );
}

#[test]
fn typed_multi_host_refusal_never_becomes_native_auto_scan_success() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    for mode in [CaptureMode::Auto, CaptureMode::Native] {
        let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
        let error = open_native_lane_with(
            mode,
            BackendSelection::Singles,
            Scope::System,
            &mut coordinator(),
            |_, _, _| Err(refusal.into()),
        )
        .err()
        .expect("host refusal must be fatal before automatic scan fallback");
        assert_eq!(
            error.downcast_ref::<MultiHostRefusal>(),
            Some(&refusal),
            "{error:#}"
        );
    }
}

/// Twins for the userns cause in the auto-PID fallback gap: detected
/// drops the grant advice (no grant inside that namespace counts for
/// BPF) while the summary carries the stable userns code into the
/// JSON `reason`; not detected keeps the grant advice when a
/// `Denied` refusal meets missing capabilities.
#[test]
fn pid_fallback_gap_names_the_userns_cause_without_grant_advice() {
    let summary = crate::attach::denied_line(
        "load p11scope's BPF programs",
        " (Operation not permitted)",
        0,
        "/usr/bin/p11scope",
        Some(false),
    );
    let reason = pid_fallback_gap_reason(true, true, Some(false), &summary);
    assert!(
        reason.contains(crate::userns::CAUSE_CODE),
        "the JSON reason carries the stable code: {reason}"
    );
    assert!(
        !reason.contains("grant the minimal capability set"),
        "no grant advice in a child userns: {reason}"
    );
    assert!(!reason.contains("sudo"), "{reason}");
    // The not-detected twin: initial and unreadable namespaces keep
    // the grant advice for a denied refusal with missing caps, and
    // keep the plain refusal otherwise.
    for init_user_ns in [Some(true), None] {
        let reason = pid_fallback_gap_reason(true, true, init_user_ns, "denied summary");
        assert!(
            reason.contains("grant the minimal capability set"),
            "{init_user_ns:?}: {reason}"
        );
        for (denied, lacking) in [(false, true), (true, false), (false, false)] {
            let reason = pid_fallback_gap_reason(denied, lacking, init_user_ns, "summary");
            assert!(
                !reason.contains("grant the minimal capability set"),
                "{init_user_ns:?} x {denied}/{lacking}: {reason}"
            );
            assert!(
                reason.contains("live capture refused (summary)"),
                "{reason}"
            );
        }
    }
}

#[test]
fn system_auto_falls_back_to_scan_on_old_kernel_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    for (stage, errno) in [
        (MultiHostStage::ProgramLoad, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::SelfLink, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::ProgramLoad, Some(libc::EINVAL)),
        (MultiHostStage::SelfLink, Some(libc::EINVAL)),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            Scope::System,
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("system auto falls back to scan on old-kernel host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let gaps: Vec<(String, String)> = coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        let (_, reason) = gaps
            .iter()
            .find(|(subject, _)| subject == "native usage feed unavailable")
            .expect("fallback records a named gap");
        assert!(
            reason.contains("call counts unavailable on this host"),
            "{reason}"
        );
    }
    for (mode, stage, errno) in [
        (
            CaptureMode::Auto,
            MultiHostStage::SelfLink,
            Some(libc::EPERM),
        ),
        (
            CaptureMode::Native,
            MultiHostStage::SelfLink,
            Some(libc::EOPNOTSUPP),
        ),
        (
            CaptureMode::Native,
            MultiHostStage::SelfLink,
            Some(libc::EINVAL),
        ),
    ] {
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let error = open_native_lane_with(
            mode,
            BackendSelection::Auto,
            Scope::System,
            &mut coordinator(),
            |_, _, _| Err(refusal.into()),
        )
        .err()
        .expect("denied/native host refusal stays fatal");
        assert_eq!(
            error.downcast_ref::<MultiHostRefusal>(),
            Some(&refusal),
            "{error:#}"
        );
    }
}

#[test]
fn pid_auto_uses_counts_gap_on_old_kernel_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    // The old-kernel wording applies on PID scope too (the PID
    // fallback below it keeps the generic wording for other
    // causes, covered by the auto_pid tests).
    let mut coordinator = coordinator();
    let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(libc::EINVAL));
    let lane = open_native_lane_with(
        CaptureMode::Auto,
        BackendSelection::Auto,
        Scope::Pid(std::process::id()),
        &mut coordinator,
        |_, _, _| Err(refusal.into()),
    )
    .expect("pid auto falls back to scan on old-kernel host refusal");
    assert!(lane.is_none(), "fallback leaves no native lane");
    coordinator.registry_mut().publish();
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    let (_, reason) = gaps
        .iter()
        .find(|(subject, _)| subject == "native usage feed unavailable")
        .expect("fallback records a named gap");
    assert!(
        reason.contains("call counts unavailable on this host"),
        "{reason}"
    );
}

#[test]
fn old_kernel_gap_names_the_host_without_scan_advice() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    // ENOSYS may be a seccomp mask rather than kernel age, so the
    // gap names the host; and a run that already fell back to scan
    // must not advise running the scan lane.
    for (stage, errno) in [
        (MultiHostStage::ProgramLoad, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::ProgramLoad, Some(libc::ENOSYS)),
        (MultiHostStage::SelfLink, Some(libc::EINVAL)),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            Scope::System,
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("system auto falls back to scan on old-kernel host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let reason = coordinator
            .registry()
            .gaps()
            .iter()
            .find(|gap| gap.subject == "native usage feed unavailable")
            .map(|gap| gap.reason.clone())
            .expect("fallback records a named gap");
        assert!(
            reason.contains("call counts unavailable on this host:"),
            "{reason}"
        );
        assert!(
            !reason.contains("inventory --capture scan"),
            "a run that already fell back must not advise scan: {reason}"
        );
    }
}

#[test]
fn cgroup_auto_falls_back_to_scan_on_old_kernel_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    use std::sync::Arc;
    // The old-kernel fallback covers every scope: a cgroup auto
    // capture on a host without live support scans with the named
    // counts gap instead of refusing.
    let root = tempfile::tempdir().unwrap();
    let dir = Arc::new(std::fs::File::open(root.path()).unwrap());
    for (stage, errno) in [
        (MultiHostStage::ProgramLoad, Some(libc::EOPNOTSUPP)),
        (MultiHostStage::SelfLink, Some(libc::EINVAL)),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let scope = Scope::Cgroup {
            id: 0,
            path: root.path().to_path_buf(),
            dir: dir.clone(),
        };
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            scope,
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("cgroup auto falls back to scan on old-kernel host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let reason = coordinator
            .registry()
            .gaps()
            .iter()
            .find(|gap| gap.subject == "native usage feed unavailable")
            .map(|gap| gap.reason.clone())
            .expect("fallback records a named gap");
        assert!(
            reason.contains("call counts unavailable on this host:"),
            "{reason}"
        );
    }
    // A denied cgroup auto capture stays fatal: a capable but
    // confined host must refuse rather than silently degrade.
    let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(libc::EPERM));
    let scope = Scope::Cgroup {
        id: 0,
        path: root.path().to_path_buf(),
        dir: dir.clone(),
    };
    let error = open_native_lane_with(
        CaptureMode::Auto,
        BackendSelection::Auto,
        scope,
        &mut coordinator(),
        |_, _, _| Err(refusal.into()),
    )
    .err()
    .expect("denied cgroup auto refusal stays fatal");
    assert_eq!(
        error.downcast_ref::<MultiHostRefusal>(),
        Some(&refusal),
        "{error:#}"
    );
}

#[test]
fn system_auto_run_falls_back_to_scan_on_unavailable_host() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(libc::EOPNOTSUPP));
    let mut stdout = Vec::new();
    let code = super::native_preparation_test::with(
        move |_, _, _, _| Err(refusal.into()),
        || {
            run_with_terminal_budget(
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
                None,
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Auto,
                BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| {
                    Err(MultiHostRefusal::for_test(
                        MultiHostStage::SelfLink,
                        Some(libc::EOPNOTSUPP),
                    ))
                },
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .expect("system auto run falls back to scan on unavailable host");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_scan_fallback(&document);
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    let gap = gaps
        .iter()
        .find(|gap| gap["subject"] == "native usage feed unavailable")
        .expect("fallback records a named gap");
    assert!(
        gap["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("call counts unavailable on this host"),
        "{}",
        gap["reason"]
    );
    assert!(document.get("modules").is_some());
    assert!(document.get("callers").is_some());
    assert!(document.get("edges").is_some());
}

/// The native lane sheds the transient startup grant once attach
/// completes, mirroring the profile/trace/run post-setup drop: a
/// multi lane drops `CAP_SYS_ADMIN`, a singles lane keeps it for
/// dynamic perf re-attach. Fails while the preparation success
/// path never drops.
#[test]
fn inventory_native_lane_sheds_transient_sys_admin_after_attach() {
    let body = pin_body(
        crate::test_support::split_sources::read("src/inventory/mod.rs"),
        "fn open_native_lane_with(",
        "\n}\n",
    )
    .expect("open_native_lane_with body");
    assert!(
        body.contains("post_setup_keep"),
        "the native lane must shed via post_setup_keep after attach"
    );
    assert!(
        body.contains("drop_to_keep"),
        "the shed must drop via drop_to_keep"
    );
    assert!(
        body.contains("AttachBackend::Multi") || body.contains("backend.backend"),
        "the shed must use the lane's actual backend (multi sheds, singles keeps)"
    );
}

/// The native lane skips its post-setup drop when the sets are
/// already at keep, like the session shed: a no-op shed must not
/// fire post-shed hooks for a capture that never shed.
#[test]
fn inventory_native_lane_skips_the_drop_when_sets_are_already_at_keep() {
    let body = pin_body(
        crate::test_support::split_sources::read("src/inventory/mod.rs"),
        "fn open_native_lane_with(",
        "\n}\n",
    )
    .expect("open_native_lane_with body");
    assert!(
        body.contains("post_setup_shed_needed"),
        "the native lane must skip a no-op post-setup shed"
    );
}

/// Item 6: an auto PID run passes the host preflight on a host-wide
/// BPF refusal (no root) and falls back to the scan lane with a named
/// gap instead of failing. System scope stays fatal (see
/// `refused_multi_host_precedes_inventory_sinks_and_auto_fallback`).
#[test]
fn auto_pid_run_passes_preflight_to_scan_on_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
    let mut stdout = Vec::new();
    let code = super::native_preparation_test::with(
        move |_, _, _, _| Err(refusal.into()),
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
                None,
                false,
                None,
                None,
                None,
                None,
                CaptureMode::Auto,
                BackendSelection::Singles,
                None,
                false,
                &|| false,
                &|| false,
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                DiagnosticRequest::disabled(),
                None,
                &|| {
                    Err(MultiHostRefusal::for_test(
                        MultiHostStage::ProgramLoad,
                        Some(libc::EACCES),
                    ))
                },
                None,
                None,
                false,
                false,
                false,
                None,
            )
        },
    )
    .expect("auto PID run falls back to scan on host refusal");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_scan_fallback(&document);
}

/// The run's `--provider-info` request reaches native
/// preparation: `open_native_lane` reads the coordinator's
/// recorded flag and passes it to the lane preparation, for
/// both values. The hook observes the value and refuses, so
/// no BPF loads; Native mode propagates the refusal.
#[test]
fn open_native_lane_threads_provider_info_from_the_coordinator() {
    use crate::attach::BackendSelection;
    use std::cell::Cell;
    use std::rc::Rc;
    for requested in [false, true] {
        let mut coordinator = coordinator();
        coordinator.set_provider_info_requested(requested);
        let observed = Rc::new(Cell::new(None::<bool>));
        let seen = observed.clone();
        let result = super::native_preparation_test::with(
            move |_, _, _, provider_info| {
                seen.set(Some(provider_info));
                Err(anyhow::anyhow!("injected native unavailable for test"))
            },
            || {
                open_native_lane(
                    CaptureMode::Native,
                    BackendSelection::Auto,
                    Scope::System,
                    &mut coordinator,
                )
            },
        );
        assert!(result.is_err(), "the hook refusal propagates");
        assert_eq!(
            observed.get(),
            Some(requested),
            "requested={requested} reaches preparation"
        );
    }
}

/// Item 6: an auto PID capture whose native preparation hits a
/// host-wide BPF refusal (no root) falls back to the scan lane with a
/// named gap instead of failing. System scope stays fatal (see the
/// test above).
#[test]
fn auto_pid_capture_falls_back_to_scan_on_host_refusal() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    let mut coordinator = coordinator();
    let refusal = MultiHostRefusal::for_test(MultiHostStage::ProgramLoad, Some(libc::EACCES));
    let lane = open_native_lane_with(
        CaptureMode::Auto,
        BackendSelection::Auto,
        Scope::Pid(std::process::id()),
        &mut coordinator,
        |_, _, _| Err(refusal.into()),
    )
    .expect("auto PID capture falls back to scan on host refusal");
    assert!(lane.is_none(), "fallback leaves no native lane");
    coordinator.registry_mut().publish();
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    let (_, reason) = gaps
        .iter()
        .find(|(subject, _)| subject == "native usage feed unavailable")
        .expect("fallback records a named gap");
    // ProgramLoad EACCES is `Unproven` (verifier-shaped): sudo cannot
    // help, so the gap carries no sudo advice.
    assert!(!reason.contains("sudo"), "{reason}");
    assert!(
        reason.starts_with("live capture refused (live capture did not start: "),
        "{reason}"
    );
}

/// Item 6: the auto PID fallback advises sudo only when the typed
/// host cause is `Denied` (sudo cannot help an old kernel or a
/// verifier-shaped refusal).
#[test]
fn auto_pid_fallback_advises_sudo_only_for_denied() {
    use crate::attach::{BackendSelection, MultiHostRefusal, MultiHostStage};
    for (stage, errno, sudo) in [
        (MultiHostStage::ProgramLoad, Some(libc::EPERM), true),
        (MultiHostStage::SelfLink, Some(libc::EACCES), true),
        (MultiHostStage::ProgramLoad, Some(libc::EACCES), false),
        (MultiHostStage::ProgramLoad, Some(libc::ENOSYS), false),
        (MultiHostStage::SelfLink, Some(libc::EINVAL), false),
        (MultiHostStage::Anchor, None, false),
    ] {
        let mut coordinator = coordinator();
        let refusal = MultiHostRefusal::for_test(stage, errno);
        let lane = open_native_lane_with(
            CaptureMode::Auto,
            BackendSelection::Auto,
            Scope::Pid(std::process::id()),
            &mut coordinator,
            |_, _, _| Err(refusal.into()),
        )
        .expect("auto PID capture falls back to scan on host refusal");
        assert!(lane.is_none(), "fallback leaves no native lane");
        coordinator.registry_mut().publish();
        let gaps: Vec<(String, String)> = coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone()))
            .collect();
        let (_, reason) = gaps
            .iter()
            .find(|(subject, _)| subject == "native usage feed unavailable")
            .expect("fallback records a named gap");
        assert_eq!(
            reason.contains("sudo"),
            sudo,
            "{stage:?}/{errno:?}: {reason}"
        );
    }
}

/// Extract one top-level function body from this file's source for the
/// wiring pin below (the uretprobe loader-contract shape).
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

/// A flavor mismatch degrades the semantic lane instead of refusing the
/// inventory: the lane never goes live, and the gap carries the plain
/// mismatch message (never the bare attachment code). Fails while the
/// lane startup skips the flavor check.
#[test]
fn semantic_lane_degrades_on_flavor_mismatch_with_plain_message() {
    let planted = crate::attach::EmbeddedFlavor {
        stubbed: !cfg!(feature = "stub-object-attributes"),
        unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
    };
    let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
    let mut coordinator = coordinator();
    let lane = super::start_semantic_lane(
        &mut coordinator,
        &Scope::Pid(std::process::id()),
        crate::attach::BackendSelection::Auto,
        false,
        false,
        None,
    );
    assert!(
        lane.as_ref().is_none_or(|lane| !lane.is_live()),
        "a flavor mismatch must not start a live lane"
    );
    coordinator.registry_mut().publish();
    let gaps: Vec<(String, String)> = coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect();
    let (_, reason) = gaps
        .iter()
        .find(|(subject, _)| subject == "semantic lane unavailable")
        .expect("a flavor mismatch must note a semantic-lane gap");
    assert!(reason.contains("stale or mismatched"), "{reason}");
    assert!(reason.contains("FULL"), "{reason}");
    assert!(reason.contains("P0"), "{reason}");
    assert!(!reason.contains("semantic_attachment_refused"), "{reason}");
    let startup = pin_body(
        crate::test_support::split_sources::read("src/inventory/mod.rs"),
        "fn start_semantic_lane(",
        "\n}\n",
    )
    .unwrap();
    assert!(
        startup.contains("checked_embedded_flavor"),
        "the flavor check runs up front in start_semantic_lane"
    );
    assert!(
        startup.contains("inventory_diagnostic"),
        "the mismatch also reaches stderr"
    );
}

#[test]
fn inventory_selected_budget_reaches_native_preparation_and_fallback() {
    use crate::attach::BackendSelection;
    for n in [1, 4097, 6531, 8192] {
        let budget = inventory_endpoint_budget(Some(n)).unwrap();
        for mode in [CaptureMode::Scan, CaptureMode::Auto, CaptureMode::Native] {
            for backend in [
                BackendSelection::Auto,
                BackendSelection::Multi,
                BackendSelection::Singles,
            ] {
                let mut coordinator = InventoryCoordinator::new_with_budget(
                    Scope::System,
                    HookRegistry::builtin(),
                    Vec::new(),
                    vec![],
                    OsProcessSource,
                    RegistryLimits::default_limits(),
                    budget,
                )
                .unwrap();
                let prepared = std::cell::Cell::new(None);
                let result = open_native_lane_with(
                    mode,
                    backend,
                    InspectScope::System,
                    &mut coordinator,
                    |scope, actual_budget, actual_backend| {
                        assert!(matches!(
                            scope,
                            crate::attach::capture::CaptureScope::System
                        ));
                        assert_eq!(actual_backend, backend);
                        prepared.set(Some(actual_budget));
                        anyhow::bail!("controlled native preparation refusal")
                    },
                );
                assert_eq!(
                    prepared.get(),
                    (mode != CaptureMode::Scan).then_some(budget)
                );
                if mode == CaptureMode::Native {
                    let error = result
                        .err()
                        .expect("forced native must refuse preparation failure");
                    assert!(error.to_string().contains("--capture native"));
                } else {
                    assert!(result.unwrap().is_none());
                }
                assert_eq!(coordinator.attach_set().budget(), budget);
                coordinator.commit_batch(false).unwrap();
                let document = render_json(&coordinator, "system", 1, 2, 0);
                assert_eq!(document["budgets"]["inventory_endpoints"]["limit"], n);
                assert_eq!(document["budgets"]["endpoints"]["limit"], 1_048_576);
            }
        }
    }
}

/// A raw verifier dump must never land in a user-visible gap reason:
/// a 267 KiB dump once broke `inventory diff` (16,384-byte per-string
/// limit). The reason names the program, the errno and the processed
/// count, points at doctor, and stays far below the diff limit; the
/// synthetic log body must not survive. Both user-visible surfaces
/// (the auto-mode gap and the native-mode error) carry the summary.
#[test]
fn native_preparation_failure_keeps_a_bounded_named_reason() {
    const MARKER: &str = "SYNTHETIC_VERIFIER_BODY_MARKER_9f3c";
    let log = format!(
        "0: R1=ctx R10=fp0\n{MARKER} {}\nprocessed 1000001 insns (limit 1000000) max_states_per_insn 1\n",
        "x".repeat(300 * 1024)
    );
    assert!(
        log.len() > 267 * 1024,
        "the synthetic log must dwarf the dump"
    );
    let failure = || {
        anyhow::Error::from(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new(log.clone()),
        })
        .context("Inventory program interface_list_worker")
        .context("preparing Inventory: LoadProgram(\"interface_list_worker\", UProbe)")
    };
    let budget = inventory_endpoint_budget(None).unwrap();
    for mode in [CaptureMode::Auto, CaptureMode::Native] {
        let mut coordinator = InventoryCoordinator::new_with_budget(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
            budget,
        )
        .unwrap();
        let result = open_native_lane_with(
            mode,
            crate::attach::BackendSelection::Auto,
            InspectScope::System,
            &mut coordinator,
            |_, _, _| Err(failure()),
        );
        let reason = match mode {
            CaptureMode::Native => {
                let error = result
                    .err()
                    .expect("forced native must refuse preparation failure");
                assert!(error.to_string().contains("--capture native"));
                format!("{error:#}")
            }
            _ => {
                assert!(result.unwrap().is_none());
                coordinator.commit_batch(false).unwrap();
                let document = render_json(&coordinator, "system", 1, 2, 0);
                document["gaps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|gap| gap["subject"] == "native usage feed unavailable")
                    .unwrap_or_else(|| panic!("{}", document["gaps"]))["reason"]
                    .as_str()
                    .unwrap()
                    .to_string()
            }
        };
        assert!(
            reason.len() < 16_384,
            "reason must fit the diff per-string limit: {} bytes",
            reason.len()
        );
        assert!(reason.contains("interface_list_worker"), "{reason}");
        assert!(reason.contains("E2BIG"), "{reason}");
        assert!(reason.contains("1000001"), "{reason}");
        assert!(reason.contains("doctor"), "{reason}");
        assert!(!reason.contains(MARKER), "raw log body leaked: {reason}");
        assert!(!reason.contains("SYNTHETIC"), "raw log body leaked");
    }
}

#[test]
fn invalid_inventory_endpoint_budget_precedes_runtime_sinks() {
    let dir = private_tempdir();
    let report = dir.path().join("report.json");
    let event_log = dir.path().join("events.jsonl");
    let diagnostics = dir.path().join("diagnostics.jsonl");
    for capture in [CaptureMode::Scan, CaptureMode::Auto, CaptureMode::Native] {
        for dashboard in [false, true] {
            let error = run(
                InspectScope::System,
                &[],
                &[],
                &[],
                &[],
                &[],
                &HookRegistry::builtin(),
                true,
                None,
                None,
                Some(131_073),
                None,
                Some(&report),
                dashboard,
                Some(&event_log),
                None,
                None,
                None,
                capture,
                crate::attach::BackendSelection::Auto,
                Some(&diagnostics),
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
                error.to_string().contains("--max-endpoints")
                    && error.to_string().contains("1-131072")
            );
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }
}

fn event_fault(kind: &'static str, after_ended: bool) -> crate::inventory_events::EventFault {
    crate::inventory_events::EventFault {
        kind,
        final_pass_only: false,
        after_ended,
        attempts: Default::default(),
    }
}

fn event_records(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn pass_event_failure_reaches_ordinary_finalization_with_and_without_report() {
    // Deterministic two-pass drive: the run stops after the second
    // pass publication (counted on this thread), so the pinned
    // count never races the run deadline against the cadence — a
    // loaded host can take seconds for one PID scan, and the old
    // 1 s cadence against an 1100 ms deadline then skipped the
    // second pass. The duration below is a pure backstop over
    // single-pass latency; the stop selects the count.
    with_inventory_test_poll_interval(Duration::from_millis(10), || {
        for with_report in [true, false] {
            reset_classic_pass_publications_for_test();
            let dir = private_tempdir();
            let events = dir.path().join("events.jsonl");
            let report = dir.path().join("report.json");
            let fault = event_fault("pass_committed", false);
            let attempts = fault.attempts.clone();
            let finalized = std::cell::Cell::new(false);
            let mut stdout = Vec::new();
            let result = run_with_terminal_inner(
                InspectScope::Pid(std::process::id()),
                &[],
                &HookRegistry::builtin(),
                true,
                None,
                None,
                Some(Duration::from_secs(30)),
                with_report.then_some(report.as_path()),
                false,
                Some(&events),
                None,
                None,
                None,
                CaptureMode::Scan,
                crate::attach::BackendSelection::Auto,
                &|| classic_pass_publications_for_test() >= 2,
                &|| {
                    finalized.set(true);
                    false
                },
                false,
                &mut WriterStdout(&mut stdout),
                &DashboardIo::stdio(),
                Some(fault),
            );
            assert!(
                finalized.get(),
                "a returned event error skipped the finalizer: {result:?}"
            );
            assert_eq!(result.unwrap(), 1);
            let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(document["observation"]["passes"], 2);
            // The retired file writer reports `failed` beside a
            // completed capture.
            assert_eq!(
                document["event_output"],
                serde_json::json!({
                    "status": "failed", "lines_lost": 0, "bytes_lost": 0,
                    "reason": "event_log_error",
                })
            );
            if with_report {
                assert_eq!(std::fs::read(&report).unwrap(), stdout);
            }
            assert_eq!(
                attempts
                    .borrow()
                    .iter()
                    .filter(|kind| *kind == "pass_committed")
                    .count(),
                1
            );
            assert!(!attempts.borrow().iter().any(|kind| kind == "ended"));
            assert_eq!(event_records(&events).first().unwrap()["kind"], "started");
        }
    })
}

#[test]
fn healthy_scan_outputs_agree_and_event_order_is_complete() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    )
    .unwrap();
    assert_eq!(result, 0);
    assert_eq!(std::fs::read(&report).unwrap(), stdout);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["event_output"],
        serde_json::json!({
            "status": "complete", "lines_lost": 0, "bytes_lost": 0, "reason": "none",
        })
    );
    let records = event_records(&events);
    assert_eq!(records.first().unwrap()["kind"], "started");
    assert_eq!(records.last().unwrap()["kind"], "ended");
    assert_eq!(
        records
            .iter()
            .filter(|record| record["kind"] == "pass_committed")
            .count(),
        1
    );
    assert_eq!(
        records
            .iter()
            .filter(|record| record["kind"] == "ended")
            .count(),
        1
    );
}

/// Sol-full F2: `-o` and `--event-log` naming one file must be refused
/// before either sink opens. The event open truncates, and finalization
/// would otherwise commit the snapshot over the finished JSONL stream
/// while both sinks report success.
#[test]
fn primary_output_collision_is_refused_before_either_sink_opens() {
    let dir = private_tempdir();
    let shared = dir.path().join("result.json");
    std::fs::write(&shared, b"existing event log\n").unwrap();
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&shared),
        false,
        Some(&shared),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    );
    assert_eq!(std::fs::read(&shared).unwrap(), b"existing event log\n");
    assert!(
        result.unwrap_err().to_string().contains("aliases"),
        "same-path report/event destinations must be refused loudly"
    );
    assert!(stdout.is_empty());
}

/// Sol-full F2: a report inside the event rotation namespace
/// (`<live>.<seq>`) would replace a retained rotation at commit.
#[test]
fn primary_output_in_rotation_namespace_is_refused_before_event_creation() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("events.jsonl.1");
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    );
    let message = result.unwrap_err().to_string();
    assert!(
        message.contains("rotation"),
        "unexpected rotation-namespace refusal: {message}"
    );
    assert!(!events.exists(), "event stream must not be created");
    assert!(!report.exists(), "report must not be created");
    assert!(stdout.is_empty());
}

/// Sol-full F2: a report hardlinked to the live event file is the same
/// collision under distinct names; the pre-existing stream survives.
#[test]
fn primary_output_hardlink_alias_is_refused_without_truncation() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    std::fs::write(&events, b"existing event log\n").unwrap();
    std::fs::hard_link(&events, &report).unwrap();
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        None,
    );
    assert_eq!(std::fs::read(&events).unwrap(), b"existing event log\n");
    assert!(
        result.unwrap_err().to_string().contains("aliases"),
        "hardlinked report/event destinations must be refused loudly"
    );
    assert!(stdout.is_empty());
}

/// Sol-full F2 validator twins: normalized spellings and rotation names
/// collide without existing files; unrelated or absent destinations pass
/// and create nothing.
#[test]
fn primary_destination_aliases_reject_collisions_and_keep_unrelated() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    validate_primary_destinations(Some(&report), Some(&events)).unwrap();
    assert!(!events.exists() && !report.exists());
    validate_primary_destinations(Some(&events), Some(&events)).unwrap_err();
    let dotted = dir.path().join("./events.jsonl");
    validate_primary_destinations(Some(&dotted), Some(&events)).unwrap_err();
    let rotated = dir.path().join("events.jsonl.2");
    validate_primary_destinations(Some(&rotated), Some(&events)).unwrap_err();
    // A non-canonical suffix is outside the rotation namespace.
    let padded = dir.path().join("events.jsonl.02");
    validate_primary_destinations(Some(&padded), Some(&events)).unwrap();
    validate_primary_destinations(None, Some(&events)).unwrap();
    validate_primary_destinations(Some(&report), None).unwrap();
    validate_primary_destinations(None, None).unwrap();
}

#[test]
fn initial_event_failure_remains_fail_fast() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    std::fs::write(&report, "old report").unwrap();
    let finalized = std::cell::Cell::new(false);
    let fault = event_fault("started", false);
    let attempts = fault.attempts.clone();
    let mut stdout = Vec::new();
    let result = run_with_terminal_inner(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
        Some(fault),
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("started append failure")
    );
    assert!(!finalized.get());
    assert!(stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "old report");
    assert_eq!(attempts.borrow().as_slice(), ["started"]);
}

/// A partial final write must disclose the exact local prefix, including
/// when the event sink has independently failed.
#[test]
fn incomplete_stdout_discloses_exact_accepted_bytes() {
    struct Prefix {
        accepted: usize,
        total: usize,
    }
    impl std::io::Write for Prefix {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.accepted == 0 {
                self.total = bytes.len();
                let n = bytes.len().min(7);
                self.accepted = n;
                Ok(n)
            } else {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let mut out = Prefix {
        accepted: 0,
        total: 0,
    };
    let result = finish_output(
        None,
        &mut EventLogState::new(None),
        &mut StreamState::new(),
        &view,
        true,
        false,
        &mut WriterStdout(&mut out),
        None,
        None,
    );
    assert_eq!(result.exit_code(), 1);
    let total = out.total;
    let mut notices = Vec::new();
    result.notices(None, &mut |s| notices.push(s.to_string()));
    assert!(
        notices.iter().any(|s| s.contains(&format!(
            "accepted 7 of {total} bytes; remaining {} not written",
            total - 7
        ))),
        "missing exact prefix account: {notices:?}"
    );
    assert!(!notices.iter().any(|s| s.contains("stdout complete")));
}

#[test]
fn scan_finalization_captures_after_loop_once() {
    use std::os::fd::AsRawFd;
    struct Recorded<'a> {
        inner: FdStdout<'a>,
        begins: usize,
    }
    impl FinalStdout for Recorded<'_> {
        fn begin_finalization(&mut self) {
            self.begins += 1;
            self.inner.begin_finalization();
        }
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            assert_eq!(
                self.begins, 1,
                "scan stdout began before/after the wrong boundary"
            );
            self.inner.write_document(bytes)
        }
    }
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut stdout = Recorded {
        inner: FdStdout::new(file.as_raw_fd(), &|| 0),
        begins: 0,
    };
    let code = run_with_writer(
        InspectScope::System,
        &[],
        &HookRegistry::builtin(),
        true,
        Some(1),
        None,
        None,
        None,
        false,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut stdout,
    )
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(stdout.begins, 1);
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(file.path()).unwrap()).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert!(document["observation"].get("lane").is_none());
}

/// A real pipe for `--event-log -` wiring tests: the event
/// writer acquires its own private description of the write end,
/// so the test's ends only close, fill and observe.
fn event_stdout_test_pipe() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd as _;
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `pipe` returned two fresh owned descriptors.
    let read = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    // SAFETY: same call, the write end.
    let write = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    (read, write)
}

#[test]
fn event_stdout_runtime_refuses_json_and_dashboard() {
    // The parser refuses these combinations; the runner repeats
    // the refusal for programmatic callers, before any sink
    // opens (no `-` file may appear).
    for (json, dashboard) in [(true, false), (false, true)] {
        let mut stdout = Vec::new();
        let error = super::run_with_writer(
            super::InspectScope::System,
            &[],
            &super::HookRegistry::builtin(),
            json,
            Some(1),
            None,
            None,
            None,
            dashboard,
            Some(std::path::Path::new("-")),
            None,
            None,
            None,
            super::CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &|| false,
            &|| false,
            false,
            &mut super::WriterStdout(&mut stdout),
        )
        .expect_err("a stdout rival beside --event-log - must fail");
        let message = format!("{error:#}");
        assert!(
            message.contains("--event-log -"),
            "the refusal names the owner: {message}"
        );
        assert!(
            !std::path::Path::new("-").exists(),
            "the refused run must not create a file named `-`"
        );
    }
}

#[test]
fn event_stdout_runtime_refuses_rotation() {
    // The parser refuses these combinations; the runner repeats
    // the refusal for programmatic callers, before any sink
    // opens (no `-` file may appear).
    for (rotate, files) in [
        (Some(1024u64), None),
        (None, Some(2usize)),
        (Some(1024), Some(2)),
    ] {
        let mut stdout = Vec::new();
        let error = super::run_with_writer(
            super::InspectScope::System,
            &[],
            &super::HookRegistry::builtin(),
            false,
            Some(1),
            None,
            None,
            None,
            false,
            Some(std::path::Path::new("-")),
            rotate,
            files,
            None,
            super::CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &|| false,
            &|| false,
            false,
            &mut super::WriterStdout(&mut stdout),
        )
        .expect_err("rotation beside --event-log - must fail");
        let message = format!("{error:#}");
        assert!(
            message.contains("--event-rotate-bytes/--event-max-files")
                && message.contains("stdout is not rotated"),
            "the refusal names the rotation conflict: {message}"
        );
        assert!(
            !std::path::Path::new("-").exists(),
            "the refused run must not create a file named `-`"
        );
    }
}

#[test]
fn event_interval_without_stream_is_refused_at_runtime() {
    // The parser refuses a cadence without a stream; the runner
    // repeats the refusal for programmatic callers, before any
    // sink opens.
    let mut stdout = Vec::new();
    let error = super::run_with_writer(
        super::InspectScope::System,
        &[],
        &super::HookRegistry::builtin(),
        false,
        Some(1),
        None,
        None,
        None,
        false,
        None,
        None,
        None,
        Some(std::time::Duration::from_secs(10)),
        super::CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        false,
        &mut super::WriterStdout(&mut stdout),
    )
    .expect_err("a cadence without --event-log must fail");
    let message = format!("{error:#}");
    assert!(
        message.contains("--event-interval requires --event-log"),
        "the refusal names the missing stream: {message}"
    );
}

#[test]
fn event_stdout_loss_surfaces_without_retiring() {
    use std::os::fd::AsRawFd as _;
    let (read, write) = event_stdout_test_pipe();
    let mut stream = super::EventLogState::new(Some(
        super::EventWriter::create_stdout_on_fd(
            write.as_raw_fd(),
            std::time::Duration::from_millis(10),
        )
        .unwrap(),
    ));
    drop(read);
    // A shed batch reports immediately, like a file transport
    // error — but the writer stays live for the next batch.
    let first = stream.attempt("pass publication", |writer| {
        writer.append("pass_committed", serde_json::json!({"pass": 0}), 100)
    });
    assert!(
        first.is_some_and(|line| line.contains("shed")),
        "a shed batch reports its loss"
    );
    assert!(
        stream.writer.is_some(),
        "a shed batch never retires the stdout sink"
    );
    let second = stream.attempt("pass publication", |writer| {
        writer.append("pass_committed", serde_json::json!({"pass": 1}), 200)
    });
    assert!(second.is_some(), "later batches keep reporting");
    assert!(stream.writer.is_some(), "the sink stays live");
}

#[test]
fn event_stdout_ended_gets_a_fresh_batch() {
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsRawFd as _;
    let (mut read, write) = event_stdout_test_pipe();
    let mut writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(200),
    )
    .unwrap();
    writer.begin_batch();
    writer
        .append("pass_committed", serde_json::json!({"pass": 0}), 100)
        .unwrap();
    // Fill the pipe with no reader draining, then expire the batch:
    // a further append sheds immediately (pipe full, no budget left).
    // Filler lines are valid JSONL the reader filters out.
    let mut filler = write.try_clone().unwrap();
    {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the fd is an open pipe end owned by the test.
        let flags = unsafe { libc::fcntl(filler.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(filler.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
    }
    let chunk = b"{\"filler\":true}\n";
    while filler.write_all(chunk).is_ok() {}
    std::thread::sleep(std::time::Duration::from_millis(250));
    writer
        .append("pass_committed", serde_json::json!({"pass": 1}), 200)
        .unwrap();
    let (shed_lines, _) = writer.stdout_lost();
    assert_eq!(shed_lines, 1, "the expired batch sheds");
    // A draining reader frees room: `ended` gets its own fresh
    // batch, so it waits for room instead of shedding on the
    // expired deadline.
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        read.read_to_end(&mut bytes).unwrap();
        bytes
    });
    drop(filler);
    writer
        .finish(serde_json::json!({"ended_ns": 300}), 300)
        .unwrap();
    let (shed_after, _) = writer.stdout_lost();
    assert_eq!(
        shed_after, 1,
        "ended rides a fresh batch, not the expired one"
    );
    drop(writer);
    drop(write);
    let bytes = reader.join().unwrap();
    let lines: Vec<serde_json::Value> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .filter(|line| !line.starts_with(b"{\"filler\""))
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    assert!(
        lines.iter().any(|line| line["kind"] == "ended"),
        "ended reached the draining reader"
    );
}

#[test]
fn event_stdout_moves_the_text_summary_to_stderr() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let (mut read, write) = event_stdout_test_pipe();
    let mut writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(50),
    )
    .unwrap();
    writer.begin_batch();
    let mut stream = super::EventLogState::new(Some(writer));
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let outcome = super::finish_output(
        None,
        &mut stream,
        &mut super::StreamState::new(),
        &view,
        false,
        false,
        &mut super::WriterStdoutWithStderr(&mut stdout, &mut stderr),
        None,
        None,
    );
    assert!(
        stdout.is_empty(),
        "stdout carries events only, never the human summary"
    );
    assert_eq!(
        stderr,
        super::render_snapshot(&view).as_bytes(),
        "the moved summary is the verbatim text document"
    );
    assert_eq!(outcome.exit_code(), 0);
    // The stream itself completed: `ended` reached the pipe with
    // zero loss.
    drop(stream);
    drop(write);
    let mut bytes = Vec::new();
    read.read_to_end(&mut bytes).unwrap();
    let lines: Vec<&str> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    assert!(!lines.is_empty());
    let ended: serde_json::Value = serde_json::from_str(lines[lines.len() - 1]).unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["stdout_lost"]["lines"], 0);
}

/// The report's `event_output` twins over one view: a drained
/// reader reads `complete` with zero loss, and an early-closed
/// reader reads `truncated` (`broken_pipe`) losing exactly the
/// lines and bytes the drained twin received.
#[test]
fn event_output_reports_the_exact_stdout_loss() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let run = |close_reader: bool| {
        let (mut read, write) = event_stdout_test_pipe();
        let mut writer = super::EventWriter::create_stdout_on_fd(
            write.as_raw_fd(),
            std::time::Duration::from_millis(50),
        )
        .unwrap();
        writer.begin_batch();
        let reader = if close_reader {
            drop(read);
            None
        } else {
            Some(std::thread::spawn(move || {
                let mut bytes = Vec::new();
                read.read_to_end(&mut bytes).unwrap();
                bytes
            }))
        };
        let mut stream = super::EventLogState::new(Some(writer));
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let outcome = super::finish_output(
            None,
            &mut stream,
            &mut super::StreamState::new(),
            &view,
            true,
            false,
            &mut super::WriterStdoutWithStderr(&mut stdout, &mut stderr),
            None,
            None,
        );
        drop(stream);
        drop(write);
        let received = reader.map(|reader| reader.join().unwrap());
        let document: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        (outcome.exit_code(), document, received)
    };
    let (rc, complete, received) = run(false);
    let received = received.unwrap();
    let lines = received.iter().filter(|byte| **byte == b'\n').count() as u64;
    assert_eq!(rc, 0);
    assert!(lines > 0, "the drained twin received the completion tail");
    assert_eq!(
        complete["event_output"],
        serde_json::json!({
            "status": "complete", "lines_lost": 0, "bytes_lost": 0, "reason": "none",
        })
    );
    let (rc, truncated, _) = run(true);
    assert_eq!(rc, 1, "measured loss fails the command");
    assert_eq!(
        truncated["event_output"],
        serde_json::json!({
            "status": "truncated",
            "lines_lost": lines,
            "bytes_lost": received.len() as u64,
            "reason": "broken_pipe",
        })
    );
    // Additive only: every other field is the drained twin's.
    let strip = |mut document: serde_json::Value| {
        document.as_object_mut().unwrap().remove("event_output");
        document
    };
    assert_eq!(strip(complete), strip(truncated));
}

/// Only the terminal `ended` line sheds: the snapshot is taken after
/// it, so it counts that one line (which no reader sees and whose own
/// `stdout_lost` cannot include itself).
#[test]
fn event_output_counts_a_shed_ended_line_alone() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let (mut read, write) = event_stdout_test_pipe();
    let writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(50),
    )
    .unwrap();
    let mut stream = super::EventLogState::new(Some(writer));
    assert_eq!(
        stream.attempt("startup", |writer| writer.append(
            "started",
            serde_json::json!({}),
            1
        )),
        None
    );
    let mut delivered = vec![0_u8; 4096];
    let n = read.read(&mut delivered).unwrap();
    assert!(
        n > 0 && delivered[n - 1] == b'\n',
        "the started line was delivered whole"
    );
    drop(read);
    stream.attempt("completion", |writer| {
        writer.finish(serde_json::json!({"passes": 0}), 2)
    });
    let output = stream.event_output().unwrap();
    assert_eq!(output["status"], "truncated");
    assert_eq!(output["lines_lost"], 1, "only `ended` shed: {output}");
    assert_eq!(output["reason"], "broken_pipe");
    let bytes = output["bytes_lost"].as_u64().unwrap();
    assert!(bytes > 1 && bytes < 4096, "{output}");
    drop(stream);
    drop(write);
}

/// No event log, no `event_output`: the field never appears in a
/// report that streamed nothing.
#[test]
fn event_output_is_absent_without_an_event_log() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let mut stream = super::EventLogState::new(None);
    let mut stdout = Vec::new();
    let outcome = super::finish_output(
        None,
        &mut stream,
        &mut super::StreamState::new(),
        &view,
        true,
        false,
        &mut super::WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert!(document.get("event_output").is_none(), "{document}");
    assert_eq!(document, super::render_json_from_presentation(&view));
}

#[test]
fn event_stdout_move_failure_is_reported_like_stdout() {
    use crate::inventory_output::StdoutFailure;
    use std::os::fd::AsRawFd as _;
    struct CancelledMove;
    impl FinalStdout for CancelledMove {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            Err(StdoutFailure {
                accepted: 3,
                total: bytes.len(),
                reason: StdoutFailureReason::Cancelled,
            })
        }
    }
    // The default `write_document_to` delegates to `write_document`,
    // so this double cancels the move exactly like a counted signal.
    let (_read, write) = event_stdout_test_pipe();
    let mut writer = super::EventWriter::create_stdout_on_fd(
        write.as_raw_fd(),
        std::time::Duration::from_millis(50),
    )
    .unwrap();
    writer.begin_batch();
    let mut stream = super::EventLogState::new(Some(writer));
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = super::Presentation::capture(&coordinator, "system", 1, 2, 1);
    let outcome = super::finish_output(
        None,
        &mut stream,
        &mut super::StreamState::new(),
        &view,
        false,
        false,
        &mut CancelledMove,
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 1);
    let total = super::render_snapshot(&view).len();
    assert!(
            outcome
                .failures()
                .iter()
                .any(|failure| failure
                    .contains("inventory stderr failed: cancelled by a later signal")),
            "the cancel names its reason: {:?}",
            outcome.failures()
        );
    assert!(
        outcome
            .failures()
            .iter()
            .any(|failure| failure.contains(&format!(
                "accepted 3 of {total} bytes; remaining {} not written",
                total - 3
            ))),
        "the cancel counts exact bytes: {:?}",
        outcome.failures()
    );
    let mut notices = Vec::new();
    outcome.notices(None, &mut |line| notices.push(line.to_string()));
    assert!(
        notices.iter().any(|line| line.contains(
            "inventory outputs: event log complete; \
                 stderr summary incomplete (may contain a prefix)"
        )),
        "the status line names the failed move: {notices:?}"
    );
}

/// One fake-clock pass through the real commit path, for totals
/// cadence tests: no threads, no sleeps, just `now_ns`. The
/// presentation carries `pass + 1` completed passes, as
/// production's `coordinator.passes()` does after pass `pass`.
fn totals_test_pass(
    writer: &mut EventWriter,
    state: &mut StreamState,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pass: u64,
    now_ns: u64,
) {
    let presentation = Presentation::capture(coordinator, "system", 1, now_ns, pass + 1);
    let report = PassReport {
        pass,
        scanned: 1,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 1,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    emit_pass_events(writer, state, &report, &presentation, now_ns).unwrap();
}

#[test]
fn event_totals_follow_a_fake_clock_cadence() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    state.totals = Some(TotalsCadence::new(
        std::time::Duration::from_secs(10),
        1_000,
    ));
    // Passes every fake second: totals land after the 10s and 20s
    // passes only, each behind its pass_committed marker.
    for pass in 1..=21u64 {
        totals_test_pass(
            &mut writer,
            &mut state,
            &coordinator,
            pass,
            1_000 + pass * 1_000_000_000,
        );
    }
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let totals: Vec<(usize, &serde_json::Value)> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line["kind"] == "totals")
        .collect();
    assert_eq!(totals.len(), 2, "totals at 10s and 20s only");
    for (_, line) in &totals {
        assert_eq!(line["schema"], "p11scope/inventory-events/v1");
    }
    assert_eq!(totals[0].1["event"]["pass"], 10);
    assert_eq!(totals[1].1["event"]["pass"], 20);
    assert_eq!(totals[0].1["event"]["passes"], 11);
    assert_eq!(totals[1].1["event"]["passes"], 21);
    for (index, line) in &totals {
        let marker = &lines[index - 1];
        assert_eq!(
            marker["kind"], "pass_committed",
            "a totals trails its pass marker"
        );
        assert_eq!(marker["event"]["pass"], line["event"]["pass"]);
    }
}

#[test]
fn event_totals_carry_the_current_report_counts() {
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("first".into(), "pass gap".into());
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let deferred = DeferredCounts {
        edge_events: 3,
        instance_events: 5,
        semantic_edge_events: 7,
        key_operation_events: 11,
    };
    let totals = crate::inventory_events::totals_payload(0, &presentation, &deferred, &writer);
    // Every section mirrors a count the report already carries.
    // `pass` trails the pass marker; `passes` counts completed passes.
    assert_eq!(totals["pass"], 0);
    assert_eq!(totals["passes"], presentation.passes);
    assert_eq!(totals["callers"], presentation.callers.len() as u64);
    assert_eq!(totals["modules"], presentation.modules.len() as u64);
    assert_eq!(totals["edges"], presentation.edges.len() as u64);
    assert_eq!(totals["instances"], presentation.instances.len() as u64);
    assert_eq!(
        totals["semantic_edges"],
        presentation.semantic_edges.len() as u64
    );
    assert_eq!(totals["gaps"], presentation.gaps.len() as u64);
    assert_eq!(totals["gaps_suppressed"], presentation.gaps_suppressed);
    assert_eq!(totals["refusals"], presentation.budgets.refusals());
    let (logical, forwarding) = crate::inventory_present::layer_entry_totals(&presentation);
    assert_eq!(totals["entries"]["logical"], logical);
    assert_eq!(totals["entries"]["forwarding"], forwarding);
    let observations = &presentation.object_observations;
    assert_eq!(totals["key_operations"]["revision"], observations.revision);
    assert_eq!(
        totals["key_operations"]["status"],
        observations.status.label()
    );
    assert_eq!(
        totals["key_operations"]["objects"],
        observations.objects.len() as u64
    );
    assert_eq!(
        totals["key_operations"]["known_rows"],
        observations.key_operations.len() as u64
    );
    assert_eq!(
        totals["key_operations"]["unknown_rows"],
        observations.unknown_key_operations.len() as u64
    );
    assert_eq!(totals["deferred"]["edge_events"], 3);
    assert_eq!(totals["deferred"]["instance_events"], 5);
    assert_eq!(totals["deferred"]["semantic_edge_events"], 7);
    assert_eq!(totals["deferred"]["key_operation_events"], 11);
    assert_eq!(totals["stream"]["rotations"], 0);
    assert_eq!(totals["stream"]["evicted_events"], 0);
    assert_eq!(totals["stream"]["evicted_bytes"], 0);
    assert_eq!(totals["stdout_lost"]["lines"], 0);
    assert_eq!(totals["stdout_lost"]["bytes"], 0);
    assert_eq!(
        totals["pending_aggregates"],
        presentation.pending_aggregate_loss
    );
}

#[test]
fn event_payloads_carry_pending_aggregates_until_the_final_flush() {
    // The event markers read the same pending-aggregate loss as
    // the text coverage line: nonzero mid-run while settled
    // aggregates await disclosure, zero after the final flush
    // discloses them. Without this a mid-run `totals` reads
    // gaps:0 while text says partial.
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    assert_eq!(
        presentation.pending_aggregate_loss, 2,
        "both aggregates stage pending"
    );
    let report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let deferred = DeferredCounts::default();
    let marker = crate::inventory_events::pass_payload(
        &report,
        &presentation,
        &presentation.object_observations,
        0,
        0,
    );
    assert_eq!(marker["pending_aggregates"], 2);
    let totals = crate::inventory_events::totals_payload(0, &presentation, &deferred, &writer);
    assert_eq!(totals["pending_aggregates"], 2);
    assert!(
        coordinator.registry_mut().stage_settled_aggregates(),
        "the final flush stages the disclosure"
    );
    coordinator.commit_batch(false).unwrap();
    let settled = Presentation::capture(&coordinator, "system", 1, 2, 2);
    assert_eq!(
        settled.pending_aggregate_loss, 0,
        "settle drains every accumulator"
    );
    let marker = crate::inventory_events::pass_payload(
        &report,
        &settled,
        &settled.object_observations,
        0,
        0,
    );
    assert_eq!(marker["pending_aggregates"], 0);
    let totals = crate::inventory_events::totals_payload(0, &settled, &deferred, &writer);
    assert_eq!(totals["pending_aggregates"], 0);
}

#[test]
fn event_totals_emit_on_stdout_sinks_too() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let (mut read, write) = event_stdout_test_pipe();
    let mut writer =
        EventWriter::create_stdout_on_fd(write.as_raw_fd(), std::time::Duration::from_millis(50))
            .unwrap();
    let mut state = StreamState::new();
    state.totals = Some(TotalsCadence::new(
        std::time::Duration::from_secs(10),
        1_000,
    ));
    totals_test_pass(
        &mut writer,
        &mut state,
        &coordinator,
        10,
        1_000 + 10_000_000_000,
    );
    drop(writer);
    drop(write);
    let mut bytes = Vec::new();
    read.read_to_end(&mut bytes).unwrap();
    let lines: Vec<serde_json::Value> = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    let totals: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|line| line["kind"] == "totals")
        .collect();
    assert_eq!(totals.len(), 1);
    assert_eq!(totals[0]["schema"], "p11scope/inventory-events/v1");
    assert_eq!(totals[0]["event"]["pass"], 10);
    assert_eq!(totals[0]["event"]["passes"], 11);
}

#[test]
fn event_totals_stay_off_without_an_interval() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    assert!(state.totals.is_none(), "totals are off by default");
    for pass in 1..=3u64 {
        totals_test_pass(
            &mut writer,
            &mut state,
            &coordinator,
            pass,
            1_000 + pass * 1_000_000_000,
        );
    }
    let body = std::fs::read_to_string(&path).unwrap();
    let kinds: Vec<String> = body
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(
        !kinds.iter().any(|kind| kind == "totals"),
        "no totals without --event-interval: {kinds:?}"
    );
}

#[test]
fn event_totals_never_emit_on_the_stop_commit() {
    // The stop commit's `ended` and the final report already
    // carry the final counts; a totals there would be noise.
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    state.totals = Some(TotalsCadence::new(
        std::time::Duration::from_secs(10),
        1_000,
    ));
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    emit_stop_events(
        &mut writer,
        &mut state,
        &[],
        1,
        &presentation,
        1_000 + 10_000_000_000,
    )
    .unwrap();
    let body = std::fs::read_to_string(&path).unwrap();
    let kinds: Vec<String> = body
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(
        !kinds.iter().any(|kind| kind == "totals"),
        "the due stop commit still emits no totals: {kinds:?}"
    );
}

#[test]
fn retired_event_failure_and_incomplete_stdout_remain_independent() {
    use crate::inventory_output::StdoutFailure;
    struct Incomplete {
        cancelled: bool,
        called: bool,
        total: usize,
    }
    impl FinalStdout for Incomplete {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.called = true;
            self.total = bytes.len();
            Err(StdoutFailure {
                accepted: 3,
                total: bytes.len(),
                reason: if self.cancelled {
                    StdoutFailureReason::Cancelled
                } else {
                    StdoutFailureReason::NoProgress
                },
            })
        }
    }
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for cancelled in [false, true] {
        for (json, silent_text) in [(true, false), (false, false), (false, true)] {
            let mut stdout = Incomplete {
                cancelled,
                called: false,
                total: 0,
            };
            let mut stream = EventLogState {
                writer: None,
                first_error: Some(
                    "p11scope: inventory event log pass publication failed: injected".into(),
                ),
                stdout_loss: None,
                stdout_requested: false,
                lost: (0, 0),
                lost_kind: None,
            };
            let result = finish_output(
                None,
                &mut stream,
                &mut StreamState::new(),
                &view,
                json,
                silent_text,
                &mut stdout,
                None,
                None,
            );
            let requested = json || !silent_text;
            assert_eq!(result.exit_code(), 1);
            assert_eq!(result.event_log_confirmed, Some(false));
            assert_eq!(result.report_committed, None);
            assert_eq!(stdout.called, requested);
            assert_eq!(result.stdout_cancelled(), requested && cancelled);
            let mut notices = Vec::new();
            result.notices(None, &mut |line| notices.push(line.to_string()));
            assert!(
                !notices
                    .iter()
                    .any(|line| line.contains("stdout complete") || line.contains("report saved"))
            );
            if requested {
                assert!(notices.iter().any(|line| line.contains(&format!(
                    "accepted 3 of {} bytes; remaining {} not written",
                    stdout.total,
                    stdout.total - 3
                ))));
                assert_eq!(result.failures.len(), 2);
                assert_eq!(
                    result
                        .stdout_result
                        .as_ref()
                        .unwrap()
                        .as_ref()
                        .unwrap_err()
                        .accepted,
                    3
                );
            } else {
                assert!(result.stdout_result.is_none());
                assert_eq!(result.failures.len(), 1);
            }
        }
    }
}

/// Requested sinks settle before stdout is allowed to acquire or cancel.
/// This remains a strict normal-host gate; output ancestor trust is intact.
#[test]
fn requested_sinks_precede_incomplete_stdout() {
    use crate::inventory_events::EventFault;
    use crate::inventory_output::StdoutFailure;
    struct Check<'a> {
        cancelled: bool,
        verify: &'a dyn Fn(&[u8]),
        called: bool,
    }
    impl FinalStdout for Check<'_> {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.called = true;
            (self.verify)(bytes);
            Err(StdoutFailure {
                accepted: 3,
                total: bytes.len(),
                reason: if self.cancelled {
                    StdoutFailureReason::Cancelled
                } else {
                    StdoutFailureReason::NoProgress
                },
            })
        }
    }
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for event_failed in [false, true] {
        for report_failed in [false, true] {
            for cancelled in [false, true] {
                for (json, silent) in [(true, false), (false, false), (false, true)] {
                    let dir = private_tempdir();
                    let report = dir.path().join("report.json");
                    let old = dir.path().join("old.json");
                    std::fs::write(&old, b"prior report").unwrap();
                    let sink = AtomicFile::create(&report).unwrap();
                    if report_failed {
                        std::os::unix::fs::symlink(&old, &report).unwrap();
                    }
                    let events = dir.path().join("events.jsonl");
                    let attempts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                    let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
                    writer.fault = Some(EventFault {
                        kind: if event_failed { "ended" } else { "never" },
                        final_pass_only: false,
                        after_ended: false,
                        attempts: attempts.clone(),
                    });
                    let verify = |bytes: &[u8]| {
                        assert!(
                            attempts.borrow().iter().any(|kind| kind == "ended"),
                            "stdout started before the requested event completion attempt"
                        );
                        if report_failed {
                            assert_eq!(std::fs::read(&old).unwrap(), b"prior report");
                            assert!(
                                std::fs::symlink_metadata(&report)
                                    .unwrap()
                                    .file_type()
                                    .is_symlink()
                            );
                        } else {
                            let committed = std::fs::read(&report).unwrap();
                            let document: serde_json::Value =
                                serde_json::from_slice(&committed).unwrap();
                            assert_eq!(document["schema"], DOC_ID);
                            if json {
                                assert_eq!(committed, bytes);
                            }
                        }
                        let kept: Vec<String> = std::fs::read_dir(dir.path())
                            .unwrap()
                            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                            .filter(|name| name.starts_with(".p11scope."))
                            .collect();
                        if report_failed {
                            // New handover contract (approved assertion
                            // change): a refused commit keeps the finished
                            // capture in its temp beside the destination,
                            // never deleted — so stdout must see the kept
                            // capture, not a disposed temp.
                            assert_eq!(
                                kept.len(),
                                1,
                                "stdout started without the refused capture kept"
                            );
                            let kept_bytes = std::fs::read(dir.path().join(&kept[0])).unwrap();
                            let kept_document: serde_json::Value =
                                serde_json::from_slice(&kept_bytes).unwrap();
                            assert_eq!(kept_document["schema"], DOC_ID);
                            if json {
                                assert_eq!(kept_bytes, bytes);
                            }
                        } else {
                            assert!(
                                kept.is_empty(),
                                "stdout started before the report attempt disposed its temp file"
                            );
                        }
                    };
                    let mut stdout = Check {
                        cancelled,
                        verify: &verify,
                        called: false,
                    };
                    let result = finish_output(
                        Some(sink),
                        &mut EventLogState::new(Some(writer)),
                        &mut StreamState::new(),
                        &view,
                        json,
                        silent,
                        &mut stdout,
                        None,
                        None,
                    );
                    let requested = json || !silent;
                    assert_eq!(stdout.called, requested);
                    assert_eq!(result.event_log_confirmed, Some(!event_failed));
                    assert_eq!(result.report_committed, Some(!report_failed));
                    assert_eq!(result.stdout_cancelled(), cancelled && requested);
                    assert_eq!(
                        result.exit_code(),
                        i32::from(requested || event_failed || report_failed)
                    );
                    let mut notices = Vec::new();
                    result.notices(None, &mut |line| notices.push(line.to_string()));
                    assert!(!notices.iter().any(|line| line.contains("stdout complete")));
                    assert_eq!(
                        notices.iter().any(|line| line.contains("report saved")),
                        !report_failed && result.exit_code() != 0
                    );
                    // New handover contract (approved assertion change):
                    // a refused commit keeps the finished capture in its
                    // temp beside the destination and names it in the -o
                    // failure line; no other failure path uses that wording.
                    if report_failed {
                        let kept: Vec<String> = std::fs::read_dir(dir.path())
                            .unwrap()
                            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                            .filter(|name| name.starts_with(".p11scope."))
                            .collect();
                        assert_eq!(kept.len(), 1, "the refused capture is kept, not deleted");
                        assert!(
                            result.failures.iter().any(|failure| {
                                failure.contains(&kept[0]) && failure.contains("report not deleted")
                            }),
                            "the -o failure names the kept temp: {:?}",
                            result.failures
                        );
                    } else {
                        assert!(
                            !result
                                .failures
                                .iter()
                                .any(|failure| failure.contains("report not deleted")),
                            "no kept temp without a refused commit: {:?}",
                            result.failures
                        );
                    }
                }
            }
        }
    }
}

/// A cancelled final stdout must not add five seconds of screen retry.
/// Only the owned child uses the PTY; the parent watchdog never resumes it.
#[test]
fn dashboard_cancelled_stdout_skips_restore_wait() {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::{Command, Stdio};
    if let Some(dir) = std::env::var_os("P11SCOPE_DASHBOARD_CANCEL_CHILD") {
        let dir = PathBuf::from(dir);
        struct Cancelled {
            begins: usize,
        }
        impl FinalStdout for Cancelled {
            fn begin_finalization(&mut self) {
                self.begins += 1;
            }
            fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
                assert_eq!(self.begins, 1);
                Err(crate::inventory_output::StdoutFailure {
                    accepted: 0,
                    total: bytes.len(),
                    reason: StdoutFailureReason::Cancelled,
                })
            }
        }
        let notices = std::fs::File::create(dir.join("notices")).unwrap();
        let account = std::rc::Rc::new(std::cell::Cell::new(None));
        let terminal = DashboardIo {
            output: 0,
            input: Some(0),
            account: Some(account.clone()),
            stderr_fd: notices.as_raw_fd(),
            stderr: StderrRoute::Leave,
        };
        let stop = || {
            assert_eq!(unsafe { libc::tcflow(0, libc::TCOOFF) }, 0);
            true
        };
        let result = run_with_terminal(
            InspectScope::System,
            &[],
            &HookRegistry::builtin(),
            true,
            Some(1),
            None,
            None,
            None,
            true,
            None,
            None,
            None,
            None,
            CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &stop,
            &|| false,
            true,
            &mut Cancelled { begins: 0 },
            &terminal,
        )
        .unwrap();
        assert_eq!(result, 1);
        let terminal = account.take().unwrap().terminal;
        assert!(terminal.restore_retried && !terminal.restored);
        std::fs::write(dir.join("finished"), b"cancelled; restore retry shed\n").unwrap();
        std::process::exit(0);
    }
    let deadline = Instant::now() + Duration::from_millis(4500);
    let dir = private_tempdir();
    let mut master = -1;
    let mut slave = -1;
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    let _master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    let mut saved = std::mem::MaybeUninit::uninit();
    assert_eq!(
        unsafe { libc::tcgetattr(slave.as_raw_fd(), saved.as_mut_ptr()) },
        0
    );
    let saved = unsafe { saved.assume_init() };
    struct Owned(std::process::Child);
    impl Drop for Owned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Owned(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inventory::tests::dashboard_cancelled_stdout_skips_restore_wait",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("P11SCOPE_DASHBOARD_CANCEL_CHILD", dir.path())
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "cancelled stdout waited for the five-second screen retry"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        status.success(),
        "dashboard cancellation child failed: {status}"
    );
    assert!(dir.path().join("finished").exists());
    let mut actual = std::mem::MaybeUninit::uninit();
    assert_eq!(
        unsafe { libc::tcgetattr(slave.as_raw_fd(), actual.as_mut_ptr()) },
        0
    );
    let actual = unsafe { actual.assume_init() };
    assert_eq!(
        actual.c_lflag, saved.c_lflag,
        "saved input termios was not restored"
    );
    assert_eq!(actual.c_cc, saved.c_cc);
    // The cell has finished while output is stopped. Resume only in owned cleanup.
    assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOON) }, 0);
}

/// Only this owned subprocess aliases stdout/stderr onto its own PTY.
/// A blocked warning must fail the parent watchdog, never be rescued into
/// a passing final-output control.
#[test]
fn namespace_warning_on_stopped_shared_pty_reaches_finalization() {
    namespace_warning_output_control(true, false);
}

#[test]
fn namespace_warning_on_stopped_shared_pty_without_report_reaches_finalization() {
    namespace_warning_output_control(false, false);
}

#[test]
fn namespace_warning_only_on_stopped_shared_pty_without_report_reaches_finalization() {
    namespace_warning_output_control(false, true);
}

fn namespace_warning_output_control(with_report: bool, isolate_progress: bool) {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::{Command, Stdio};
    if let Some(dir) = std::env::var_os("P11SCOPE_NAMESPACE_OUTPUT_CHILD") {
        let dir = PathBuf::from(dir);
        // A separate warning-only control isolates default scan progress.
        // The default-path control retains the progress diagnostics.
        if isolate_progress {
            crate::inspect_system::set_progress_lines_for_test(false);
        }
        // stdin is the owned inherited slave. The libtest banner was sent
        // to /dev/null before this child-only descriptor redirection.
        assert_eq!(unsafe { libc::dup2(0, 1) }, 1);
        assert_eq!(unsafe { libc::dup2(0, 2) }, 2);
        std::fs::write(dir.join("ready"), b"warning-path\n").unwrap();
        let report = dir.join("report.json");
        let finalized = dir.join("finalized");
        let code =
            crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), || {
                run_with_writer(
                    InspectScope::System,
                    &[],
                    &HookRegistry::builtin(),
                    true,
                    Some(1),
                    None,
                    None,
                    with_report.then_some(report.as_path()),
                    false,
                    None,
                    None,
                    None,
                    None,
                    CaptureMode::Scan,
                    crate::attach::BackendSelection::Auto,
                    &|| false,
                    &|| {
                        std::fs::write(&finalized, b"output-attempts\n").unwrap();
                        false
                    },
                    false,
                    &mut FdStdout::new(1, &|| 0),
                )
            });
        let code = match code {
            Ok(code) => code,
            Err(error) => {
                std::fs::write(dir.join("error.txt"), format!("{error:#}")).unwrap();
                2
            }
        };
        std::process::exit(code);
    }
    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    for stopped in [true, false] {
        let dir = private_tempdir();
        let deadline = Instant::now() + Duration::from_secs(9);
        let mut master_fd = -1;
        let mut slave_fd = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let mut master = unsafe { std::fs::File::from_raw_fd(master_fd) };
        let slave = unsafe { std::fs::File::from_raw_fd(slave_fd) };
        let mut attrs = unsafe { std::mem::zeroed::<libc::termios>() };
        assert_eq!(unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut attrs) }, 0);
        attrs.c_oflag &= !(libc::OPOST | libc::ONLCR);
        assert_eq!(
            unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &attrs) },
            0
        );
        if stopped {
            assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOOFF) }, 0);
        }
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let mut bytes = Vec::new();
        let mut buf = [0; 4096];
        use std::io::Read;
        let mut child = OwnedChild(Command::new(std::env::current_exe().unwrap())
                .args(["--exact", if with_report { "inventory::tests::namespace_warning_on_stopped_shared_pty_reaches_finalization" }
                    else if isolate_progress { "inventory::tests::namespace_warning_only_on_stopped_shared_pty_without_report_reaches_finalization" }
                    else { "inventory::tests::namespace_warning_on_stopped_shared_pty_without_report_reaches_finalization" },
                    "--nocapture", "--test-threads=1"])
                .env("P11SCOPE_NAMESPACE_OUTPUT_CHILD", dir.path())
                .stdin(Stdio::from(slave.try_clone().unwrap()))
                .stdout(Stdio::null()).stderr(Stdio::null()).die_with_parent().spawn().unwrap());
        let status = loop {
            if !stopped {
                while let Ok(n) = master.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buf[..n]);
                }
            }
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "namespace warning watchdog: stopped={stopped}; owned child killed/reaped on failure"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(
            dir.path().join("ready").exists(),
            "child never reached warning path"
        );
        assert_eq!(
            status.code(),
            Some(i32::from(stopped)),
            "child failure: {}",
            std::fs::read_to_string(dir.path().join("error.txt")).unwrap_or_default()
        );
        assert!(
            dir.path().join("finalized").is_file(),
            "warning path skipped output finalization"
        );
        if with_report {
            let document: serde_json::Value =
                serde_json::from_slice(&std::fs::read(dir.path().join("report.json")).unwrap())
                    .unwrap();
            assert!(
                document["gaps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|gap| gap["subject"] == "pid namespace"),
                "{document}"
            );
        }
        // Output resumes only after the observer exited. Drain the healthy
        // companion to retain the warning text; stalled success never
        // depends on this cleanup.
        if stopped {
            assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOON) }, 0);
        }
        drop(slave);
        while let Ok(n) = master.read(&mut buf) {
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        if !stopped {
            if !isolate_progress {
                // Scan-stage progress is verbose-only since CLI-1; the
                // default path's marker is the pass-0 headline.
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    text.contains("p11scope: pass 0:"),
                    "default pass headline missing: {text}"
                );
            }
            assert!(
                String::from_utf8_lossy(&bytes).contains("PID namespace"),
                "namespace warning missing: {}",
                String::from_utf8_lossy(&bytes)
            );
            if !with_report {
                let start = bytes.windows(2).position(|bytes| bytes == b"{\n").unwrap();
                let document: serde_json::Value = serde_json::from_slice(&bytes[start..]).unwrap();
                assert!(
                    document["gaps"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|gap| gap["subject"] == "pid namespace")
                );
            }
        }
        eprintln!(
            "namespace-output: stopped={stopped}, report_requested={with_report}, watchdog=false, exit={status}, output attempts finished"
        );
    }
}

#[test]
fn final_event_append_or_sync_failure_preserves_report_and_stdout() {
    for after_ended in [false, true] {
        let mut coordinator = coordinator();
        coordinator.commit_batch(false).unwrap();
        let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
        let dir = private_tempdir();
        let events = dir.path().join("events.jsonl");
        let report = dir.path().join("report.json");
        let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
        let fault = event_fault("ended", after_ended);
        let attempts = fault.attempts.clone();
        writer.fault = Some(fault);
        let mut stdout = Vec::new();
        let result = finish_output(
            Some(AtomicFile::create(&report).unwrap()),
            &mut EventLogState::new(Some(writer)),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            None,
        );
        assert_eq!(result.exit_code(), 1);
        assert_eq!(result.event_log_confirmed, Some(false));
        assert_eq!(result.report_committed, Some(true));
        assert_eq!(result.stdout_result.as_ref().map(Result::is_ok), Some(true));
        assert_eq!(result.failures.len(), 1);
        assert!(result.failures[0].contains("event log completion"));
        assert!(
            report.exists(),
            "closing event failure discarded -o: {result:?}"
        );
        assert_eq!(std::fs::read(report).unwrap(), stdout);
        // Both the `ended` append and the sync fault retire the
        // writer: the snapshot after the tail says `failed`.
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            document["event_output"],
            serde_json::json!({
                "status": "failed", "lines_lost": 0, "bytes_lost": 0,
                "reason": "event_log_error",
            }),
            "after_ended={after_ended}"
        );
        assert_eq!(
            attempts
                .borrow()
                .iter()
                .filter(|kind| *kind == "ended")
                .count(),
            1
        );
        assert_eq!(
            event_records(&events)
                .iter()
                .filter(|record| record["kind"] == "ended")
                .count(),
            usize::from(after_ended)
        );
    }
}

struct BrokenStdout {
    writes: usize,
}
impl std::io::Write for BrokenStdout {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "injected stdout failure",
        ))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn report_commit_failure_preserves_destination_and_completes_other_sinks() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report = dir.path().join("report.json");
    let old = dir.path().join("old.json");
    std::fs::write(&old, "old report").unwrap();
    let sink = AtomicFile::create(&report).unwrap();
    std::os::unix::fs::symlink(&old, &report).unwrap();
    let events = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
    let mut stdout = Vec::new();
    let result = finish_output(
        Some(sink),
        &mut EventLogState::new(Some(writer)),
        &mut StreamState::new(),
        &presentation,
        true,
        false,
        &mut WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(result.exit_code(), 1);
    assert_eq!(result.event_log_confirmed, Some(true));
    assert_eq!(result.report_committed, Some(false));
    assert_eq!(result.stdout_result.as_ref().map(Result::is_ok), Some(true));
    let mut notices = Vec::new();
    result.notices(None, &mut |line| notices.push(line.to_string()));
    assert!(notices.iter().any(|line| line.contains("-o report failed")));
    assert!(!notices.iter().any(|line| line.contains("report saved")));
    assert!(
        !stdout.is_empty(),
        "report failure suppressed stdout: {result:?}"
    );
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "old report");
    assert!(
        std::fs::symlink_metadata(&report)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(event_records(&events).last().unwrap()["kind"], "ended");
    // New handover contract (approved assertion change): a final-name
    // security refusal keeps the finished capture in its temp beside
    // the destination — never deleted, without a recovery-dir
    // fallback — and names it in the -o failure line.
    let kept: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".p11scope."))
        .collect();
    assert_eq!(kept.len(), 1, "the refused capture is kept, not deleted");
    assert_eq!(
        std::fs::read(dir.path().join(&kept[0])).unwrap(),
        stdout,
        "the kept temp holds the finished capture"
    );
    assert!(
        result
            .failures
            .iter()
            .any(|failure| failure.contains(&kept[0]) && failure.contains("report not deleted")),
        "the -o failure names the kept temp: {:?}",
        result.failures
    );
}

#[test]
fn event_and_stdout_failures_still_commit_the_report() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report = dir.path().join("report.json");
    let events = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
    writer.fault = Some(event_fault("ended", false));
    let mut stdout = BrokenStdout { writes: 0 };
    let result = finish_output(
        Some(AtomicFile::create(&report).unwrap()),
        &mut EventLogState::new(Some(writer)),
        &mut StreamState::new(),
        &presentation,
        true,
        false,
        &mut WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(result.exit_code(), 1);
    assert_eq!(result.event_log_confirmed, Some(false));
    assert_eq!(result.report_committed, Some(true));
    assert_eq!(
        result.stdout_result.as_ref().map(Result::is_ok),
        Some(false)
    );
    assert_eq!(result.failures.len(), 2);
    assert!(result.failures[0].contains("event log completion"));
    assert!(result.failures[1].contains("stdout failed"));
    let mut notices = Vec::new();
    result.notices(None, &mut |line| notices.push(line.to_string()));
    assert!(notices.iter().any(|line| line.contains("report saved")));
    assert!(
        report.exists(),
        "two sink errors suppressed the report: {result:?}"
    );
    assert!(stdout.writes > 0);
}

#[test]
fn returned_stdout_failure_exits_nonzero_with_healthy_event_and_report() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    let finalized = std::cell::Cell::new(false);
    let mut stdout = BrokenStdout { writes: 0 };
    let result = run_with_terminal(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
    );
    assert_eq!(result.unwrap(), 1);
    assert!(finalized.get());
    assert!(stdout.writes > 0);
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert_eq!(event_records(&events).last().unwrap()["kind"], "ended");
}

#[test]
fn dashboard_retries_restore_after_output_failure() {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: valid output pointers; defaults create an owned PTY pair.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    // SAFETY: openpty returned two distinct owned descriptors.
    let _master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    // SAFETY: the PTY is owned by this test; only its flow is stopped.
    assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOOFF) }, 0);
    struct ResumeThenFail(i32);
    impl std::io::Write for ResumeThenFail {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            // SAFETY: this is the owned PTY, kept live through the run.
            assert_eq!(unsafe { libc::tcflow(self.0, libc::TCOON) }, 0);
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected stdout failure",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let account = std::rc::Rc::new(std::cell::Cell::new(None));
    let dir = private_tempdir();
    let notices = std::fs::File::create(dir.path().join("notices")).unwrap();
    let terminal = DashboardIo {
        output: slave.as_raw_fd(),
        input: None,
        account: Some(account.clone()),
        stderr_fd: notices.as_raw_fd(),
        stderr: StderrRoute::Leave,
    };
    let result = run_with_terminal(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        true,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| true,
        &|| false,
        true,
        &mut WriterStdout(&mut ResumeThenFail(slave.as_raw_fd())),
        &terminal,
    );
    let account = account
        .take()
        .expect("output failure skipped dashboard cleanup accounting");
    assert_eq!(result.unwrap(), 1);
    assert!(account.terminal.restore_retried);
    assert!(account.terminal.restored);
    let notices = std::fs::read_to_string(dir.path().join("notices")).unwrap();
    assert!(
        notices.contains("; screen restored; service ticks"),
        "final accounting preceded output/restore: {notices}"
    );
}

/// B2: the observation deadline never panics. A window that
/// overflows the clock degrades to no deadline (the classic wait's
/// `checked_add` shape in `run.rs`); a plain `Instant::now() +
/// window` would panic on `u64::MAX` here.
#[test]
fn an_overflowing_duration_degrades_to_no_deadline_without_panicking() {
    assert_eq!(deadline_for_duration(None), None);
    let end = deadline_for_duration(Some(Duration::from_secs(60)))
        .expect("a bounded window has a deadline");
    assert!(end > Instant::now());
    assert_eq!(
        deadline_for_duration(Some(Duration::from_secs(u64::MAX))),
        None,
        "an overflowing window degrades instead of panicking"
    );
    assert!(unbounded_dashboard_deadline() > Instant::now());
}

/// F4 (review): `inventory --system` outside the agreeing numbering
/// carries a scope-level gap in `gaps[]`, not just the field; an
/// agreeing numbering stages nothing.
#[test]
fn a_mismatched_numbering_is_a_scope_level_gap() {
    use crate::pidns::{ObserverPidNs, PidNumbering, ProcView};
    let mut quiet = coordinator();
    stage_numbering_gap(&mut quiet, &PidNumbering::agreeing());
    quiet.registry_mut().publish();
    assert!(
        render_json(&quiet, "system", 1, 2, 1)["gaps"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for numbering in [
        PidNumbering {
            observer: ObserverPidNs::Nested,
            proc_view: ProcView::Own,
        },
        PidNumbering {
            observer: ObserverPidNs::Initial,
            proc_view: ProcView::Foreign("/proc/self: gone".into()),
        },
    ] {
        let mut coordinator = coordinator();
        stage_numbering_gap(&mut coordinator, &numbering);
        coordinator.registry_mut().publish();
        let document = render_json(&coordinator, "system", 1, 2, 1);
        let gaps = document["gaps"].as_array().unwrap();
        assert_eq!(gaps.len(), 1, "{document}");
        assert_eq!(gaps[0]["subject"], "pid namespace");
        assert_eq!(gaps[0]["caller"], serde_json::Value::Null);
        assert!(
            gaps[0]["reason"]
                .as_str()
                .unwrap()
                .contains("pid_namespace")
        );
    }
}

/// DR-RETRO-PIDNS-1 (review P4) and PIDNS-2 (review 5): the library
/// itself refuses a mismatched `inventory --pid` before anything is
/// scanned, and `inventory --system` publishes the numbering gap from
/// the observer's real `numbering()`, not a fixture.
#[test]
fn a_nested_observer_refuses_inventory_pid_and_gaps_inventory_system() {
    use crate::pidns::test_seam::{nested, with_numbering};
    let hooks = HookRegistry::builtin();
    let run = |scope: InspectScope, out: &mut Vec<u8>| {
        run_with_writer(
            scope,
            &[],
            &hooks,
            true,
            Some(1),
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            crate::cli::CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &|| false,
            &|| false,
            false,
            &mut WriterStdout(out),
        )
    };
    let mut out = Vec::new();
    let pid = std::process::id();
    let error = with_numbering(nested(), || run(InspectScope::Pid(pid), &mut out)).unwrap_err();
    assert!(error.is::<crate::pidns::NumberingMismatch>(), "{error:#}");
    assert!(
        format!("{error:#}").starts_with(&format!(
            "pid-namespace-mismatch: refusing inventory --pid {pid}:"
        )),
        "{error:#}"
    );
    assert!(out.is_empty(), "a refused inventory printed a document");

    let gap_subjects = |out: &[u8]| -> Vec<String> {
        let document: serde_json::Value = serde_json::from_slice(out).unwrap();
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|gap| gap["subject"].as_str().unwrap_or_default().to_string())
            .collect()
    };
    let mut out = Vec::new();
    with_numbering(nested(), || run(InspectScope::System, &mut out)).unwrap();
    assert!(
        gap_subjects(&out)
            .iter()
            .any(|subject| subject == "pid namespace"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    let mut out = Vec::new();
    with_numbering(crate::pidns::PidNumbering::agreeing(), || {
        run(InspectScope::System, &mut out)
    })
    .unwrap();
    assert!(
        !gap_subjects(&out)
            .iter()
            .any(|subject| subject == "pid namespace"),
        "an agreeing observer staged a numbering gap"
    );
}

#[test]
fn json_document_carries_the_exact_schema_id_and_clock_basis() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 120, 1);
    assert_eq!(document["schema"], "p11scope/inventory/v1");
    assert_eq!(document["scope"], "pid:7");
    assert_eq!(document["clock"]["basis"], "CLOCK_MONOTONIC");
    assert_eq!(document["clock"]["unit"], "ns");
    assert_eq!(document["observation"]["passes"], 1);
    assert_eq!(document["observation"]["usage_feed"], false);
    assert_eq!(document["callers"].as_array().unwrap().len(), 1);
    assert_eq!(document["callers"][0]["id"], caller.label());
    assert_eq!(document["callers"][0]["image"]["authority"], "scan_pinned");
    assert_eq!(document["modules"].as_array().unwrap().len(), 1);
    assert_eq!(document["modules"][0]["paths"][0], "/lib/a.so");
    assert_eq!(
        document["edges"][0]["entries"]["observation"],
        "unknown (usage observation unavailable)"
    );
    assert_eq!(document["edges"][0]["entries"]["count"], 0);
    // Mappings are never reported as observed calls.
    assert!(document["edges"][0]["entries"]["last_seen_ns"].is_null());
    // The scan lane binds no native witness (Task 6 C4).
    assert_eq!(
        document["observation"]["native_witnesses"],
        serde_json::json!({
            "rows": 0, "bound": 0, "unbound": 0, "pending": 0, "integrity": 0,
            "unbound_reasons": {},
            "placement": {"edge": 0, "module": 0, "ambiguous": 0, "unresolved": 0},
            "unbound_images": 0, "unbound_images_saturated": false,
            "identity_unavailable": 0, "identity_budget_exhausted": false,
        })
    );
    assert!(document["modules"][0]["unbound_use"].is_null());
    assert!(document["budgets"]["native_preadmission"].is_null());
    // An unbound witness renders as module-level use with its reason,
    // and the census renders the unbound ratio's inputs.
    coordinator.registry_mut().note_unbound_witness(
        vec![key],
        110,
        crate::discovery::native_binding::UnboundReason::BeforeAdmission,
        0,
    );
    let mut census = crate::discovery::native_binding::BindingCensus {
        rows: 3,
        bound: 1,
        pending: 1,
        ..Default::default()
    };
    census.unbound.insert(
        crate::discovery::native_binding::UnboundReason::BeforeAdmission,
        1,
    );
    coordinator.registry_mut().note_witness_census(census);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"],
        serde_json::json!({"first_ns": 110, "rows": 1, "reasons": {"before_admission": 1}, "entries": 0, "images": 0, "images_saturated": false, "pids": [], "pids_dropped": 0, "executables": []})
    );
    assert_eq!(
        document["observation"]["native_witnesses"],
        serde_json::json!({
            "rows": 3, "bound": 1, "unbound": 1, "pending": 1, "integrity": 0,
            "unbound_reasons": {"before_admission": 1},
            "placement": {"edge": 0, "module": 1, "ambiguous": 0, "unresolved": 0},
            "unbound_images": 0, "unbound_images_saturated": false,
            "identity_unavailable": 0, "identity_budget_exhausted": false,
        })
    );
    assert!(
        document["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|gap| gap["subject"] == "used by an unidentified caller image"),
        "{}",
        document["gaps"]
    );
}

#[test]
fn json_unbound_use_carries_folded_entry_counts() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // A short-lived image used the module 744 times and exited before
    // any poll could bind it; the row stays unbound (no_live_caller).
    coordinator.registry_mut().note_unbound_witness(
        vec![key],
        110,
        crate::discovery::native_binding::UnboundReason::NoLiveCaller,
        744,
    );
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["entries"], 744,
        "unbound entry counts fold to the module: {}",
        document["modules"][0]["unbound_use"]
    );
}

#[test]
fn text_module_detail_states_unbound_entry_lower_bound() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // Same short-lived unbound row as the JSON twin above.
    coordinator.registry_mut().note_unbound_witness(
        vec![key],
        110,
        crate::discovery::native_binding::UnboundReason::NoLiveCaller,
        744,
    );
    coordinator.commit_batch(false).unwrap();
    // The module-detail statement lives in verbose Details; the concise
    // summary states the same bound as unattributed-use calls (pinned by
    // the singular/plural summary twins).
    let text = render_text_with_verbosity(
        &coordinator,
        "pid:7",
        90,
        130,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        text.contains("unidentified use: at least 744 entries observed (1 caller image)"),
        "module detail states the unbound lower bound:\n{text}"
    );
}

#[test]
fn text_module_detail_omits_unidentified_use_for_identified_caller_rows() {
    use crate::discovery::caller_registry::tests::ScriptedSource;
    let source = ScriptedSource::default();
    source.spawn(7, 500);
    source.spawn(8, 600);
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        source,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let bound = coordinator
        .adapter_mut()
        .admit(7, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let mapped = coordinator
        .adapter_mut()
        .admit(8, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    // The module registers through the mapped caller only, so the
    // bound caller's witness row has no mapping edge to it: its
    // caller is identified and the gap names it.
    coordinator.registry_mut().note_mapping(
        mapped,
        8,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator
        .registry_mut()
        .note_bound_witness(bound, vec![key], 110);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["reasons"],
        serde_json::json!({"no_mapping_edge": 1}),
        "identified-caller row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    assert_eq!(document["modules"][0]["unbound_use"]["entries"], 0);
    let text = render_text_with_verbosity(
        &coordinator,
        "pid:7",
        90,
        130,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("/lib/a.so"), "module detail renders:\n{text}");
    assert!(
        !text.contains("unidentified use"),
        "identified-caller rows are not unidentified use:\n{text}"
    );
}

#[test]
fn text_module_detail_omits_unidentified_use_for_a_zero_entry_bound() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    // An unbound row that held no entries at drop: the record exists
    // but its lower bound carries no information.
    coordinator.registry_mut().note_unbound_witness(
        vec![key],
        110,
        crate::discovery::native_binding::UnboundReason::NoLiveCaller,
        0,
    );
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["reasons"],
        serde_json::json!({"no_live_caller": 1}),
        "unbound row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        !text.contains("unidentified use"),
        "a zero lower bound states nothing:\n{text}"
    );
}

#[test]
fn text_summary_states_unattributed_use_totals() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    for (ino, sha, path) in [
        (11u64, "sha0011", "/lib/a.so"),
        (12u64, "sha0012", "/lib/b.so"),
    ] {
        let key = ModuleKey::physical(8, 1, ino, Some(sha.into()), path);
        coordinator.registry_mut().note_mapping(
            caller,
            pid,
            ModuleInfo {
                path: path.into(),
                key: key.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("mountinfo".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(2),
                admission_reasons: Vec::new(),
            },
            100,
        );
    }
    let key_a = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    let key_b = ModuleKey::physical(8, 1, 12, Some("sha0012".into()), "/lib/b.so");
    coordinator.registry_mut().note_unbound_witness(
        vec![key_a],
        110,
        crate::discovery::native_binding::UnboundReason::NoLiveCaller,
        744,
    );
    coordinator.registry_mut().note_unbound_witness(
        vec![key_b.clone()],
        111,
        crate::discovery::native_binding::UnboundReason::NoLiveCaller,
        100,
    );
    coordinator.registry_mut().note_unbound_witness(
        vec![key_b],
        112,
        crate::discovery::native_binding::UnboundReason::BeforeAdmission,
        56,
    );
    coordinator.commit_batch(false).unwrap();
    let text = render_text_with_verbosity(
        &coordinator,
        "pid:7",
        90,
        130,
        2,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(text.contains("/lib/a.so"), "both modules render:\n{text}");
    assert!(text.contains("/lib/b.so"), "both modules render:\n{text}");
    let line = "unattributed use: at least 900 calls in 3 witness rows never bound to a caller";
    assert!(text.contains(line), "summary states the totals:\n{text}");
    let lines: Vec<_> = text.lines().collect();
    let coverage = lines
        .iter()
        .position(|candidate| candidate.starts_with("coverage:"))
        .expect("coverage line renders");
    let summary = lines
        .iter()
        .position(|candidate| candidate.contains("unattributed use:"))
        .expect("summary line renders");
    let details = lines
        .iter()
        .position(|candidate| candidate.starts_with("Details:"))
        .expect("details tail renders");
    assert!(
        coverage < summary && summary < details,
        "the hint sits in the summary head, ahead of the edge list:\n{text}"
    );
}

#[test]
fn text_summary_states_a_single_unattributed_row_in_singular() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator.registry_mut().note_unbound_witness(
        vec![key],
        110,
        crate::discovery::native_binding::UnboundReason::NoLiveCaller,
        744,
    );
    coordinator.commit_batch(false).unwrap();
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        text.contains("unattributed use: at least 744 calls in 1 witness row never bound"),
        "singular row renders:\n{text}"
    );
}

#[test]
fn text_summary_omits_unattributed_use_for_a_zero_entry_bound() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator.registry_mut().note_unbound_witness(
        vec![key],
        110,
        crate::discovery::native_binding::UnboundReason::NoLiveCaller,
        0,
    );
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["rows"], 1,
        "unbound row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        !text.contains("unattributed use:"),
        "a zero lower bound states nothing:\n{text}"
    );
}

#[test]
fn text_summary_omits_unattributed_use_for_identified_caller_rows() {
    use crate::discovery::caller_registry::tests::ScriptedSource;
    let source = ScriptedSource::default();
    source.spawn(7, 500);
    source.spawn(8, 600);
    let mut coordinator = InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        source,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let bound = coordinator
        .adapter_mut()
        .admit(7, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let mapped = coordinator
        .adapter_mut()
        .admit(8, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        mapped,
        8,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator
        .registry_mut()
        .note_bound_witness(bound, vec![key], 110);
    coordinator.commit_batch(false).unwrap();
    let document = render_json(&coordinator, "pid:7", 90, 130, 2);
    assert_eq!(
        document["modules"][0]["unbound_use"]["reasons"],
        serde_json::json!({"no_mapping_edge": 1}),
        "identified-caller row recorded: {}",
        document["modules"][0]["unbound_use"]
    );
    let text = render_text(&coordinator, "pid:7", 90, 130, 2);
    assert!(
        !text.contains("unattributed use:"),
        "identified-caller rows are attributed, never unattributed:\n{text}"
    );
}

#[test]
fn the_stop_line_reads_as_one_sentence() {
    let line = stop_line(&lane_summary(
        crate::inventory_capture::Retirement::Unsettled("budget passed".into()),
    ));
    assert_eq!(
        line,
        format!(
            "p11scope: native capture stopped after 2 passes: 4 endpoints attached \
                 (per-offset links), 0 failed; retirement unsettled: budget passed; settlement {}",
            crate::inventory_capture::SETTLEMENT
        )
    );
    assert!(!line.contains("  "), "{line}");
}

#[test]
fn the_stop_line_names_an_unproven_info_teardown() {
    let cleanup = crate::attach::capture::CleanupSummary {
        attempted: 4,
        closed: 4,
        info_teardown_unproven: true,
        info_scrub_error: Some("scrub refused: links retained".into()),
        ..Default::default()
    };
    let line = stop_line(&lane_summary(crate::inventory_capture::Retirement::Closed(
        cleanup,
    )));
    assert!(
        line.contains("info teardown unproven"),
        "the stop line names the unproven teardown: {line}"
    );
    assert!(
        line.contains("scrub refused: links retained"),
        "the stop line carries the concrete refusal: {line}"
    );
    assert!(!line.contains("  "), "{line}");
}

fn lane_summary(retirement: crate::inventory_capture::Retirement) -> LaneSummary {
    LaneSummary {
        backend: crate::inventory_capture::LaneBackend::singles(),
        retirement,
        passes: 2,
        attached: 4,
        failed: 0,
        lifecycle: crate::inventory_capture::LifecycleTally {
            records: 40,
            ring_loss: 3,
            malformed: 0,
            failed_quanta: 0,
            recovery_rescans: 1,
        },
        lifecycle_high_water_bytes: None,
    }
}

/// D3d: a system document discloses the sweep identity backend
/// and its finite fallback in `-o` and on stdout alike (exact
/// bytes); without identity the key is absent.
#[test]
fn d3d_system_document_discloses_identity_backend_and_fallback() {
    use crate::inspect_system::{IdentityBackend, IdentitySummary};
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for (summary, backend, fallback) in [
        (
            IdentitySummary {
                backend: IdentityBackend::Userspace,
                fallback: None,
            },
            "userspace",
            serde_json::Value::Null,
        ),
        (
            IdentitySummary {
                backend: IdentityBackend::Kernel,
                fallback: None,
            },
            "kernel",
            serde_json::Value::Null,
        ),
        (
            IdentitySummary {
                backend: IdentityBackend::Kernel,
                fallback: Some("below_threshold".into()),
            },
            "kernel",
            serde_json::json!("below_threshold"),
        ),
        (
            IdentitySummary {
                backend: IdentityBackend::Userspace,
                fallback: Some("no_btf".into()),
            },
            "userspace",
            serde_json::json!("no_btf"),
        ),
    ] {
        let dir = private_tempdir();
        let out = dir.path().join("doc.json");
        let sink = AtomicFile::create(&out).unwrap();
        let mut stdout = Vec::new();
        assert_eq!(
            finish_output(
                Some(sink),
                &mut EventLogState::new(None),
                &mut StreamState::new(),
                &presentation,
                true,
                false,
                &mut WriterStdout(&mut stdout),
                None,
                Some(&summary),
            )
            .exit_code(),
            0
        );
        let file = std::fs::read(&out).unwrap();
        assert_eq!(file, stdout, "-o and stdout agree for {backend}/{fallback}");
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let identity = &document["observation"]["identity"];
        assert_eq!(identity["backend"], backend, "{fallback}");
        assert_eq!(identity["fallback"], fallback, "{backend}");
        // Approved shape only: no counters, no lifecycle, no events.
        assert_eq!(identity.as_object().unwrap().len(), 2, "{identity}");
        let text = identity.to_string();
        assert!(!text.contains('/'), "{text}");
        assert!(!text.contains("pid"), "{text}");
    }
    // Absent without identity (e.g. `--pid`): no key at all.
    let mut stdout = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(None),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert!(
        document["observation"].get("identity").is_none(),
        "{}",
        document["observation"]
    );
}

/// An `-o` write failure (ENOSPC here) saves the finished
/// in-memory capture to the recovery dir instead of dropping it:
/// the command still fails (exit 1, the requested `-o` does not
/// exist), the failure names the fallback, the saved bytes are
/// the complete document, and no temp litters the destination.
#[test]
fn finish_output_write_failure_saves_the_capture_to_recovery() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let out = dir.path().join("report.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut sink = AtomicFile::create(&out).unwrap();
    sink.set_fail_write_with(libc::ENOSPC);
    let _override = crate::output::hold_recovered_override(&recovered_base);
    let mut stdout = Vec::new();
    let outcome = finish_output(
        Some(sink),
        &mut EventLogState::new(None),
        &mut StreamState::new(),
        &presentation,
        false,
        true,
        &mut WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 1, "a failed -o fails the command");
    assert!(!out.exists(), "the requested -o does not exist");
    let failures = outcome.failures();
    assert!(
        failures
            .iter()
            .any(|failure| failure.contains("capture saved to")),
        "the failure names the fallback, got: {failures:?}"
    );
    let saved: Vec<std::path::PathBuf> = std::fs::read_dir(&recovered_base)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(saved.len(), 1, "one fallback file: {saved:?}");
    let expected = render_json_from_presentation(&presentation);
    let mut expected_bytes = serde_json::to_vec_pretty(&expected).unwrap();
    expected_bytes.push(b'\n');
    assert_eq!(
        std::fs::read(&saved[0]).unwrap(),
        expected_bytes,
        "the fallback holds the complete document"
    );
    assert!(
        failures
            .iter()
            .any(|failure| failure.contains(&saved[0].display().to_string())),
        "the failure names the fallback path, got: {failures:?}"
    );
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        assert!(
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".p11scope."),
            "no temp litters the destination"
        );
    }
}

/// D3d: the fixed target-run-limit detail renders as
/// `fd_headroom: target_run_limit`, still finite.
#[test]
fn d3d_identity_target_limit_detail_is_finite() {
    use crate::inspect_system::{IdentityBackend, IdentitySummary};
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let summary = IdentitySummary {
        backend: IdentityBackend::Kernel,
        fallback: Some("fd_headroom: target_run_limit".into()),
    };
    let mut stdout = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(None),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            Some(&summary),
        )
        .exit_code(),
        0
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["observation"]["identity"]["fallback"],
        "fd_headroom: target_run_limit"
    );
}

/// C5.11: a native document discloses the attach mechanism, the
/// operator's selection and any `auto` fallback reason; the start and
/// stop lines name the mechanism too.
#[test]
fn a_native_document_discloses_its_attach_backend_and_fallback() {
    use crate::attach::{AttachBackend, BackendSelection};
    use crate::inventory_capture::{LaneBackend, Retirement};
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let multi = LaneBackend {
        selection: BackendSelection::Auto,
        backend: AttachBackend::Multi,
        fallback: None,
        scope_filter: crate::inventory_capture::ScopeFilter::None,
    };
    let fell_back = LaneBackend {
        selection: BackendSelection::Auto,
        backend: AttachBackend::Singles,
        fallback: Some("the uprobe-multi functional probe failed: EOPNOTSUPP".into()),
        scope_filter: crate::inventory_capture::ScopeFilter::None,
    };
    for (backend, mechanism, fallback) in [
        (multi.clone(), "uprobe-multi", serde_json::Value::Null),
        (
            fell_back.clone(),
            "per-offset",
            serde_json::json!("the uprobe-multi functional probe failed: EOPNOTSUPP"),
        ),
    ] {
        let mut summary = lane_summary(Retirement::Closed(Default::default()));
        summary.backend = backend.clone();
        let mut stdout = Vec::new();
        assert_eq!(
            finish_output(
                None,
                &mut EventLogState::new(None),
                &mut StreamState::new(),
                &presentation,
                true,
                false,
                &mut WriterStdout(&mut stdout),
                Some(&summary),
                None,
            )
            .exit_code(),
            0
        );
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let attach = &document["observation"]["attach"];
        assert_eq!(attach["selection"], "auto");
        assert_eq!(attach["mechanism"], mechanism);
        assert_eq!(attach["fallback"], fallback);
        assert!(stop_line(&summary).contains(&format!("({mechanism} links)")));
        let active = lane_active_line(&backend);
        assert!(active.contains(mechanism) && active.contains("--attach-backend auto"));
        assert_eq!(
            active.contains("fallback"),
            backend.fallback.is_some(),
            "{active}"
        );
    }
}

/// C5.1: a native document states its lane, its settlement (always
/// unsettled, ruling D3) and how retirement ended, in `-o` and on stdout
/// alike; a scan document carries none of the three keys.
#[test]
fn a_native_document_states_lane_settlement_and_retirement() {
    use crate::inventory_capture::Retirement;
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for (summary, retirement) in [
        (
            lane_summary(Retirement::Closed(Default::default())),
            "closed",
        ),
        (
            lane_summary(Retirement::Unsettled("budget".into())),
            "unsettled",
        ),
    ] {
        let dir = private_tempdir();
        let out = dir.path().join("doc.json");
        let sink = AtomicFile::create(&out).unwrap();
        let mut stdout = Vec::new();
        assert_eq!(
            finish_output(
                Some(sink),
                &mut EventLogState::new(None),
                &mut StreamState::new(),
                &presentation,
                true,
                false,
                &mut WriterStdout(&mut stdout),
                Some(&summary),
                None,
            )
            .exit_code(),
            0
        );
        let file = std::fs::read(&out).unwrap();
        assert_eq!(file, stdout, "-o and stdout agree");
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let observation = &document["observation"];
        assert_eq!(observation["lane"], "native");
        assert_eq!(observation["settlement"], "unsettled");
        assert_eq!(observation["retirement"], retirement);
        assert_eq!(
            observation["lifecycle"],
            serde_json::json!({
                "records": 40,
                "ring_loss": 3,
                "malformed": 0,
                "failed_quanta": 0,
                "recovery_rescans": 1,
            })
        );
    }
    let mut stdout = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(None),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    for key in ["lane", "settlement", "retirement", "lifecycle"] {
        assert!(document["observation"].get(key).is_none(), "{key}");
    }
}

/// C5.1: the native stop's commit reaches the stream as its events, its
/// fresh gaps, and one `pass_committed` marked `final` whose `new_gaps`
/// counts them, so pass accounting still sums to the streamed gaps.
/// R-C51-2: each pass marker carries this pass's unbound witness rows
/// per (module, reason) — the cumulative module counts' delta since
/// the previous marker — bounded, with the rest summed as truncated.
#[test]
fn pass_markers_count_this_passes_unbound_rows_per_module_and_reason() {
    use crate::discovery::caller_registry::UnboundUse;
    let unbound = |pairs: &[(&'static str, u64)]| UnboundUse {
        first_ns: 1,
        rows: pairs.iter().map(|(_, n)| n).sum(),
        reasons: pairs.iter().copied().collect(),
        entries: 0,
        ..Default::default()
    };
    let mut state = StreamState::new();
    let first = [(ModuleId(3), unbound(&[("no_live_caller", 2)]))];
    let (rows, truncated) = unbound_rows_delta(&mut state, first.iter().map(|(id, u)| (*id, u)), 8);
    assert_eq!(
        serde_json::Value::from(rows),
        serde_json::json!([{"module": "m3", "reason": "no_live_caller", "rows": 2}])
    );
    assert_eq!(truncated, 0);
    let second = [
        (
            ModuleId(3),
            unbound(&[("before_admission", 1), ("no_live_caller", 3)]),
        ),
        (ModuleId(4), unbound(&[("no_live_caller", 5)])),
    ];
    let (rows, truncated) =
        unbound_rows_delta(&mut state, second.iter().map(|(id, u)| (*id, u)), 2);
    assert_eq!(
        serde_json::Value::from(rows),
        serde_json::json!([
            {"module": "m3", "reason": "before_admission", "rows": 1},
            {"module": "m3", "reason": "no_live_caller", "rows": 1},
        ])
    );
    assert_eq!(truncated, 5);
    // Nothing new: an empty list.
    let (rows, truncated) =
        unbound_rows_delta(&mut state, second.iter().map(|(id, u)| (*id, u)), 2);
    assert!(rows.is_empty() && truncated == 0);
}

#[test]
fn the_stop_commit_streams_its_events_and_gaps_under_a_final_pass() {
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("first".into(), "pass gap".into());
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut state = StreamState::new();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let report = PassReport {
        pass: 0,
        scanned: 1,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 1,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    emit_pass_events(&mut writer, &mut state, &report, &presentation, 2).unwrap();
    coordinator.note_scope_gap("native capture retirement unsettled".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 3, 1);
    let exited = CallerEvent::Exited {
        id: crate::discovery::caller_registry::CallerId(4),
        reason: "gone".into(),
    };
    emit_stop_events(&mut writer, &mut state, &[exited], 1, &presentation, 3).unwrap();
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let kinds: Vec<&str> = lines.iter().map(|l| l["kind"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "gap_recorded",
            "pass_committed",
            "caller_event",
            "gap_recorded",
            "pass_committed"
        ]
    );
    assert_eq!(
        lines[3]["event"]["subject"],
        "native capture retirement unsettled"
    );
    let last = &lines[4]["event"];
    assert_eq!(last["final"], true);
    assert_eq!(last["pass"], 0);
    assert_eq!(last["new_gaps"], 1);
    assert!(lines[1]["event"].get("final").is_none());
    let streamed_new: u64 = lines
        .iter()
        .filter(|line| line["kind"] == "pass_committed")
        .map(|line| line["event"]["new_gaps"].as_u64().unwrap())
        .sum();
    assert_eq!(streamed_new, 2);
}

fn stream_identity_fixture(callers: usize) -> (Presentation, Vec<CallerEvent>) {
    use crate::discovery::inventory_workload::{Harness, ScaleSpec};
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    let events = harness.stage_scale(&ScaleSpec {
        name: "inline-identity",
        callers,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 91_000,
    });
    harness.commit();
    (
        Presentation::capture(harness.coordinator(), "workload", 1, 2, 1),
        events,
    )
}

fn stream_identity_sink() -> (EventWriter, std::fs::File) {
    let file = tempfile::tempfile().expect("private disk TMPDIR is writable");
    let reader = file.try_clone().unwrap();
    (EventWriter::anonymous_test_sink(file), reader)
}

fn stream_sink_records(reader: &mut std::fs::File) -> Vec<serde_json::Value> {
    use std::io::{Read as _, Seek as _};
    reader.rewind().unwrap();
    let mut bytes = String::new();
    reader.read_to_string(&mut bytes).unwrap();
    bytes
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn stream_identity_report(events: Vec<CallerEvent>) -> PassReport {
    PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    }
}

fn stream_edge_records(records: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    records
        .iter()
        .filter(|record| record["kind"] == "edge_observed")
        .map(|record| &record["event"])
        .collect()
}

fn stream_inline_keys_are_allowed(context: &serde_json::Value) -> bool {
    fn keys(value: &serde_json::Value, expected: &[&str]) -> bool {
        value.as_object().is_some_and(|object| {
            object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key))
        })
    }
    let caller_keys = [
        "id",
        "pid",
        "incarnation",
        "start_time",
        "authority",
        "lifecycle",
        "executable",
        "status",
    ];
    if !keys(context, &["version", "caller", "module"])
        || context["version"] != 1
        || !keys(&context["caller"], &caller_keys)
        || !keys(
            &context["module"],
            &[
                "id",
                "device_major",
                "device_minor",
                "inode",
                "path",
                "status",
            ],
        )
    {
        return false;
    }
    context["caller"]["executable"].is_null()
        || keys(
            &context["caller"]["executable"],
            &["dev", "ino", "mtime_secs", "mtime_nanos", "path"],
        )
}

// Catches a contextless production commit and forbidden adjacent identity
// fields; the positive expected paths are independent fixture literals.
#[test]
fn stream_inline_identity_exact_privacy_keys() {
    let (mut view, events) = stream_identity_fixture(1);
    view.callers[0].authority = ImageAuthority::NativeExact {
        image: crate::discovery::native_binding::BoundImage::scripted(
            crate::attach::capture::NativeDomainId::mint(),
            0xfedc_ba98_7654_3210,
            0xabcd_ef01_2345_6789,
        )
        .unwrap(),
    };
    view.callers[0].lifecycle_reason = Some("FORBIDDEN_ARGV_ENV_COMM".into());
    view.modules[0].admission_reasons = vec!["FORBIDDEN_MODULE_REASON".into()];
    view.modules[0].sha256 = Some("FORBIDDEN_HASH".into());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(events),
        &view,
        false,
        2,
    )
    .unwrap();
    view.callers[0].lifecycle = crate::discovery::caller_registry::CallerLifecycle::Exited;
    emit_stop_events(
        &mut writer,
        &mut state,
        &[CallerEvent::Exited {
            id: view.callers[0].id,
            reason: "exited".into(),
        }],
        1,
        &view,
        3,
    )
    .unwrap();
    let mut stream = EventLogState::new(Some(writer));
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &view,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None
        )
        .exit_code(),
        0
    );
    let records = stream_sink_records(&mut reader);
    let edge = stream_edge_records(&records)[0];
    let context = &edge["identity_context"];
    assert!(stream_inline_keys_are_allowed(context), "{context}");
    for edge in stream_edge_records(&records) {
        assert!(stream_inline_keys_are_allowed(&edge["identity_context"]));
        assert_eq!(
            edge["identity_context"]["caller"]["executable"]["path"],
            "/bin/driver"
        );
    }
    for event in records
        .iter()
        .filter(|record| record["kind"] == "caller_event")
    {
        let caller_context = &event["event"]["identity_context"];
        assert_eq!(caller_context.as_object().unwrap().len(), 2);
        assert_eq!(caller_context["version"], 1);
        assert_eq!(
            caller_context["caller"]["executable"]["path"],
            "/bin/driver"
        );
        assert!(stream_inline_keys_are_allowed(&serde_json::json!({
            "version": 1, "caller": caller_context["caller"], "module": context["module"],
        })));
    }
    assert_eq!(context["caller"]["executable"]["path"], "/bin/driver");
    assert_eq!(context["module"]["path"], "/scale/m0.so");
    assert_eq!(context["caller"]["authority"], "native_exact");
    let encoded = context.to_string();
    for forbidden in [
        "FORBIDDEN_",
        "task_cookie",
        "exec_id",
        "tgid",
        "comm",
        "argv",
        "environ",
    ] {
        assert!(!encoded.contains(forbidden), "{encoded}");
    }
    // The checker must detect an otherwise-valid adjacent-field leak.
    for forbidden in ["argv", "environ", "comm", "tgid", "task_cookie", "exec_id"] {
        let mut leaked = context.clone();
        leaked["caller"][forbidden] = "MUST_DETECT_SENTINEL".into();
        assert!(!stream_inline_keys_are_allowed(&leaked));
    }
    for forbidden in [
        "sha256",
        "build_id",
        "admission_reasons",
        "admission_history",
        "paths",
    ] {
        let mut leaked = context.clone();
        leaked["module"][forbidden] = "MUST_DETECT_MODULE_NEIGHBOR".into();
        assert!(!stream_inline_keys_are_allowed(&leaked));
    }
}

// Catches borrowed-index implementations that serialize or clone a shared
// multi-MiB module record for each edge. Total allocation is a conservative
// upper bound on peak owned allocations within this real production commit.
#[test]
fn stream_compact_context_ignores_large_shared_metadata() {
    let (mut view, _) = stream_identity_fixture(4000);
    view.modules[0].admission_reasons = vec!["FORBIDDEN_SHARED_METADATA".repeat(350_000)];
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    let (_, _, allocated) = crate::test_alloc::count_allocs_during(|| {
        emit_commit(
            &mut writer,
            &mut state,
            &stream_identity_report(Vec::new()),
            &view,
            false,
            2,
        )
        .unwrap();
    });
    assert!(
        allocated < 256 * 1024 * 1024,
        "commit allocated {allocated} bytes"
    );
    let records = stream_sink_records(&mut reader);
    let edges = stream_edge_records(&records);
    assert_eq!(edges.len(), 4000);
    let mut additional_bytes = 0;
    for edge in edges {
        let context = &edge["identity_context"];
        assert_eq!(context["module"]["path"], "/scale/m0.so");
        let bytes = context.to_string().len();
        assert!(bytes <= 65536);
        additional_bytes += bytes;
        assert!(!context.to_string().contains("FORBIDDEN_SHARED_METADATA"));
    }
    eprintln!(
        "compact shared-module: context value bytes={additional_bytes}, allocation upper bound={allocated}"
    );
}

// Catches identity-only changes omitted by ordinary due detection and
// queued reversion, while proving that such changes obey the existing cap.
#[test]
fn stream_metadata_only_change_and_reversion_obey_cap() {
    let (mut view, _) = stream_identity_fixture(3);
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    state.edges = EdgeEmitter::with_cap(1);
    let report = stream_identity_report(Vec::new());
    for now in 2..=4 {
        emit_commit(&mut writer, &mut state, &report, &view, false, now).unwrap();
    }
    for caller in &mut view.callers {
        caller.exe.as_mut().unwrap().path = Some("/bin/renamed".into());
    }
    emit_commit(&mut writer, &mut state, &report, &view, false, 5).unwrap();
    view.callers[1].exe.as_mut().unwrap().path = Some("/bin/driver".into());
    emit_commit(&mut writer, &mut state, &report, &view, false, 6).unwrap();
    emit_commit(&mut writer, &mut state, &report, &view, false, 7).unwrap();
    let records = stream_sink_records(&mut reader);
    let edges = stream_edge_records(&records);
    assert_eq!(
        edges.len(),
        5,
        "three originals, two metadata changes; reverted queued edge is omitted"
    );
    assert_eq!(
        edges[3]["identity_context"]["caller"]["executable"]["path"],
        "/bin/renamed"
    );
    assert_eq!(edges[4]["caller"], "c2");
    let markers: Vec<_> = records
        .iter()
        .filter(|record| record["kind"] == "pass_committed")
        .collect();
    assert_eq!(markers[3]["event"]["edge_events"], 1);
    assert_eq!(markers[3]["event"]["edge_events_deferred"], 2);
    assert_eq!(markers[4]["event"]["edge_events"], 1);
    assert_eq!(markers[4]["event"]["edge_events_deferred"], 0);
    assert_eq!(markers[5]["event"]["edge_events"], 0);
}

fn stream_gap_fixture_row(subject: &str, reason: &str) -> crate::inventory_present::GapView {
    crate::inventory_present::GapView {
        caller: None,
        module: None,
        pid: None,
        subject: subject.into(),
        reason: reason.into(),
        budget: None,
        repeats: 1,
    }
}

fn stream_gap_boot_synth() -> crate::inventory_present::GapView {
    stream_gap_fixture_row(
        crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT,
        "joint_birth_unoffered",
    )
}

fn stream_gap_records(records: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    records
        .iter()
        .filter(|record| record["kind"] == "gap_recorded")
        .map(|record| &record["event"])
        .collect()
}

// Catches a presentation-synthesized gap row corrupting the streamed
// gap index space: the bootstrap `joint_birth_unoffered` row is
// synthesized per pass while no Joint-birth refusal is recorded, then
// vanishes once the real refusal lands. The positional gap emitter
// then swallows the real cause row (fedora kc13 never streamed its
// Capacity row) and misaddresses every later index.
#[test]
fn stream_synthetic_bootstrap_gap_never_shifts_gap_indexes() {
    let (mut view, _) = stream_identity_fixture(1);
    let report = stream_identity_report(Vec::new());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 2).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 3).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
        stream_gap_fixture_row(
            crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT,
            "joint_birth_registration_Capacity",
        ),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 4).unwrap();
    let records = stream_sink_records(&mut reader);
    let gaps = stream_gap_records(&records);
    assert!(
        gaps.iter()
            .all(|gap| gap["reason"] != "joint_birth_unoffered"),
        "the synthetic row must never stream mid-run: {gaps:?}"
    );
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        ["first", "second", "joint_birth_registration_Capacity",],
        "the real cause row must stream at its retained index"
    );
    for (position, gap) in gaps.iter().enumerate() {
        assert_eq!(
            gap["index"].as_u64().unwrap(),
            position as u64,
            "stream indexes must match the final gaps[] order"
        );
    }
    let fresh: Vec<u64> = records
        .iter()
        .filter(|record| record["kind"] == "pass_committed")
        .map(|record| record["event"]["new_gaps"].as_u64().unwrap())
        .collect();
    assert_eq!(fresh, [1, 1, 1]);
}

// The still-silent shape: when no Joint-birth refusal ever lands, the
// final flush carries the synthesized row once, at the retained tail
// index, so the replayed stream still equals the snapshot.
#[test]
fn stream_synthetic_bootstrap_gap_flushes_at_end_when_still_silent() {
    let (mut view, _) = stream_identity_fixture(1);
    let report = stream_identity_report(Vec::new());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 2).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 3).unwrap();
    state.gaps.emit(&mut writer, &view.gaps, true, 4).unwrap();
    let records = stream_sink_records(&mut reader);
    let gaps = stream_gap_records(&records);
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["first", "second", "joint_birth_unoffered"]);
    for (position, gap) in gaps.iter().enumerate() {
        assert_eq!(
            gap["index"].as_u64().unwrap(),
            position as u64,
            "stream indexes must match the final gaps[] order"
        );
    }
}

// The healthy-install shape: mid-run passes carry the synthesized row
// while `bootstrap_unavailable`, then the feed installs with zero
// birth refusals, so the synthesized row vanishes with no replacement
// row. The retained rows must still stream at stable indexes.
#[test]
fn stream_synthetic_bootstrap_gap_vanishing_without_refusal_keeps_indexes() {
    let (mut view, _) = stream_identity_fixture(1);
    let report = stream_identity_report(Vec::new());
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_boot_synth(),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 2).unwrap();
    view.gaps = vec![
        stream_gap_fixture_row("retained row", "first"),
        stream_gap_fixture_row("retained row", "second"),
    ];
    emit_commit(&mut writer, &mut state, &report, &view, false, 3).unwrap();
    state.gaps.emit(&mut writer, &view.gaps, true, 4).unwrap();
    let records = stream_sink_records(&mut reader);
    let gaps = stream_gap_records(&records);
    assert!(
        gaps.iter()
            .all(|gap| gap["reason"] != "joint_birth_unoffered"),
        "the synthetic row must never stream mid-run: {gaps:?}"
    );
    let reasons: Vec<&str> = gaps
        .iter()
        .map(|gap| gap["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["first", "second"]);
    for (position, gap) in gaps.iter().enumerate() {
        assert_eq!(
            gap["index"].as_u64().unwrap(),
            position as u64,
            "stream indexes must match the final gaps[] order"
        );
    }
    let fresh: Vec<u64> = records
        .iter()
        .filter(|record| record["kind"] == "pass_committed")
        .map(|record| record["event"]["new_gaps"].as_u64().unwrap())
        .collect();
    assert_eq!(fresh, [1, 1]);
}

// Catches turnover contexts read from a later live PID instead of the
// exact old/new publication records, and a contextless native stop path.
#[test]
fn stream_exec_and_reuse_preserve_old_names() {
    let (mut view, _) = stream_identity_fixture(2);
    view.callers[0].exe.as_mut().unwrap().path = Some("/bin/old".into());
    view.callers[0].lifecycle = crate::discovery::caller_registry::CallerLifecycle::ExecRetired;
    view.callers[1].exe.as_mut().unwrap().path = Some("/bin/new".into());
    let old = view.callers[0].id;
    let new = view.callers[1].id;
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(vec![CallerEvent::ExecRetired { old, new }]),
        &view,
        false,
        2,
    )
    .unwrap();
    emit_stop_events(
        &mut writer,
        &mut state,
        &[CallerEvent::Reused { old, new }],
        1,
        &view,
        3,
    )
    .unwrap();
    let records = stream_sink_records(&mut reader);
    let turnovers: Vec<_> = records
        .iter()
        .filter(|record| record["kind"] == "caller_event")
        .collect();
    assert_eq!(turnovers.len(), 2);
    for turnover in turnovers {
        let context = &turnover["event"]["identity_context"];
        assert_eq!(context.as_object().map(|object| object.len()), Some(3));
        assert_eq!(context["version"], 1);
        for reference in ["old", "new"] {
            let edge_context = serde_json::json!({
                "version": 1,
                "caller": context[reference],
                "module": {
                    "id": "m0", "device_major": 8, "device_minor": 1,
                    "inode": 100000, "path": "/scale/m0.so", "status": "observed",
                },
            });
            assert!(stream_inline_keys_are_allowed(&edge_context));
        }
        assert_eq!(
            turnover["event"]["identity_context"]["old"]["executable"]["path"],
            "/bin/old"
        );
        assert_eq!(
            turnover["event"]["identity_context"]["new"]["executable"]["path"],
            "/bin/new"
        );
        assert_eq!(
            turnover["event"]["identity_context"]["old"]["lifecycle"],
            "exec_retired"
        );
    }
}

#[test]
fn stream_identity_bytes_count_toward_retention() {
    let (mut view, _) = stream_identity_fixture(1);
    view.callers[0].exe.as_mut().unwrap().path = Some("\u{1}".repeat(4096));
    view.modules[0].paths = vec!["\u{2}".repeat(4096)];
    let (mut writer, mut reader) = stream_identity_sink();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(Vec::new()),
        &view,
        false,
        9,
    )
    .unwrap();
    let records = stream_sink_records(&mut reader);
    let edge = stream_edge_records(&records)[0];
    let context_bytes = edge["identity_context"].to_string().len();
    assert!((49152..=65536).contains(&context_bytes), "{context_bytes}");
    assert_eq!(writer.live_bytes(), reader.metadata().unwrap().len());
    assert!(writer.live_bytes() > context_bytes as u64);
    // Real finalization emits a metadata-only final change with wider clock
    // digits through the same sweep and ended reservation. Sequence-width
    // and actual rotation boundaries remain separate normal-host gates.
    view.callers[0].lifecycle = crate::discovery::caller_registry::CallerLifecycle::Exited;
    view.ended_ns = 10_000_000_000;
    let mut stream = EventLogState::new(Some(writer));
    let outcome = finish_output(
        None,
        &mut stream,
        &mut state,
        &view,
        false,
        true,
        &mut WriterStdout(&mut Vec::new()),
        None,
        None,
    );
    assert_eq!(outcome.exit_code(), 0);
    let records = stream_sink_records(&mut reader);
    let edges = stream_edge_records(&records);
    assert_eq!(edges.len(), 2);
    assert_eq!(
        edges[1]["identity_context"]["caller"]["lifecycle"],
        "exited"
    );
    assert!(stream_inline_keys_are_allowed(
        &edges[1]["identity_context"]
    ));
    assert_eq!(records.last().unwrap()["kind"], "ended");
    assert_eq!(records.last().unwrap()["event"]["edges_unretained"], 0);
}

// This is an actual protected filesystem/rotation gate. An environment
// refusal stays a failed gate, independent of anonymous-sink controls.
#[test]
fn stream_edge_names_survive_dictionary_eviction() {
    let (mut view, events) = stream_identity_fixture(1);
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 8192, 1).unwrap();
    writer
        .append("started", started_payload("workload", 1, &view), 1)
        .unwrap();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(events),
        &view,
        false,
        2,
    )
    .unwrap();
    writer
        .append("probe", serde_json::json!({"pad": "x".repeat(9000)}), 3)
        .unwrap();
    view.callers[0].exe.as_mut().unwrap().path = Some("/bin/retained".into());
    emit_stop_events(&mut writer, &mut state, &[], 1, &view, 4).unwrap();
    let mut stream = EventLogState::new(Some(writer));
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &view,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    assert!(
        !records
            .iter()
            .any(|record| record["kind"] == "started" || record["kind"] == "caller_event")
    );
    assert!(
        records
            .iter()
            .any(|record| record["kind"] == "retention_evicted")
    );
    let edges = stream_edge_records(&records);
    assert!(!edges.is_empty());
    for edge in edges {
        assert_eq!(
            edge["identity_context"]["caller"]["executable"]["path"],
            "/bin/retained"
        );
        assert_eq!(edge["identity_context"]["module"]["path"], "/scale/m0.so");
        assert!(stream_inline_keys_are_allowed(&edge["identity_context"]));
    }
    assert_eq!(records.last().unwrap()["event"]["edges_unretained"], 0);
}

#[test]
fn stream_ended_rotation_counts_unretained_edges() {
    let (mut view, _) = stream_identity_fixture(12);
    for caller in &mut view.callers {
        caller.exe.as_mut().unwrap().path = Some("\u{1}".repeat(4096));
    }
    view.ended_ns = 10_000_000_000;
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1, 1).unwrap();
    let mut state = StreamState::new();
    emit_commit(
        &mut writer,
        &mut state,
        &stream_identity_report(Vec::new()),
        &view,
        false,
        9,
    )
    .unwrap();
    let mut stream = EventLogState::new(Some(writer));
    assert_eq!(
        finish_output(
            None,
            &mut stream,
            &mut state,
            &view,
            false,
            true,
            &mut WriterStdout(&mut Vec::new()),
            None,
            None
        )
        .exit_code(),
        0
    );
    let records = event_records(&path);
    assert!(stream_edge_records(&records).is_empty());
    let ended = records.last().unwrap();
    assert_eq!(ended["kind"], "ended");
    assert_eq!(ended["event"]["edges_unretained"], 12);
}

#[test]
fn stream_progress_missing_admission_is_unknown() {
    let coordinator = coordinator();
    let report = stream_identity_report(vec![CallerEvent::Admitted {
        id: crate::discovery::caller_registry::CallerId(999),
    }]);
    let lines = progress_lines(&coordinator, &report).join("\n");
    assert!(lines.contains("unknown"), "{lines}");
    assert!(!lines.contains("pid 0"), "{lines}");
}

#[test]
fn text_summary_names_callers_modules_edges_and_gaps() {
    let coordinator = coordinator();
    let text = render_text(&coordinator, "system", 90, 120, 2);
    assert!(
        text.starts_with("inventory system (2 passes, 0 callers, 0 provider files, 0 edges)"),
        "{text}"
    );
}

#[test]
fn gap_bound_defaults_to_8192_and_honors_the_override() {
    use crate::discovery::caller_registry::DEFAULT_MAX_GAPS;
    let absent = registry_limits(None);
    assert_eq!(absent, RegistryLimits::default_limits());
    assert_eq!(absent.max_gaps, DEFAULT_MAX_GAPS);
    assert_eq!(absent.max_gaps, 8192);
    // The override touches only the gap bound.
    let set = registry_limits(Some(3));
    assert_eq!(set.max_gaps, 3);
    assert_eq!(set.max_callers, absent.max_callers);
    assert_eq!(set.max_modules, absent.max_modules);
    assert_eq!(set.max_edges, absent.max_edges);
    assert_eq!(set.max_endpoints, absent.max_endpoints);
    assert_eq!(set.max_semantic_states, absent.max_semantic_states);
}

#[test]
fn the_high_water_suffix_names_bytes_and_ring_share() {
    let ring = u64::from(crate::attach::EXPECTED_INVENTORY_DISCOVERY_BYTES);
    assert_eq!(
        lifecycle_high_water_suffix(ring / 2),
        format!(
            "; lifecycle ring high-water: {} B (50% of {ring} B)",
            ring / 2
        )
    );
    assert_eq!(
        lifecycle_high_water_suffix(0),
        format!("; lifecycle ring high-water: 0 B (0% of {ring} B)")
    );
    // Past-full still renders (a torn sample never divides by zero).
    assert!(lifecycle_high_water_suffix(u64::MAX).starts_with("; lifecycle ring high-water: "));
}

#[test]
fn the_stop_line_carries_no_high_water_without_a_native_drain() {
    // With no native drain staged (high-water None) the stop line is
    // unchanged whatever the environment asks for: the suffix only
    // ever appends.
    let line = stop_line(&lane_summary(
        crate::inventory_capture::Retirement::Unsettled("budget passed".into()),
    ));
    assert!(!line.contains("high-water"), "{line}");
}

#[test]
fn progress_lines_escape_target_controlled_reasons() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let report = PassReport {
        pass: 3,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: vec![
            CallerEvent::AdmitFailed {
                pid: 7,
                reason: "cannot pin /tmp/evil\u{1b}[2J\u{7}".into(),
                budget: None,
            },
            CallerEvent::Exited {
                id: crate::discovery::caller_registry::CallerId(4),
                reason: "gone\r\nfake".into(),
            },
        ],
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    for line in &lines {
        assert!(!line.chars().any(char::is_control), "{line:?}");
    }
    assert!(
        lines
            .iter()
            .any(|line| line.ends_with("cannot pin /tmp/evil\\u{1b}[2J\\u{7}")),
        "{lines:?}"
    );
}

#[test]
fn progress_lines_render_attach_decision_notes() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    use crate::discovery::inventory_attach_set::{
        AttachDecisionNote, DecisionLog, PairLinkDirection,
    };
    use p11scope_manifest::maps::{Device, ObjectKey};
    let mut staged = coordinator();
    let mut decisions = DecisionLog::default();
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 81,
            },
            inode: 2299025,
        },
        path: "/usr/lib/softhsm/libsofthsm2.so".into(),
        branch: "copyup-pair-proof",
        retained: Some("sha-u".into()),
        incoming: "sha-l".into(),
        incoming_pre: true,
        direction: Some(PairLinkDirection::RetainedPlain),
        endpoints: None,
    });
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 81,
            },
            inode: 2299025,
        },
        path: "/tmp/evil\u{1b}[2J".into(),
        branch: "verdict-admitted",
        retained: None,
        incoming: "sha-l".into(),
        incoming_pre: true,
        direction: None,
        endpoints: Some(68),
    });
    decisions.dropped = 1;
    staged.stage_decisions_for_test(decisions);
    let report = PassReport {
        pass: 3,
        scanned: 254,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 254,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&staged, &report);
    assert!(
            lines.iter().any(|line| line
                == "p11scope: pass 3: attach copyup-pair-proof /usr/lib/softhsm/libsofthsm2.so key=0:81:2299025 retained=sha-u incoming=sha-l pre=y dir=retained-plain"),
            "{lines:?}"
        );
    let escaped = lines
        .iter()
        .find(|line| line.contains("attach verdict-admitted"))
        .expect("a verdict line");
    assert!(
        escaped.ends_with("key=0:81:2299025 retained=none incoming=sha-l pre=y endpoints=68"),
        "{escaped}"
    );
    assert!(!escaped.chars().any(char::is_control), "{escaped}");
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 3: attach notes capped (1 dropped)"),
        "{lines:?}"
    );
    // The harness counts passes with `^p11scope: pass N: M scanned`:
    // no decision line may match it.
    for line in &lines {
        if line.contains("attach ") || line.contains("attach notes") {
            assert!(
                !line
                    .strip_prefix("p11scope: pass 3: ")
                    .is_some_and(|tail| tail
                        .chars()
                        .next()
                        .is_some_and(|first| first.is_ascii_digit())),
                "{line}"
            );
        }
    }
    // An empty stash renders nothing.
    let quiet = progress_lines(&coordinator(), &report);
    assert!(
        !quiet.iter().any(|line| line.contains("attach ")),
        "{quiet:?}"
    );
}

#[test]
fn dashboard_progress_hides_attach_notes_unless_verbose() {
    // The dashboard replays pass lines into a capped stderr
    // buffer: the attach-decision tail stays verbose-only there,
    // while the headline (and every non-attach line) always shows.
    use crate::discovery::engine::inventory_coordinator::PassReport;
    use crate::discovery::inventory_attach_set::{AttachDecisionNote, DecisionLog};
    use p11scope_manifest::maps::{Device, ObjectKey};
    let mut staged = coordinator();
    let mut decisions = DecisionLog::default();
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 84,
            },
            inode: 42,
        },
        path: "/upper/libsofthsm2.so".into(),
        branch: "blocked-no-companion",
        retained: Some("sha-s".into()),
        incoming: "sha-s".into(),
        incoming_pre: false,
        direction: None,
        endpoints: None,
    });
    decisions.push(AttachDecisionNote {
        key: ObjectKey {
            device: Device {
                major: 0,
                minor: 84,
            },
            inode: 42,
        },
        path: "/upper/libsofthsm2.so".into(),
        branch: "verdict-admitted",
        retained: None,
        incoming: "sha-s".into(),
        incoming_pre: true,
        direction: None,
        endpoints: Some(68),
    });
    decisions.dropped = 1;
    staged.stage_decisions_for_test(decisions);
    let report = PassReport {
        pass: 6,
        scanned: 128,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 128,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&staged, &report);
    assert!(
        lines.iter().any(|line| line.contains(": attach ")),
        "the fixture must carry attach lines: {lines:?}"
    );
    let concise = dashboard_visible_lines(&lines, false);
    assert!(
        !concise.iter().any(|line| line.contains(": attach ")),
        "concise dashboard drops the attach tail: {concise:?}"
    );
    assert_eq!(
        concise.first().copied(),
        lines.first(),
        "the headline always shows"
    );
    let verbose = dashboard_visible_lines(&lines, true);
    assert_eq!(
        verbose.len(),
        lines.len(),
        "verbose dashboard keeps every line"
    );
}

#[test]
fn dashboard_attach_filter_matches_only_attach_shapes() {
    // The filter pins the `p11scope: pass N: ` prefix, so a
    // target-controlled reason mentioning attach notes stays
    // visible and cannot forge a note-shaped line.
    for line in [
        "p11scope: pass 6: attach blocked-no-companion /upper/libsofthsm2.so key=0:84:42 retained=sha-s incoming=sha-s pre=n",
        "p11scope: pass 6: attach verdict-admitted /upper/libsofthsm2.so key=0:84:42 retained=none incoming=sha-s pre=y endpoints=68",
        "p11scope: pass 6: attach notes capped (3 dropped)",
    ] {
        assert!(is_attach_progress_line(line), "{line}");
    }
    for line in [
        "p11scope: pass 6: 128 scanned (0 maps-matched; 0 native, 128 scan-pinned)",
        "p11scope: pass 6: 2 gaps (1 budget refusal, 0 suppressed)",
        "p11scope: pass 6: stage timings: scan 1 ms",
        "p11scope: pass 6: caller c1 exited: attach blocked-no-companion forged",
        "p11scope: pass 6: 1 caller admissions failed; first: pid 9: attach notes capped (1 dropped)",
        "p11scope: pass six: attach blocked-no-companion forged",
        "attach blocked-no-companion /upper/libsofthsm2.so key=0:84:42 retained=sha-s incoming=sha-s pre=n",
    ] {
        assert!(!is_attach_progress_line(line), "{line}");
    }
}

#[test]
fn dashboard_hides_the_handle_table_census_unless_verbose() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let report = PassReport {
        pass: 6,
        scanned: 128,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 128,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    let is_census = |line: &&String| line.starts_with("p11scope: pass 6: handle table: ");
    assert_eq!(
        lines.iter().filter(is_census).count(),
        1,
        "the fixture must carry exactly one census line: {lines:?}"
    );
    let concise = dashboard_visible_lines(&lines, false);
    assert!(
        !concise.iter().any(is_census),
        "concise dashboard drops the routine census: {concise:?}"
    );
    assert_eq!(
        concise.first().copied(),
        lines.first(),
        "the headline always shows"
    );
    let verbose = dashboard_visible_lines(&lines, true);
    assert_eq!(
        verbose.len(),
        lines.len(),
        "verbose dashboard keeps every line"
    );
}

#[test]
fn dashboard_census_filter_matches_only_census_shapes() {
    // The filter pins the `p11scope: pass N: handle table: `
    // prefix, so the timings line keeps its suffix and a
    // target-controlled reason mentioning the census stays visible.
    assert!(is_handle_table_progress_line(
        "p11scope: pass 6: handle table: 4/1000 rows (admits 10, shares 3, defers 1, prunes 0)"
    ));
    for line in [
        "p11scope: pass 6: 128 scanned (0 maps-matched; 0 native, 128 scan-pinned)",
        "p11scope: pass 6: stage timings: scan 1 ms; handle table: 4/1000 rows (admits 10, shares 3, defers 1, prunes 0)",
        "p11scope: pass 6: 1 caller admissions failed; first: pid 9: handle table: forged",
        "p11scope: pass six: handle table: forged",
        "handle table: 4/1000 rows (admits 10, shares 3, defers 1, prunes 0)",
    ] {
        assert!(!is_handle_table_progress_line(line), "{line}");
    }
}

#[test]
fn progress_lines_names_the_coordinator_table() {
    // The per-pass census names its table: the collector table
    // prints its own labeled census beside this line, so an
    // unlabeled coordinator line would read as the whole.
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let report = PassReport {
        pass: 6,
        scanned: 128,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 128,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    let census: Vec<_> = lines
        .iter()
        .filter(|line| line.starts_with("p11scope: pass 6: handle table: "))
        .collect();
    assert_eq!(census.len(), 1, "exactly one census line: {lines:?}");
    assert!(
        census[0].ends_with(" (coordinator)"),
        "the census names its table: {}",
        census[0]
    );
}

#[test]
fn progress_lines_groups_many_admissions_into_one_counted_line() {
    // A 210-admission pass renders one counted line, not 210
    // per-caller lines; the headline stays first.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let events: Vec<CallerEvent> = (0..210)
        .map(|id| CallerEvent::Admitted { id: CallerId(id) })
        .collect();
    let report = PassReport {
        pass: 2,
        scanned: 210,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 210,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 2: 210 callers admitted"),
        "one counted admissions line: {lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("caller c")),
        "no per-caller admission lines: {lines:?}"
    );
    assert!(
        lines[0].starts_with("p11scope: pass 2: 210 scanned"),
        "the headline stays first: {lines:?}"
    );
}

#[test]
fn progress_lines_keeps_few_admissions_individual() {
    // At most ADMITTED_EVENTS_SHOWN_PER_PASS admissions keep
    // today's per-caller lines; small passes stay fully detailed.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let events: Vec<CallerEvent> = (0..8)
        .map(|id| CallerEvent::Admitted { id: CallerId(id) })
        .collect();
    let report = PassReport {
        pass: 1,
        scanned: 8,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 8,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("caller c"))
            .count(),
        8,
        "eight admissions keep eight lines: {lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("callers admitted")),
        "no counted line at the boundary: {lines:?}"
    );
}

#[test]
fn progress_lines_admission_grouping_keeps_other_events() {
    // Past the grouping threshold the counted line replaces only
    // the admission lines: every other distinct event keeps its
    // own line.
    use crate::discovery::caller_registry::CallerId;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let coordinator = coordinator();
    let mut events: Vec<CallerEvent> = (0..10)
        .map(|id| CallerEvent::Admitted { id: CallerId(id) })
        .collect();
    events.push(CallerEvent::Exited {
        id: CallerId(11),
        reason: "process exited".into(),
    });
    events.push(CallerEvent::AdmitFailed {
        pid: 9,
        reason: "cannot pin pid 9".into(),
        budget: None,
    });
    let report = PassReport {
        pass: 4,
        scanned: 12,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 12,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events,
        timings: crate::timing::StageTimings::new(),
    };
    let lines = progress_lines(&coordinator, &report);
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 4: 10 callers admitted"),
        "one counted admissions line: {lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("caller c") && !line.contains("exited")),
        "no per-caller admission lines: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line == "p11scope: pass 4: caller c11 exited: process exited"),
        "the exit keeps its line: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line
                == "p11scope: pass 4: caller admission failed for pid 9: cannot pin pid 9"),
        "the single failure keeps its line: {lines:?}"
    );
}

#[test]
fn final_gap_line_agrees_with_document_when_a_terminal_gap_lands_late() {
    // The scan-cap race, deterministically: the pass-0 stderr line is
    // computed at pass publication, then one terminal gap stages (post-pass
    // churn disclosed after the last pass, like
    // `disclose_scan_terminal_newcomers`) before the final document. The
    // pass line stays at its pass-time count while the document carries
    // one more; the final line, computed from the same snapshot as the
    // document, agrees with it.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("pass-time gap".into(), "visible at pass publication".into());
    coordinator.commit_batch(false).unwrap();
    let report = stream_identity_report(Vec::new());
    let pass_lines = progress_lines(&coordinator, &report);
    let pass_gap = pass_lines
        .iter()
        .find(|line| line.contains("budget refusal"))
        .expect("the pass carries its gap line");
    assert_eq!(
        pass_gap,
        "p11scope: pass 0: 1 gap (0 budget refusals, 0 suppressed)"
    );
    // Deterministic hook for the late terminal disclosure.
    coordinator.enter_terminal_phase();
    coordinator.note_scope_gap(
        "late terminal gap".into(),
        "staged after the pass line".into(),
    );
    coordinator.commit_batch(false).unwrap();
    let final_presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let document = render_json_from_presentation(&final_presentation);
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 2, "the late gap reached the document");
    let refusals = gaps.iter().filter(|gap| !gap["budget"].is_null()).count();
    let suppressed = document["gaps_suppressed"].as_u64().unwrap();
    let final_line = final_gap_line(&final_presentation).expect("a final gap line when gaps exist");
    assert_eq!(
        final_line,
        format!(
            "p11scope: final: {} gaps ({} budget refusals, {} suppressed)",
            gaps.len(),
            refusals,
            suppressed
        )
    );
}

#[test]
fn final_gap_line_agrees_with_document_without_a_late_gap() {
    // Healthy twin: nothing stages after the pass line, so the pass
    // line, the final line, and the document all agree.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("pass-time gap".into(), "visible at pass publication".into());
    coordinator.commit_batch(false).unwrap();
    let report = stream_identity_report(Vec::new());
    let pass_lines = progress_lines(&coordinator, &report);
    let pass_gap = pass_lines
        .iter()
        .find(|line| line.contains("budget refusal"))
        .expect("the pass carries its gap line");
    assert_eq!(
        pass_gap,
        "p11scope: pass 0: 1 gap (0 budget refusals, 0 suppressed)"
    );
    let final_presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let document = render_json_from_presentation(&final_presentation);
    let gaps = document["gaps"].as_array().unwrap();
    assert_eq!(gaps.len(), 1, "no late gap, one documented gap");
    let final_line = final_gap_line(&final_presentation).expect("a final gap line when gaps exist");
    assert_eq!(
        final_line,
        "p11scope: final: 1 gap (0 budget refusals, 0 suppressed)"
    );
}

/// DR-K8S-4 through the real per-pass emitter: one identical gap over
/// three passes is one `gap_recorded` plus `gap_repeated` deltas, and
/// replaying the stream reproduces the snapshot's `repeats` exactly.
#[test]
fn the_real_pass_emitter_streams_repeats_that_equal_the_snapshot() {
    use crate::discovery::caller_registry::RegistryGap;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let mut coordinator = coordinator();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    for pass in 1..=3u64 {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "overlay collapse".into(),
            reason: "two overlay instances map one inode".into(),
            budget: None,
            units: None,
        });
        if pass == 2 {
            coordinator.registry_mut().record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(9),
                subject: "once".into(),
                reason: "only on pass 2".into(),
                budget: None,
                units: None,
            });
        }
        coordinator.commit_batch(false).unwrap();
        let report = PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let presentation = Presentation::capture(&coordinator, "pid", 0, pass, pass);
        emit_pass_events(&mut writer, &mut state, &report, &presentation, pass).unwrap();
    }
    // The pre-`ended` flush makes the last value per index exact.
    let last = Presentation::capture(&coordinator, "pid", 0, 3, 3);
    // Through the real terminal path: flush, then `ended`.
    let mut sink = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(Some(writer)),
            &mut state,
            &last,
            false,
            true,
            &mut WriterStdout(&mut sink),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document = render_json(&coordinator, "pid", 0, 3, 3);
    let snapshot = document["gaps"].as_array().unwrap();
    let mut replayed: Vec<serde_json::Value> = Vec::new();
    let mut kinds = Vec::new();
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        kinds.push(line["kind"].as_str().unwrap().to_string());
        match line["kind"].as_str().unwrap() {
            "gap_recorded" => {
                let mut gap = line["event"].clone();
                assert!(gap.get("repeats").is_none(), "identity only: {gap}");
                assert_eq!(gap["index"], replayed.len(), "ordinal index");
                gap.as_object_mut().unwrap().remove("index");
                gap["repeats"] = 1.into();
                replayed.push(gap);
            }
            "gap_repeated" => {
                let index = line["event"]["index"].as_u64().unwrap() as usize;
                replayed[index]["repeats"] = line["event"]["repeats"].clone();
            }
            _ => {}
        }
    }
    assert_eq!(snapshot.len(), 2, "{snapshot:?}");
    assert_eq!(snapshot[0]["repeats"], 3);
    assert_eq!(replayed, *snapshot, "stream replay == snapshot");
    assert_eq!(kinds.last().map(String::as_str), Some("ended"));
    assert_eq!(
        kinds.iter().rposition(|k| k == "gap_repeated").unwrap() + 1,
        kinds.len() - 1,
        "the exact flush sits right before ended: {kinds:?}"
    );
    assert_eq!(kinds.iter().filter(|k| *k == "gap_recorded").count(), 2);
    assert_eq!(kinds.iter().filter(|k| *k == "gap_repeated").count(), 2);
}

/// Shed filings across passes stream exactly once with their final
/// total: the aggregate discloses one immutable row at settle, so a
/// consumer replaying `gap_recorded`/`gap_repeated` reconstructs
/// exactly the snapshot — never a stale mid-run total.
#[test]
fn shed_filings_across_passes_stream_once_with_the_final_total() {
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let mut coordinator = coordinator();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    for (pass, refused) in [(1u64, 2u64), (2u64, 3u64)] {
        coordinator.registry_mut().record_aggregated_shed(
            "refresh interests refused".into(),
            refused,
            None,
        );
        coordinator.commit_batch(false).unwrap();
        let report = PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let presentation = Presentation::capture(&coordinator, "pid", 0, pass, pass);
        emit_pass_events(&mut writer, &mut state, &report, &presentation, pass).unwrap();
    }
    // The settle disclosure retains the one immutable row.
    let _ = coordinator.disclose_settled_aggregates_for_final();
    coordinator.commit_batch(false).unwrap();
    // Through the real terminal path: flush, then `ended`.
    let last = Presentation::capture(&coordinator, "pid", 0, 2, 2);
    let mut sink = Vec::new();
    assert_eq!(
        finish_output(
            None,
            &mut EventLogState::new(Some(writer)),
            &mut state,
            &last,
            false,
            true,
            &mut WriterStdout(&mut sink),
            None,
            None,
        )
        .exit_code(),
        0
    );
    let document = render_json(&coordinator, "pid", 0, 2, 2);
    let snapshot = document["gaps"].as_array().unwrap();
    assert_eq!(snapshot.len(), 1, "{snapshot:?}");
    assert_eq!(
        snapshot[0]["reason"],
        "5 refresh interests refused at the take boundary (requeue- or ingress-refused)",
    );
    let mut replayed: Vec<serde_json::Value> = Vec::new();
    for line in std::fs::read_to_string(&path).unwrap().lines() {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        match line["kind"].as_str().unwrap() {
            "gap_recorded" => {
                let mut gap = line["event"].clone();
                assert!(gap.get("repeats").is_none(), "identity only: {gap}");
                assert_eq!(gap["index"], replayed.len(), "ordinal index");
                gap.as_object_mut().unwrap().remove("index");
                gap["repeats"] = 1.into();
                replayed.push(gap);
            }
            "gap_repeated" => {
                let index = line["event"]["index"].as_u64().unwrap() as usize;
                replayed[index]["repeats"] = line["event"]["repeats"].clone();
            }
            _ => {}
        }
    }
    assert_eq!(replayed, *snapshot, "stream replay == snapshot");
}

/// A gap that recurs on every pass must let the stream go quiet:
/// `gap_repeated` only at power-of-two crossings (O(log passes)
/// lines), then one exact flush for whatever is outstanding.
#[test]
fn a_steady_recurring_gap_emits_logarithmic_repeat_lines() {
    use crate::discovery::caller_registry::RegistryGap;
    use crate::discovery::engine::inventory_coordinator::PassReport;
    let mut coordinator = coordinator();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    let passes = 100u64;
    let mut per_pass = Vec::new();
    for pass in 1..=passes {
        coordinator.registry_mut().record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "steady".into(),
            reason: "every pass".into(),
            budget: None,
            units: None,
        });
        coordinator.commit_batch(false).unwrap();
        let report = PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let presentation = Presentation::capture(&coordinator, "pid", 0, pass, pass);
        let before = writer.live_events();
        emit_pass_events(&mut writer, &mut state, &report, &presentation, pass).unwrap();
        per_pass.push(writer.live_events() - before);
    }
    let last = Presentation::capture(&coordinator, "pid", 0, passes, passes);
    state
        .gaps
        .emit(&mut writer, &last.gaps, true, passes)
        .unwrap();
    drop(writer);
    let repeated: Vec<u64> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|line| line["kind"] == "gap_repeated")
        .map(|line| line["event"]["repeats"].as_u64().unwrap())
        .collect();
    // Crossings 2,4,8,16,32,64, then the flush's exact 100.
    assert_eq!(repeated, vec![2, 4, 8, 16, 32, 64, 100]);
    // A quiet pass is exactly the pass marker (3..=3 means no repeat line).
    assert_eq!(per_pass[69], 1, "pass 70 is only pass_committed");
    assert_eq!(per_pass[98], 1, "pass 99 is only pass_committed");
}

/// C5.3: a terminal the dashboard cannot take over (here: an fd that
/// cannot be reopened) degrades to the classic path with its report,
/// never to an error or a half-entered screen.
#[test]
fn a_terminal_the_dashboard_cannot_take_over_degrades_to_the_classic_path() {
    let mut stdout = Vec::new();
    let terminal = DashboardIo {
        output: -1,
        input: None,
        account: None,
        stderr_fd: 2,
        stderr: StderrRoute::Leave,
    };
    let code = run_with_terminal(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        None,
        true,
        None,
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| false,
        true,
        &mut WriterStdout(&mut stdout),
        &terminal,
    )
    .unwrap();
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert!(!stdout.contains(&0x1b), "no ANSI on the degraded path");
}

/// C5.3 review M2: for the same input a dashboard run streams exactly
/// what a classic run streams. The dashboard's display reads activity
/// through its trailing 5 s window, the stream through the classic
/// cumulative one: here a counted edge last used 10 s ago is recent for
/// the stream and not for the display, and the stream records still
/// match the classic ones byte for byte.
#[test]
fn a_dashboard_run_streams_what_a_classic_run_streams() {
    use crate::discovery::caller_registry::CoverageNote;
    use crate::discovery::inventory_workload::{Harness, ScaleSpec};
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "m2-stream",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 2,
        first_pid: 83_000,
    });
    harness.commit();
    let started = harness.now_ns();
    let caller = harness.coordinator().adapter().live_id(83_000).unwrap();
    let key = ModuleKey::physical(8, 1, 100_000, Some("sha000000".into()), "/scale/m0.so");
    harness.advance(1_000);
    let at = harness.now_ns();
    {
        let registry = harness.coordinator_mut().registry_mut();
        registry.note_coverage(caller, &key, CoverageNote::Counted { since_ns: at });
        registry.observe_entries(caller, &key, 3, at);
    }
    harness.commit();
    harness.advance(10_000_000_000);
    let now = harness.now_ns();
    let coordinator = harness.coordinator();
    let classic = stream_presentation(coordinator, "pid:83000", started, now);
    let (stream_view, display_view) = dashboard_pass_views(
        coordinator,
        "pid:83000",
        started,
        now,
        crate::inventory_semantics::SemanticCaptureSummary::default(),
    );
    let activity = |view: &Presentation| {
        view.edges
            .iter()
            .map(|edge| format!("{:?}", edge.activity))
            .collect::<Vec<_>>()
    };
    assert_eq!(activity(&classic).len(), 1);
    assert_eq!(activity(&stream_view), activity(&classic));
    assert_ne!(
        activity(&display_view),
        activity(&classic),
        "the scenario must make the windows disagree"
    );
    let report = PassReport {
        pass: 1,
        scanned: 1,
        maps_matched: 1,
        native_callers: 0,
        scan_callers: 1,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let dir = private_tempdir();
    let stream = |name: &str, view: &Presentation| {
        let path = dir.path().join(name);
        let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
        let mut state = StreamState::new();
        emit_pass_events(&mut writer, &mut state, &report, view, now).unwrap();
        let mut sink = Vec::new();
        assert_eq!(
            finish_output(
                None,
                &mut EventLogState::new(Some(writer)),
                &mut state,
                view,
                false,
                true,
                &mut WriterStdout(&mut sink),
                None,
                None,
            )
            .exit_code(),
            0
        );
        std::fs::read(&path).unwrap()
    };
    assert_eq!(
        stream("dashboard.jsonl", &stream_view),
        stream("classic.jsonl", &classic)
    );
    assert_eq!(
        render_json_from_presentation(&stream_view),
        render_json_from_presentation(&classic)
    );
}

mod driver_timing_tests {
    //! Driver commit timing through the production publication path:
    //! ticks commit stale staged batches, and the stop request
    //! flushes staged evidence before native retirement. The
    //! substituted lane I/O below is timing-only (ticks mint
    //! scripted receipts, validation approves): receipt validity is
    //! pinned by the real-H0 tests, while these tests pin commit
    //! timing through the production stage/finalize/commit path.
    use super::*;
    use crate::attach::BackendSelection;
    use crate::attach::capture::NativeDomainId;
    use crate::attach::image_query::CompleteEpochs;
    use crate::discovery::engine::inventory_coordinator::semantics::{
        AttestedSubset, SemanticCallerBinding,
    };
    use crate::discovery::identity::{PinnedObjectId, PinnedObjects};
    use crate::discovery::instances::{
        CallFacts, EntryIp, EpochReading, InstanceId, InstanceRouter, MapRange, Route,
        RouterLimits, StableObservation,
    };
    use crate::inventory_semantics::{
        AttestedSemanticLane, LaneCollectionRefusal, LaneDrainOutcome, LaneNegative, LaneTestIo,
        SemanticBatch, SemanticRefusal,
    };
    use crate::semantic_capture::{
        CurrentPartitionReceipt, CurrentReceiptRefusal, Endpoint, TickReport,
    };
    use p11scope_ebpf_common::InstanceStamp;
    use p11scope_ebpf_common::instance::STAMP_VALID;
    use std::sync::Arc;

    fn router_ids(domain: NativeDomainId, count: usize) -> Vec<InstanceId> {
        let image = ImageIdentity {
            task_cookie: 71,
            exec_id: 0,
        };
        let mut router = InstanceRouter::new(domain, RouterLimits::default());
        let ranges = (0..count)
            .map(|n| {
                let base = 0x7000_0000 + n as u64 * 0x10000;
                MapRange::new(base, base + 0x3000, 0, true)
            })
            .collect();
        router.observe_legacy(StableObservation {
            file_slot: 0,
            reading: EpochReading {
                cookie: 71,
                local: 1,
                global: 0,
                fault: 0,
                record_flags: 0,
                sticky: 0,
            },
            ranges,
            fence: 0,
        });
        (0..count)
            .map(|n| {
                let stamp = InstanceStamp {
                    epoch: 1,
                    file_slot_plus1: 1,
                    flags: STAMP_VALID,
                    ..InstanceStamp::default()
                };
                match router.route(CallFacts {
                    token: n as u64 + 1,
                    domain,
                    image,
                    entry: stamp,
                    ret: stamp,
                    ip: EntryIp::new(0x7000_0000 + n as u64 * 0x10000 + 0x1000),
                    attached_offset: Some(0x1000),
                }) {
                    Route::Joined(id) => id,
                    other => panic!("fixture must route a real instance: {other:?}"),
                }
            })
            .collect()
    }

    fn stub_subset() -> AttestedSubset {
        let slot = crate::plan::Slot {
            index: 0,
            descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
            object: PinnedObjectId(0),
            object_path: "/stub-provider.so".into(),
            file_offset: 0x1200,
            names: vec!["C_SignInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: true,
            module_ids: vec![crate::plan::ModuleId(0)],
        };
        let plan = crate::plan::AttachPlan::from_slots(vec![slot]);
        AttestedSubset::scripted(
            plan,
            stub_pins(),
            std::collections::BTreeMap::from([(
                PinnedObjectId(0),
                std::collections::BTreeSet::from([0]),
            )]),
        )
    }

    fn stub_pins() -> PinnedObjects {
        static PINS: std::sync::OnceLock<std::sync::Mutex<PinnedObjects>> =
            std::sync::OnceLock::new();
        PINS.get_or_init(|| {
            std::sync::Mutex::new({
                use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
                // A small owned fixture, not the test binary: instrumented
                // builds exceed the object limit and refuse every pin.
                let path = crate::discovery::identity::test_fixture::small_owned_object();
                let file = open_object(path).unwrap();
                let inspected = inspect_file(&file).unwrap();
                let mapping = mapping_file_key(&file).unwrap();
                let key = p11scope_manifest::maps::ObjectKey {
                    device: p11scope_manifest::maps::Device {
                        major: mapping.device_major,
                        minor: mapping.device_minor,
                    },
                    inode: mapping.inode,
                };
                crate::discovery::identity::test_fixture::real_scan_pin(
                    path,
                    Some(key),
                    mapping.mount_id,
                    inspected.identity.sha256.as_deref().unwrap(),
                )
            })
        })
        .lock()
        .unwrap()
        .clone()
    }

    struct StubLaneIo {
        image: ImageIdentity,
        endpoint: Endpoint,
        watched: crate::discovery::identity::RetainedInventoryTarget,
        ids: Vec<InstanceId>,
        quiesce: bool,
        pending: bool,
        receipt_free: bool,
        saturated: bool,
        ring_loss: std::collections::VecDeque<u64>,
        ring_loss_fail: std::collections::VecDeque<bool>,
        ring_loss_polls: std::rc::Rc<std::cell::Cell<usize>>,
        stash_loss: std::collections::VecDeque<(u64, u64)>,
        stash_loss_fail: std::collections::VecDeque<bool>,
    }

    impl StubLaneIo {
        fn new(image: ImageIdentity, ids: Vec<InstanceId>) -> Self {
            let pins = crate::discovery::identity::test_fixture::real_scan_pin(
                &std::env::current_exe().unwrap(),
                None,
                1,
                "held-test-image",
            );
            let watched = pins.retain_inventory_target(PinnedObjectId(0)).unwrap();
            Self {
                image,
                endpoint: Endpoint {
                    object: PinnedObjectId(0),
                    file_slot: 0,
                    offset: 0x1200,
                },
                watched,
                ids,
                quiesce: false,
                pending: false,
                receipt_free: false,
                saturated: false,
                ring_loss: std::collections::VecDeque::new(),
                ring_loss_fail: std::collections::VecDeque::new(),
                ring_loss_polls: std::rc::Rc::new(std::cell::Cell::new(0)),
                stash_loss: std::collections::VecDeque::new(),
                stash_loss_fail: std::collections::VecDeque::new(),
            }
        }
    }

    impl LaneTestIo for StubLaneIo {
        fn validate_current(
            &mut self,
            _receipt: &CurrentPartitionReceipt,
            _report: &mut TickReport,
        ) -> Result<(), CurrentReceiptRefusal> {
            Ok(())
        }

        fn tick(&mut self, domain: NativeDomainId) -> Result<SemanticBatch, SemanticRefusal> {
            if self.saturated {
                return Ok(SemanticBatch::scripted(domain, Vec::new(), 0));
            }
            if self.receipt_free {
                return Ok(SemanticBatch::scripted(
                    domain,
                    vec![LaneNegative::CollectionRefused {
                        reason: LaneCollectionRefusal::CollectionFailed,
                    }],
                    0,
                ));
            }
            let id = self.ids.pop().expect("stub router ids exhausted");
            let receipt = CurrentPartitionReceipt::scripted(
                domain,
                self.image,
                Arc::new(PidPin::test_proc_only(std::process::id())),
                self.endpoint,
                0,
                self.watched.share(),
                CompleteEpochs {
                    local: 0,
                    global: 0,
                    fault: 0,
                    sticky: 0,
                    record_flags: 0,
                },
                0,
                Instant::now() + Duration::from_secs(60),
                vec![id],
            );
            SemanticBatch::from_tick_report(
                domain,
                TickReport::scripted(Vec::new(), vec![receipt]),
                Vec::new(),
                0,
            )
        }

        fn refresh(
            &mut self,
            pin: Arc<PidPin>,
            _slot: u32,
        ) -> Result<(Vec<ImageIdentity>, Arc<PidPin>), SemanticRefusal> {
            Ok((Vec::new(), pin))
        }

        fn has_pending_evidence(&self) -> bool {
            self.pending
        }

        fn finish(&mut self, domain: NativeDomainId) -> SemanticBatch {
            SemanticBatch::scripted(domain, Vec::new(), 0)
        }

        fn quiescent(&mut self) -> bool {
            self.quiesce
        }

        fn positions(&mut self) -> Option<[(usize, usize); 2]> {
            Some([(0, 0), (0, 0)])
        }

        fn drain_events_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }

        fn drain_discovery_to(&mut self, _stop: usize, _quantum: usize) -> LaneDrainOutcome {
            LaneDrainOutcome::default()
        }

        fn events_ring_loss(&mut self) -> Option<u64> {
            let value = self.ring_loss.pop_front();
            if value.is_some() {
                self.ring_loss_polls.set(self.ring_loss_polls.get() + 1);
            }
            value
        }

        fn events_ring_loss_fails(&mut self) -> bool {
            self.ring_loss_fail.pop_front().unwrap_or(false)
        }

        fn length_stash_loss(&mut self) -> Option<(u64, u64)> {
            self.stash_loss.pop_front()
        }

        fn length_stash_loss_fails(&mut self) -> bool {
            self.stash_loss_fail.pop_front().unwrap_or(false)
        }

        fn collection_saturated(&self) -> bool {
            self.saturated
        }
    }

    struct DriverScene {
        coordinator: InventoryCoordinator<OsProcessSource>,
        lane: AttestedSemanticLane,
        stub: StubLaneIo,
    }

    fn driver_scene(id_count: usize) -> DriverScene {
        let image = ImageIdentity {
            task_cookie: 7,
            exec_id: 1,
        };
        let mut coordinator = coordinator();
        let pid = std::process::id();
        let caller = coordinator
            .adapter_mut()
            .admit(pid, ImageAuthority::ScanPinned, 50)
            .unwrap();
        let pins = stub_pins();
        let pin = pins.pinned().next().unwrap();
        let module = ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        );
        coordinator.registry_mut().note_mapping(
            caller,
            pid,
            ModuleInfo {
                path: "/task3/provider.so".into(),
                key: module.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: Some("task3".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(1),
                admission_reasons: Vec::new(),
            },
            60,
        );
        coordinator.commit_batch(false).unwrap();
        let lane =
            AttestedSemanticLane::start(stub_subset(), &Scope::Pid(pid), BackendSelection::Auto)
                .expect("shell lane starts");
        let domain = lane.domain();
        coordinator
            .semantic_bindings_mut()
            .insert_for_test(SemanticCallerBinding::scripted(
                caller,
                module,
                domain,
                image,
                Arc::new(PidPin::test_proc_only(pid)),
            ))
            .unwrap();
        let stub = StubLaneIo::new(image, router_ids(domain, id_count));
        DriverScene {
            coordinator,
            lane,
            stub,
        }
    }

    #[test]
    fn receipt_free_staged_batch_commits_on_tick_while_fresh_stays() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        // The first tick stages; a fresh staged batch stays staged
        // across further ticks instead of committing early.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(driver.coordinator.registry().gaps().is_empty());
        driver.on_tick();
        assert!(driver.semantic_staged, "a fresh staged batch stays staged");
        assert_eq!(
            driver.coordinator.registry().gaps().len(),
            0,
            "nothing publishes before the staleness deadline"
        );
        // Age past the deadline: the next tick commits the stale
        // batch first, then stages fresh.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert!(
            driver.semantic_staged,
            "a fresh batch stages after the stale commit"
        );
        assert_eq!(
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "semantic collection refused")
                .count(),
            1,
            "the stale batch publishes through the tick commit"
        );
        assert!(
            driver
                .semantic
                .as_ref()
                .unwrap()
                .staged_semantic_age()
                .is_some_and(|age| age < STAGED_SEMANTIC_MAX_AGE),
            "the restaged batch is fresh"
        );
    }

    #[test]
    fn saturated_tick_commits_promptly_without_waiting_for_a_pass() {
        let mut scene = driver_scene(2);
        scene.stub.saturated = true;
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        // A saturated collection quantum means the EVENTS ring likely
        // still holds more: the tick commits promptly so the next
        // service drains again, instead of waiting for the next pass
        // or the staleness deadline.
        driver.on_tick();
        assert!(
            !driver.semantic_staged,
            "a saturated batch commits on its own tick"
        );
        assert_eq!(
            driver.commit_calls, 1,
            "one prompt commit per saturated tick"
        );
        driver.on_tick();
        assert!(
            !driver.semantic_staged,
            "every saturated tick commits promptly"
        );
        assert_eq!(driver.commit_calls, 2, "the drain loop commits every tick");
    }

    #[test]
    fn events_ring_loss_rise_discloses_a_named_gap_and_counts() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        scene.stub.ring_loss = std::collections::VecDeque::from([0, 7, 7, 12]);
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        let ring_gaps = |driver: &ClassicDriver<'_>| {
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .zip(driver.coordinator.registry().gap_repeats().iter())
                .filter(|(gap, _)| gap.subject == "native capture events lost")
                .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
                .collect::<Vec<_>>()
        };
        let lane_counts = |driver: &ClassicDriver<'_>| {
            let lane = driver.semantic.as_ref().unwrap();
            let summary = lane.semantic_summary();
            (
                lane.shed_calls_disclosed(),
                lane.events_ring_loss_disclosed(),
                summary.unrouted_returns,
                summary.events_lost,
            )
        };
        // The first tick stages without committing: nothing disclosed.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(ring_gaps(&driver).is_empty());
        assert_eq!(lane_counts(&driver), (0, 0, 0, 0));
        // First commit reads a zero counter: still quiet.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert!(ring_gaps(&driver).is_empty());
        assert_eq!(lane_counts(&driver), (0, 0, 0, 0));
        // The counter rises to 7: one named gap plus exact counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            ring_gaps(&driver),
            [(
                "the EVENTS ring was full; the kernel refused records \
                     before the drain could read them \
                     (kernel reserve failures; exact count in events_lost)"
                    .to_string(),
                1
            )],
            "a rise discloses one named gap"
        );
        assert_eq!(lane_counts(&driver), (0, 7, 0, 7));
        // A flat read discloses nothing new.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(ring_gaps(&driver).len(), 1);
        assert_eq!(ring_gaps(&driver)[0].1, 1);
        assert_eq!(lane_counts(&driver), (0, 7, 0, 7));
        // The next rise accumulates onto the same gap row and counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(ring_gaps(&driver).len(), 1);
        assert_eq!(
            ring_gaps(&driver)[0].1,
            2,
            "rises coalesce onto one gap row"
        );
        assert_eq!(lane_counts(&driver), (0, 12, 0, 12));
    }

    #[test]
    fn events_ring_loss_read_failure_discloses_unknown_gap_once() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        // Two failed reads, then a successful read of 5: the
        // failures disclose one unknown gap, the success the
        // usual named loss.
        scene.stub.ring_loss_fail = std::collections::VecDeque::from([true, true, false]);
        scene.stub.ring_loss = std::collections::VecDeque::from([5]);
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        let gaps_by_subject = |driver: &ClassicDriver<'_>, subject: &str| {
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .zip(driver.coordinator.registry().gap_repeats().iter())
                .filter(|(gap, _)| gap.subject == subject)
                .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
                .collect::<Vec<_>>()
        };
        // The first tick stages without committing: nothing disclosed.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(gaps_by_subject(&driver, "native capture events loss unknown").is_empty());
        // The first failed read discloses one unknown gap, and no
        // counted loss (the counter never answered).
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
                gaps_by_subject(&driver, "native capture events loss unknown"),
                [(
                    "the EVENTS ring-loss counter could not be read; events_lost may undercount until a later good read restores the exact cumulative total"
                        .to_string(),
                    1
                )],
                "a failed read discloses one unknown gap"
            );
        assert!(gaps_by_subject(&driver, "native capture events lost").is_empty());
        // A repeat failure discloses nothing new.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "native capture events loss unknown").len(),
            1
        );
        assert_eq!(
            gaps_by_subject(&driver, "native capture events loss unknown")[0].1,
            1,
            "repeat failures never re-record the unknown gap"
        );
        // The successful read discloses the usual named loss.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "native capture events lost").len(),
            1,
            "a later success still discloses its rise"
        );
        let lane = driver.semantic.as_ref().unwrap();
        let summary = lane.semantic_summary();
        assert_eq!(
            (
                lane.shed_calls_disclosed(),
                lane.events_ring_loss_disclosed(),
                summary.unrouted_returns,
                summary.events_lost
            ),
            (0, 5, 0, 5)
        );
    }

    #[test]
    fn length_stash_loss_discloses_named_gap_and_summary_counts() {
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        // One failed read, then (3,1), flat, then (5,4): the
        // failure discloses one unknown gap, the rises one named
        // gap with exact counts that coalesce and accumulate.
        scene.stub.stash_loss_fail = std::collections::VecDeque::from([true, false, false, false]);
        scene.stub.stash_loss = std::collections::VecDeque::from([(3, 1), (3, 1), (5, 4)]);
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        let gaps_by_subject = |driver: &ClassicDriver<'_>, subject: &str| {
            driver
                .coordinator
                .registry()
                .gaps()
                .iter()
                .zip(driver.coordinator.registry().gap_repeats().iter())
                .filter(|(gap, _)| gap.subject == subject)
                .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
                .collect::<Vec<_>>()
        };
        let stash_counts = |driver: &ClassicDriver<'_>| {
            let lane = driver.semantic.as_ref().unwrap();
            let summary = lane.semantic_summary();
            (
                lane.length_stash_loss_disclosed(),
                summary.length_insert_failures,
                summary.length_stash_mismatches,
            )
        };
        // The first tick stages without committing: nothing disclosed.
        driver.on_tick();
        assert!(driver.semantic_staged, "the first tick stages");
        assert!(gaps_by_subject(&driver, "key sizes loss unknown").is_empty());
        assert!(gaps_by_subject(&driver, "key sizes lost some lengths").is_empty());
        assert_eq!(stash_counts(&driver), ((0, 0), 0, 0));
        // The failed read discloses one unknown gap, and no
        // counted loss (the counters never answered).
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
                gaps_by_subject(&driver, "key sizes loss unknown"),
                [(
                    "the length-stash counters could not be read; the summary may undercount until a later good read restores the exact cumulative totals"
                        .to_string(),
                    1
                )],
                "a failed read discloses one unknown gap"
            );
        assert!(gaps_by_subject(&driver, "key sizes lost some lengths").is_empty());
        assert_eq!(stash_counts(&driver), ((0, 0), 0, 0));
        // The rise to (3,1) discloses one named gap plus exact counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
                gaps_by_subject(&driver, "key sizes lost some lengths"),
                [(
                    "the length stash dropped retention (a full map or a stale row; exact counts in the semantic capture summary)"
                        .to_string(),
                    1
                )],
                "a rise discloses one named gap"
            );
        assert_eq!(stash_counts(&driver), ((3, 1), 3, 1));
        // A flat read discloses nothing new.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths").len(),
            1
        );
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths")[0].1,
            1
        );
        assert_eq!(stash_counts(&driver), ((3, 1), 3, 1));
        // The next rise accumulates onto the same gap row and counts.
        driver
            .semantic
            .as_mut()
            .unwrap()
            .age_staged_for_test(Instant::now() - STAGED_SEMANTIC_MAX_AGE - Duration::from_secs(1));
        driver.on_tick();
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths").len(),
            1
        );
        assert_eq!(
            gaps_by_subject(&driver, "key sizes lost some lengths")[0].1,
            2,
            "rises coalesce onto one gap row"
        );
        assert_eq!(stash_counts(&driver), ((5, 4), 5, 4));
    }

    #[test]
    fn stop_request_flushes_staged_evidence_before_retirement() {
        let mut scene = driver_scene(2);
        // Stashed quiet evidence awaits the stop; the producer is
        // already quiet, so the drain pre-flushes then quiesces.
        scene.stub.pending = true;
        scene.stub.quiesce = true;
        scene.lane.install_test_io(Box::new(scene.stub));
        // Seed an unpublished batch to exercise the stop hook's
        // fallback flush (ordinary receipt-bearing ticks now
        // publish immediately).
        let batch = scene
            .lane
            .tick(
                scene
                    .coordinator
                    .semantic_bindings_mut()
                    .bindings_for_tick(),
            )
            .unwrap();
        scene.coordinator.stage_semantic_batch(batch);
        scene.lane.note_semantic_staged();
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: true,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        assert!(driver.semantic_staged, "one quantum stages");
        assert_eq!(driver.coordinator.registry().instances().count(), 0);
        // The stop request flushes before native retirement would
        // run: the staged quantum publishes, the drain pre-flushes
        // stashed evidence, and H0 finishes.
        driver.on_stop_requested();
        assert!(
            !driver.semantic_staged,
            "the staged quantum publishes at stop request"
        );
        assert_eq!(
            driver.coordinator.registry().instances().count(),
            2,
            "staged plus pre-flushed evidence publish before retirement"
        );
        assert!(
            driver.semantic.as_ref().unwrap().is_finished(),
            "H0 stops at stop request"
        );
        // The post-retirement hook is a no-op once finished.
        driver.on_lane_stopped();
        assert_eq!(
            driver.coordinator.registry().instances().count(),
            2,
            "the safety net publishes nothing twice"
        );
    }

    #[test]
    fn terminal_sequence_polls_ring_loss_before_reading_stop_counts() {
        // Isolate from lines other tests on this thread warned: the
        // recorder is thread-local and every read drains.
        take_warned_for_test();
        // The counter stays flat through the terminal commits,
        // then rises: only a poll after the last commit discloses
        // it on the stop line. The poll count pins the rise to
        // that terminal poll rather than an earlier commit.
        let mut scene = driver_scene(2);
        scene.stub.receipt_free = true;
        // Quiescent with nothing pending: the drain commits no
        // batch, so the only polls are the Finish commit's and
        // the terminal poll's.
        scene.stub.quiesce = true;
        scene.stub.ring_loss = std::collections::VecDeque::from([0, 7]);
        let polls = scene.stub.ring_loss_polls.clone();
        scene.lane.install_test_io(Box::new(scene.stub));
        let mut driver = ClassicDriver {
            coordinator: &mut scene.coordinator,
            inventory_scope: None,
            scope: InventoryRunScope::Pid(std::process::id()),
            seal_scope: Scope::Pid(std::process::id()),
            cgroup: None,
            max_scan_pids: None,
            guard: UnavailableImageGuard,
            deadline: None,
            attach_backend: crate::attach::BackendSelection::Auto,
            identity: None,
            display: None,
            semantic: Some(scene.lane),
            scan_seal_pending: false,
            scan_seal_settle: ScanSealSettle::default(),
            semantic_staged: false,
            seated_summary: None,
            second_signal: None,
            lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
            completion_source: None,
            pending_install: None,
            installed_promotion: None,
            retiring: None,
            joint_finish: JointFinishDriver::NotBegun,
            stop_requested: false,
            prearm_stop_probe: None,
            prearm_probe_stop: None,
            joint_first_error: None,
            suspended: false,
            joint_commit_pending: false,
            joint_tick_refusal: None,
            joint_commit_retries: 0,
            #[cfg(test)]
            terminal_seq_calls: 0,
            #[cfg(test)]
            reclaim_calls: Vec::new(),
            #[cfg(test)]
            joint_begin_calls: 0,
            #[cfg(test)]
            joint_step_calls: 0,
            #[cfg(test)]
            joint_commit_polls: 0,
            #[cfg(test)]
            take_promotion_work_calls: 0,
            #[cfg(test)]
            drive_pending_install_calls: 0,
            #[cfg(test)]
            service_caller_metadata_calls: 0,
            #[cfg(test)]
            commit_calls: 0,
        };
        driver.semantic.as_mut().unwrap().note_shed_calls(3);
        driver.on_stop_requested();
        assert_eq!(
            take_warned_for_test(),
            vec![crate::inventory_semantics::semantic_stop_line(
                0, 0, 3, 7, 1, 0, 0, 0, 0
            )],
            "the stop line carries loss past the last terminal commit"
        );
        assert_eq!(
            polls.get(),
            2,
            "the rise lands on the terminal poll, not a commit"
        );
    }
}

// Retained dispositions, suspension and the finite-stop consumer
// (§6.1, §6.3, §6.4, §7): the driver fixtures live beside the
// promotion tests; only the coordinator stays local (it would
// collide with this module's own).
use super::promotion_driver_tests::{
    CountingSource, WindDownIo, completed_joint_lane, driver_with_display, gaps, headless_display,
    joint_lane, queue_request, wind_down_lane,
};
use crate::inventory_capture::{
    BlockDisposition, ClassicCompletion, ClassicOutcome, FacadeLane, LoopClock, Publish,
    RetainedBlock, RetainedClassicRun, RetainedWorkBudget, Stopped, ZERO_PASS_GAP_SUBJECT,
    ZeroPassCause, ZeroPassStop,
};
use crate::inventory_promotion::PromotionState;

/// A consumption clock over a caller-held stop closure: the
/// retained run already sampled its cause, so this clock only
/// bounds native steps. Shared with the Driver cells.
pub(crate) fn consume_clock(stop_now: &dyn Fn() -> bool) -> LoopClock<'_> {
    LoopClock {
        deadline: None,
        stop: stop_now,
        now: &std::time::Instant::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    }
}

/// Retain through the real classic loop: the caller presets the
/// pending publication (Polling, or the commit flag) and seats
/// the lane; the loop suspends at its first wait site with the
/// requested stop cause, before any collection. Scan lane: no
/// native owner, no BPF. Shared with the Driver cells.
pub(crate) fn retain_with_cause(
    driver: &mut ClassicDriver<'_>,
    cause: ZeroPassCause,
    initial_error: Option<anyhow::Error>,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    let stop = cause == ZeroPassCause::OperatorStop;
    let stop_now = || stop;
    let clock = LoopClock {
        deadline: (cause == ZeroPassCause::Deadline)
            .then(|| std::time::Instant::now() - std::time::Duration::from_secs(1)),
        stop: &stop_now,
        now: &std::time::Instant::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    };
    crate::inventory_capture::run_classic_finalizing(
        driver,
        None,
        &clock,
        initial_error,
        &mut |_, _| Ok(()),
    )
}

/// Retain with an error but no stop cause: the initial-error
/// path suspends on the pending publication without sampling
/// any stop. The N1 wait needs its causeless run.
pub(crate) fn retain_with_error_no_stop(
    driver: &mut ClassicDriver<'_>,
    text: &str,
) -> crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane> {
    let stop_now = || false;
    let clock = LoopClock {
        deadline: None,
        stop: &stop_now,
        now: &std::time::Instant::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    };
    crate::inventory_capture::run_classic_finalizing(
        driver,
        None,
        &clock,
        Some(anyhow::anyhow!("{text}")),
        &mut |_, _| Ok(()),
    )
}

/// The retained run beside its driver, or an assertion failure
/// naming the missing retention. Shared with the Driver cells.
pub(crate) fn retained_run_of(
    outcome: crate::inventory_capture::ClassicOutcome<crate::inventory_capture::FacadeLane>,
) -> (
    RetainedClassicRun<crate::inventory_capture::FacadeLane>,
    Option<anyhow::Error>,
) {
    assert!(
        outcome.retained.is_some(),
        "the loop retains its run beside the driver"
    );
    match outcome.into_completion() {
        Ok(ClassicCompletion::Retained { run, error }) => (run, error),
        _ => panic!("retention keeps the run"),
    }
}

#[test]
fn suspended_hooks_service_only_joint_frame_and_finish() {
    use std::cell::Cell;
    use std::rc::Rc;

    // The suspension gate latches only (§6.2): no terminal I/O,
    // no drain, no publication, no owner extraction.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.on_publication_suspended();
        assert!(driver.suspended, "the hook latches suspension");
        assert_eq!(driver.terminal_seq_calls, 0, "no terminal sequence");
        assert_eq!(driver.joint_begin_calls, 0, "no finish begin");
        assert_eq!(driver.joint_step_calls, 0, "no driver step");
        assert_eq!(driver.joint_commit_polls, 0, "no commit poll");
        assert_eq!(driver.commit_calls, 0, "no commit");
        assert!(driver.semantic.is_some(), "no owner extraction at the gate");
        assert!(
            !driver
                .semantic
                .as_ref()
                .expect("lane")
                .joint_finish_disposition_required(),
            "no latch at the gate"
        );
    }

    // Eight suspended cycles over a polling Joint lane: the
    // finish polls, everything else stays quiet.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let mut io = WindDownIo::completing();
        let ticks = Rc::new(Cell::new(0));
        io.ticks = Rc::clone(&ticks);
        // In-flight through the scripted poll: the finish polls
        // on without latching while suspended.
        let mut lane = joint_lane(io, false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.semantic = Some(lane);
        driver.joint_finish = JointFinishDriver::Polling;
        driver.suspended = true;
        queue_request(driver.display.as_mut().expect("display"));
        let display_ticks = driver.display.as_ref().expect("display").account().ticks;
        for _ in 0..8 {
            driver.on_native_service(None);
            driver.on_tick();
        }
        assert_eq!(
            driver.take_promotion_work_calls, 0,
            "suspension takes no promotion work"
        );
        assert_eq!(
            driver.drive_pending_install_calls, 0,
            "suspension drives no held install"
        );
        assert_eq!(
            driver.service_caller_metadata_calls, 0,
            "suspension services no caller metadata"
        );
        assert_eq!(ticks.get(), 0, "suspension ticks no lane");
        assert_eq!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Queued,
            "the queued request waits untouched"
        );
        assert!(
            driver.lifecycle.is_idle(),
            "no preparation starts while suspended"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "selected promotion refused"),
            "no refusal while suspended: {:?}",
            gaps(&mut driver)
        );
        assert_eq!(
            driver.joint_step_calls, 8,
            "every cycle polls the joint finish"
        );
        assert_eq!(
            driver.joint_commit_polls, 0,
            "no pending commit means no commit poll"
        );
        assert_eq!(driver.joint_begin_calls, 0, "polling never re-begins");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Polling,
            "an in-flight lane polls without latching"
        );
        assert!(driver.semantic.is_some(), "the polling lane is kept");
        assert_eq!(
            driver.display.as_ref().expect("display").account().ticks,
            display_ticks + 8,
            "every cycle still ticks the display"
        );
    }

    // A legacy lane gets nothing while suspended: no lane tick,
    // and the lane survives (no finish step exists for it).
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let mut io = WindDownIo::completing();
        let ticks = Rc::new(Cell::new(0));
        io.ticks = Rc::clone(&ticks);
        let mut lane = joint_lane(io, false);
        lane.set_test_joint_frame(false);
        lane.set_test_joint_machine(false);
        driver.semantic = Some(lane);
        driver.suspended = true;
        for _ in 0..8 {
            driver.on_tick();
        }
        assert_eq!(ticks.get(), 0, "a legacy lane is not ticked");
        assert_eq!(driver.joint_begin_calls, 0, "no begin for legacy");
        assert_eq!(driver.joint_step_calls, 0, "no step for legacy");
        assert!(
            driver.semantic.is_some(),
            "the legacy lane survives suspension"
        );
        // Positive control: unsuspended, the same lane ticks.
        driver.suspended = false;
        driver.on_tick();
        assert_eq!(ticks.get(), 1, "the spy observes a real lane tick");
    }

    // A pending commit polls the joint commit, never begins.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.joint_commit_pending = true;
        driver.suspended = true;
        driver.on_tick();
        assert_eq!(
            driver.joint_commit_polls, 1,
            "one suspended cycle polls the pending commit"
        );
        assert_eq!(
            driver.joint_begin_calls, 0,
            "a pending commit never begins the finish"
        );
    }

    // After the commit completes, the finish begins once; a
    // polling lane then polls its finish every cycle.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.suspended = true;
        driver.on_tick();
        assert_eq!(
            driver.joint_begin_calls, 1,
            "after the commit completes, the finish begins once"
        );
        assert_eq!(
            driver.joint_commit_polls, 0,
            "no pending commit means no commit poll"
        );

        {
            let mut coordinator2 = coordinator();
            let headless = headless_display();
            let mut driver = driver_with_display(&mut coordinator2, headless.display);
            driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
            driver.joint_finish = JointFinishDriver::Polling;
            driver.suspended = true;
            for _ in 0..8 {
                driver.on_tick();
            }
            assert!(
                driver.joint_step_calls >= 1,
                "a polling lane polls its finish: {}",
                driver.joint_step_calls
            );
        }
    }

    // Positive controls: unsuspended hooks run everything the
    // suspended cycles above skipped.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        queue_request(driver.display.as_mut().expect("display"));
        driver.on_native_service(None);
        driver.on_tick();
        assert_eq!(
            driver.service_caller_metadata_calls, 1,
            "the metadata spy observes a real service"
        );
        assert_eq!(
            driver.take_promotion_work_calls, 1,
            "the take spy observes a real take"
        );
        assert_eq!(
            driver.drive_pending_install_calls, 1,
            "the install spy observes a real drive"
        );
        assert_ne!(
            driver.display.as_ref().expect("display").promotion_state(),
            PromotionState::Queued,
            "unsuspended, the request is taken"
        );
    }
}

#[test]
fn joint_driver_retained_path_begins_finish_from_suspended_tick() {
    // The retained path begins from the suspended tick, never
    // through the stop request: an unfinished lane abandons
    // through the begin refusal with the stop unlatched.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.suspended = true;
        driver.on_tick();
        assert_eq!(
            driver.joint_begin_calls, 1,
            "the suspended tick begins the retained finish once"
        );
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the begin refusal abandons"
        );
        assert!(
            !driver.stop_requested,
            "the retained path never calls on_stop_requested"
        );
        assert_eq!(
            driver.terminal_seq_calls, 0,
            "no terminal sequence on the retained path"
        );
        assert!(driver.suspended, "suspension sticks");
    }
    // Twin: a finished lane resumes at the wound-down phase.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
        driver.suspended = true;
        driver.on_tick();
        assert_eq!(driver.joint_begin_calls, 1, "the tick begins once");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "a finished lane resumes at the wound-down phase"
        );
        assert!(
            !driver.stop_requested,
            "the retained path never calls on_stop_requested"
        );
        assert!(
            driver.semantic.is_some(),
            "the published lane is kept for the wound-down"
        );
    }
}

#[test]
fn dispose_retained_publication_steps_joint_driver_once_per_call() {
    use std::time::{Duration, Instant};

    fn budget() -> RetainedWorkBudget {
        RetainedWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        }
    }

    // NotBegun with a pending commit: one commit poll, no begin.
    // The pending commit itself suspends the loop.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.joint_commit_pending = true;
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        assert!(driver.suspended, "retention suspends the driver");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::NotBegun,
            "retention begins nothing"
        );
        let mut budget = budget();
        let disposition: Result<BlockDisposition, anyhow::Error> =
            driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
        assert_eq!(driver.joint_commit_polls, 1, "one call polls once");
        assert_eq!(driver.joint_begin_calls, 0, "a pending commit never begins");
        assert_eq!(driver.joint_step_calls, 0, "no begun step runs");
        // The substituted commit refusal takes the finite stop, so
        // nothing stays pending afterwards.
        assert_eq!(
            disposition.unwrap(),
            BlockDisposition::Resolved,
            "the held lane leaves nothing pending"
        );
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the commit refusal abandons"
        );
        assert!(driver.semantic.is_none(), "the lane is held");
    }

    // NotBegun with no pending commit: one begin, no commit poll.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        driver.joint_finish = JointFinishDriver::NotBegun;
        let mut budget = budget();
        let disposition: Result<BlockDisposition, anyhow::Error> =
            driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
        assert_eq!(driver.joint_begin_calls, 1, "one call begins once");
        assert_eq!(driver.joint_commit_polls, 0, "no pending commit, no poll");
        assert_eq!(
            disposition.unwrap(),
            BlockDisposition::Resolved,
            "the held lane leaves nothing pending"
        );
    }

    // Polling: each call polls the finish once and stays pending.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        // In-flight through the scripted poll: the finish polls
        // on without latching.
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_finish_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
        driver.semantic = Some(lane);
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        let mut budget = budget();
        for step in 1..=3 {
            let disposition: Result<BlockDisposition, anyhow::Error> =
                driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
            assert_eq!(
                driver.joint_step_calls, step,
                "call {step} spends one finish poll"
            );
            assert_eq!(
                disposition.unwrap(),
                BlockDisposition::Pending,
                "a polling finish holds its block"
            );
        }
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Polling,
            "an in-flight lane polls without latching"
        );
        assert!(driver.semantic.is_some(), "the polling lane is kept");
        assert_eq!(driver.joint_begin_calls, 0, "polling never re-begins");
        assert_eq!(driver.joint_commit_polls, 0, "polling polls no commit");
    }

    // Published: one wound-down poll; the published publication
    // resolves while the detach keeps reaping on ticks.
    {
        let mut coord = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coord, headless.display);
        let (io, gate) = WindDownIo::gated();
        let polls = std::rc::Rc::clone(&io.polls);
        driver.semantic = Some(joint_lane(io, true));
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, _) = retained_run_of(outcome);
        driver.joint_finish = JointFinishDriver::Published;
        let mut budget = budget();
        let disposition: Result<BlockDisposition, anyhow::Error> =
            driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
        assert_eq!(polls.get(), 1, "one call reaps the detach once");
        assert_eq!(
            disposition.unwrap(),
            BlockDisposition::Resolved,
            "a published finish resolves its publication block"
        );
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Published,
            "the pending detach keeps its phase"
        );
        assert!(driver.semantic.is_some(), "the lane is kept");
        assert!(
            driver.joint_first_error.is_none(),
            "no error on the wound-down path"
        );
        // Our gate handle drops; the detach stays pending, never joined.
        drop(gate);
    }
}

#[test]
fn dispose_retained_publication_abandons_on_i2_trigger() {
    use std::time::{Duration, Instant};

    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::completing();
    let drops = std::rc::Rc::new(std::cell::Cell::new(0));
    io.drop_spy = Some(std::rc::Rc::clone(&drops));
    let detach_polls = std::rc::Rc::clone(&io.polls);
    let mut lane = joint_lane(io, false);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, _) = retained_run_of(outcome);
    let revision_before = driver.coordinator.registry().facts_revision();
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_millis(10),
    };
    let disposition: Result<BlockDisposition, anyhow::Error> =
        driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
    assert_eq!(
        disposition.unwrap(),
        BlockDisposition::Resolved,
        "the abandoned lane leaves nothing pending"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the I2 trigger abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert_eq!(detach_polls.get(), 0, "the abandon never joins");
    assert_eq!(
        driver.coordinator.registry().facts_revision(),
        revision_before + 1,
        "the abandon commits once, best effort"
    );
    let abandons: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish abandoned for exit")
        .collect();
    assert_eq!(
        abandons.len(),
        1,
        "exactly one abandon gap: {:?}",
        gaps(&mut driver)
    );
}

#[test]
fn dispose_retained_publication_abandon_names_latched_storage_refusal() {
    use std::time::{Duration, Instant};

    // Clear the posed reason even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedReason;
    impl Drop for ClearPosedReason {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(
                    None,
                );
        }
    }
    let _clear = ClearPosedReason;
    // Substituted lanes carry no live machine to latch, so the
    // storage refusal is posed (like the lane's `scripted_*` seams
    // stage machine behavior); the hold still reads it through the
    // production accessor. The lane's own Finish flag stays a
    // different refusal, so the machine latch must win by name.
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(Some(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    ));
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::completing();
    let drops = std::rc::Rc::new(std::cell::Cell::new(0));
    io.drop_spy = Some(std::rc::Rc::clone(&drops));
    let mut lane = joint_lane(io, false);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::Unavailable);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, _) = retained_run_of(outcome);
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_millis(10),
    };
    let disposition: Result<BlockDisposition, anyhow::Error> =
        driver.dispose_retained(RetainedBlock::Publication, &mut run, &mut budget);
    assert_eq!(
        disposition.unwrap(),
        BlockDisposition::Resolved,
        "the abandoned lane leaves nothing pending"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the I2 trigger abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("provider_storage_refused"),
        "the first error names the latched refusal"
    );
    let abandons: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish abandoned for exit")
        .collect();
    assert_eq!(
        abandons.as_slice(),
        &[(
            "joint finish abandoned for exit".to_string(),
            "provider_storage_refused".to_string()
        )],
        "the abandon gap names the latched refusal: {:?}",
        gaps(&mut driver)
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(None);
}

#[test]
fn not_begun_fail_held_gap_names_latched_storage_refusal() {
    // Clear the posed reason even if an assertion panics: the
    // override is thread-local and must not leak into the next
    // test on this thread.
    struct ClearPosedReason;
    impl Drop for ClearPosedReason {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(
                    None,
                );
        }
    }
    let _clear = ClearPosedReason;
    // No graph refusal is seeded, so the coordinator's terminal
    // refusal stays None: only the posed machine latch can name
    // the hold. The commit poll fails with a different,
    // non-retryable refusal, so the latch must win by name.
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(Some(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    ));
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_commit_poll_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::Unavailable,
    )));
    driver.semantic = Some(lane);
    driver.joint_commit_pending = true;
    driver.step_retained_joint_finish();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the finished-lane refusal abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("provider_storage_refused"),
        "the first error names the latched refusal"
    );
    let held: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish held for exit")
        .collect();
    assert_eq!(
        held.as_slice(),
        &[(
            "joint finish held for exit".to_string(),
            "provider_storage_refused".to_string()
        )],
        "the held gap names the latched refusal: {:?}",
        gaps(&mut driver)
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(None);
}

#[test]
fn not_begun_fail_held_gap_names_graph_refusal_first() {
    // Precedence twin: with both a terminal graph refusal and a
    // posed machine latch, the graph refusal wins in the first
    // error and the held gap, matching the hold's documented
    // graph-first order.
    struct ClearPosedReason;
    impl Drop for ClearPosedReason {
        fn drop(&mut self) {
            crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(
                    None,
                );
        }
    }
    let _clear = ClearPosedReason;
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(Some(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    ));
    let mut coordinator = coordinator();
    coordinator
        .seed_collected_graph_refusal_for_test("terminal graph refused before native mutation");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_scripted_commit_poll_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::Unavailable,
    )));
    driver.semantic = Some(lane);
    driver.joint_commit_pending = true;
    driver.step_retained_joint_finish();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the finished-lane refusal abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("terminal graph refused before native mutation"),
        "the first error names the graph refusal"
    );
    let held: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish held for exit")
        .collect();
    assert_eq!(
        held.as_slice(),
        &[(
            "joint finish held for exit".to_string(),
            "terminal graph refused before native mutation".to_string()
        )],
        "the held gap names the graph refusal: {:?}",
        gaps(&mut driver)
    );
    crate::inventory_semantics::AttestedSemanticLane::pose_joint_disposition_reason_for_test(None);
}

#[test]
fn not_begun_running_conversion_names_phase_and_rearms_in_the_stop() {
    // The terminal not-begun step converts a running-commit refusal
    // like the Poll path and names the same suffix: the latched
    // phase and the earlier re-arms (posed: substituted lanes seat
    // no live machine).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_commit_poll_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::Unavailable,
    )));
    lane.set_scripted_joint_latched_phase_for_test(Some("BindingKeys"));
    lane.set_scripted_joint_rearms_for_test(3);
    driver.semantic = Some(lane);
    driver.joint_commit_pending = true;
    driver.step_retained_joint_finish();
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the conversion abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable at BindingKeys; the lane had already continued past 3 interruptions; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the phase and the earlier re-arms"
    );
}

#[test]
fn dispose_retained_non_joint_blocks_resolve_through_table() {
    use std::time::{Duration, Instant};

    // Blocks the loop's table owns resolve with no driver step,
    // on joint and legacy lanes alike.
    for joint in [true, false] {
        for block in [
            RetainedBlock::Publication,
            RetainedBlock::Collected,
            RetainedBlock::ScopedCompletion,
            RetainedBlock::Native,
        ] {
            // A joint lane only reaches this arm for non-joint
            // blocks; Publication on a joint lane steps above.
            if joint && block == RetainedBlock::Publication {
                continue;
            }
            let mut coord = coordinator();
            let headless = headless_display();
            let mut driver = driver_with_display(&mut coord, headless.display);
            let mut lane = joint_lane(WindDownIo::completing(), true);
            if !joint {
                lane.set_test_joint_frame(false);
                lane.set_test_joint_machine(false);
            }
            driver.semantic = Some(lane);
            driver.joint_finish = JointFinishDriver::Polling;
            let outcome = super::tests::retain_with_cause(
                &mut driver,
                crate::inventory_capture::ZeroPassCause::OperatorStop,
                None,
            );
            let (mut run, _) = retained_run_of(outcome);
            if !joint {
                driver.joint_finish = JointFinishDriver::NotBegun;
            }
            let mut budget = RetainedWorkBudget {
                remaining_actions: 1024,
                deadline: Instant::now() + Duration::from_millis(10),
            };
            let disposition: Result<BlockDisposition, anyhow::Error> =
                driver.dispose_retained(block, &mut run, &mut budget);
            assert_eq!(
                disposition.unwrap(),
                BlockDisposition::Resolved,
                "joint={joint} block={block:?} resolves without a step"
            );
            assert_eq!(driver.joint_begin_calls, 0, "no begin");
            assert_eq!(driver.joint_step_calls, 0, "no step");
            assert_eq!(driver.joint_commit_polls, 0, "no commit poll");
        }
    }
}

#[test]
fn classic_consumer_retains_run_driver_and_coordinator() {
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.display = None;
    let io = WindDownIo::completing();
    let detach_polls = std::rc::Rc::clone(&io.polls);
    driver.semantic = Some(completed_joint_lane(io));
    driver.joint_finish = JointFinishDriver::Polling;
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    // The suspension gate ran inside retention and did nothing else.
    assert!(driver.suspended, "retention suspends the driver");
    assert_eq!(
        driver.terminal_seq_calls, 0,
        "the gate runs no terminal I/O"
    );
    assert_eq!(driver.joint_begin_calls, 0, "the gate begins nothing");
    assert_eq!(driver.joint_step_calls, 0, "the gate steps nothing");
    assert_eq!(driver.commit_calls, 0, "the gate commits nothing");
    // The same run, driver and coordinator stay together.
    let (run, error) = retained_run_of(outcome);
    assert_eq!(run.stop_cause, Some(ZeroPassCause::OperatorStop));
    assert_eq!(run.completed_passes, 0);
    assert!(error.is_none(), "no error on the stop path");
    assert!(driver.semantic.is_some(), "the driver keeps its lane");
    assert_eq!(driver.coordinator.passes(), 0, "the coord stays queryable");
    // The consumer drains the retained run to its terminal outcome.
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error,
        zero_pass: None,
        retained: Some(run),
    };
    let (stopped, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "a scan run stops no native lane");
    assert!(error.is_none(), "no error on the stop path");
    let zero = zero_pass.expect("zero passes by stop report once");
    assert_eq!(zero.cause, ZeroPassCause::OperatorStop, "cause kept");
    assert_eq!(zero.discarded, 0, "nothing collected past the stop");
    let zeros: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == ZERO_PASS_GAP_SUBJECT)
        .collect();
    assert_eq!(zeros.len(), 1, "one zero-pass gap: {:?}", gaps(&mut driver));
    assert!(driver.semantic.is_none(), "the joined lane hands off");
    assert!(detach_polls.get() > 0, "the original detach was polled");
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Published,
        "the finished lane completes without abandonment"
    );
    assert!(driver.joint_first_error.is_none());

    // A synchronous first stop of an unfinished Joint lane also
    // returns its abandoned Finish error through the consumer.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        driver.display = None;
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        assert!(
            outcome.retained.is_none(),
            "no pending publication means no retention"
        );
        assert!(!driver.suspended, "a synchronous run never suspends");
        assert_eq!(driver.joint_finish, JointFinishDriver::Abandoned);
        let first_error = driver
            .joint_first_error
            .clone()
            .expect("the stop hook kept its first error");
        let stop = std::cell::Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        let error = error.expect("the abandoned Finish returns its original error");
        assert_eq!(error.to_string(), first_error);
        assert_eq!(crate::run::failure_exit_code(&error), 1);
        assert!(
            driver.joint_first_error.is_none(),
            "the consumer transferred the original error into the outcome"
        );
        assert!(
            zero_pass.is_some(),
            "today's reads keep the zero-pass report"
        );
    }
}

#[test]
fn dashboard_consumer_retains_run_driver_and_coordinator() {
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let io = WindDownIo::completing();
    let detach_polls = std::rc::Rc::clone(&io.polls);
    driver.semantic = Some(completed_joint_lane(io));
    driver.joint_finish = JointFinishDriver::Polling;
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, error) = retained_run_of(outcome);
    assert!(driver.display.is_some(), "the dashboard keeps its display");
    let display_ticks = driver.display.as_ref().expect("display").account().ticks;
    let mut passes = 0;
    let mut stops = 0;
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let outcome = ClassicOutcome {
        stopped: None,
        error,
        zero_pass: None,
        retained: Some(run),
    };
    let (stopped, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, point| {
        match point {
            Publish::Pass { .. } => passes += 1,
            Publish::Stop { .. } => stops += 1,
            Publish::Retiring { .. } => {}
        }
        Ok(())
    });
    assert!(stopped.is_none(), "a scan run stops no native lane");
    assert!(error.is_none(), "no error on the stop path");
    assert_eq!(
        zero_pass.map(|zero| zero.cause),
        Some(ZeroPassCause::OperatorStop),
        "cause kept"
    );
    assert_eq!(passes, 0, "retention precedes the first pass");
    assert_eq!(stops, 1, "the stop publishes once");
    assert!(
        driver.display.as_ref().expect("display").account().ticks > display_ticks,
        "retained service still ticks the dashboard display"
    );
    assert!(driver.semantic.is_none(), "the joined lane hands off");
    assert!(detach_polls.get() > 0, "the original detach was polled");
    assert_eq!(driver.joint_finish, JointFinishDriver::Published);
    assert!(driver.joint_first_error.is_none());
}

#[test]
fn uncertain_native_stop_exits_with_first_error_without_mint() {
    use crate::inventory_semantics::SemanticRefusal;
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    // The I2 trigger fires on the first retained hook after the
    // verdict: one poll abandons, holds and keeps the first error.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut io = WindDownIo::nonempty_completing();
    let drops = Rc::new(Cell::new(0));
    io.drop_spy = Some(Rc::clone(&drops));
    let detach_polls = Rc::clone(&io.polls);
    let mut lane = joint_lane(io, false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, error) = retained_run_of(outcome);
    // G4's closer owes its publication: the retained hook spends
    // its credit stepping the Joint driver, which sees the latch.
    run.block = Some(RetainedBlock::Publication);
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_millis(10),
    };
    let outcome = crate::inventory_capture::poll_retained_classic(
        &mut driver,
        run,
        error,
        &clock,
        &mut budget,
        &mut |_, _| Ok(()),
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "one hook after the verdict abandons"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(
        driver.joint_first_error.as_deref(),
        Some("joint finish disposition required"),
        "the first error is kept"
    );
    assert_eq!(detach_polls.get(), 0, "the abandon never joins");
    // The consumer exits with that first error: no mint, no join.
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (stopped, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "nothing minted a completion");
    let error = error.expect("the process outcome carries the first error");
    assert!(
        format!("{error:#}").contains("joint finish disposition required"),
        "the first error exits: {error:#}"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
    assert_eq!(drops.get(), 0, "held means never dropped");
    assert_eq!(detach_polls.get(), 0, "the exit never joins");
    let abandons: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish abandoned for exit")
        .collect();
    assert_eq!(
        abandons.len(),
        1,
        "exactly one abandon gap: {:?}",
        gaps(&mut driver)
    );

    // Twin: a gated detach never blocks the exit — the finite
    // stop holds without joining while the gate stays shut.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        let (io, gate) = WindDownIo::gated();
        let detach_polls = Rc::clone(&io.polls);
        let mut lane = joint_lane(io, false);
        lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
        driver.semantic = Some(lane);
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Publication);
        let outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(
            error.is_some(),
            "the exit carries the first error without the gate"
        );
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the gated lane still abandons"
        );
        assert_eq!(detach_polls.get(), 0, "a gated detach is never polled");
        drop(gate);
    }

    // The Published wound-down error path skips the abandon: the
    // finish already published, so the hold is direct.
    {
        let mut coordinator3 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator3, headless.display);
        let mut io = WindDownIo::completing();
        io.fail_poll = true;
        driver.semantic = Some(joint_lane(io, true));
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        driver.joint_finish = JointFinishDriver::Published;
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Publication);
        let outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(
            error.is_some(),
            "the wound-down refusal exits with its error"
        );
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the failed wound-down abandons"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a published finish skips the abandon: {:?}",
            gaps(&mut driver)
        );
        let failures: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "joint wound-down failed")
            .collect();
        assert_eq!(
            failures.len(),
            1,
            "exactly one wound-down gap: {:?}",
            gaps(&mut driver)
        );
    }

    // A latch on an already-finished lane (the missing-receipt
    // case) skips the abandon too.
    {
        let mut coordinator4 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator4, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), true);
        lane.note_joint_finish_failure(SemanticRefusal::Unavailable);
        driver.semantic = Some(lane);
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = super::tests::retain_with_cause(
            &mut driver,
            crate::inventory_capture::ZeroPassCause::OperatorStop,
            None,
        );
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Publication);
        let outcome = ClassicOutcome {
            stopped: None,
            error,
            zero_pass: None,
            retained: Some(run),
        };
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        assert!(error.is_some(), "the latched error exits");
        assert_eq!(
            driver.joint_finish,
            JointFinishDriver::Abandoned,
            "the latched finish abandons"
        );
        assert!(
            gaps(&mut driver)
                .iter()
                .all(|(subject, _)| subject != "joint finish abandoned for exit"),
            "a finished lane skips the abandon: {:?}",
            gaps(&mut driver)
        );
    }
}

#[test]
fn untouched_graph_refusal_exits_finitely_with_its_reason() {
    use crate::inventory_semantics::SemanticRefusal;
    use std::cell::Cell;
    use std::sync::atomic::Ordering;

    let mut coord = coordinator();
    // The G6 one-short refusal, seeded where the engine leaves it.
    coord.seed_collected_graph_refusal_for_test("terminal graph refused before native mutation");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    driver.semantic = Some(lane);
    driver.joint_finish = JointFinishDriver::Polling;
    let (source, mint_polls, _) = CountingSource::scripted(None);
    driver.completion_source = Some(Box::new(source));
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (mut run, error) = retained_run_of(outcome);
    // The G6 one-short owes its publication: the drain's first
    // hook steps the Joint driver, which sees the latch.
    run.block = Some(RetainedBlock::Publication);
    let outcome = ClassicOutcome {
        stopped: None,
        error,
        zero_pass: None,
        retained: Some(run),
    };
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (_, error, _) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the refused graph takes the finite stop"
    );
    assert!(driver.semantic.is_none(), "the lane is held");
    let error = error.expect("the refusal reason exits");
    assert!(
        format!("{error:#}").contains("terminal graph refused before native mutation"),
        "the exit carries the refusal reason: {error:#}"
    );
    assert_eq!(mint_polls.load(Ordering::SeqCst), 0, "no mint on abandon");
    let abandons: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "joint finish abandoned for exit")
        .collect();
    assert_eq!(
        abandons.len(),
        1,
        "exactly one abandon gap: {:?}",
        gaps(&mut driver)
    );
    assert_eq!(
        abandons[0].1, "terminal graph refused before native mutation",
        "the abandon records the refusal reason"
    );
}

#[test]
fn zero_pass_stop_cause_reaches_presentation_once() {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    // A deadline-retained run reports its cause once: the sampled
    // cause survives a later stop signal unchanged.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.semantic = Some(completed_joint_lane(WindDownIo::completing()));
    driver.joint_finish = JointFinishDriver::Polling;
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::Deadline, None);
    let (run, error) = retained_run_of(outcome);
    assert_eq!(run.stop_cause, Some(ZeroPassCause::Deadline));
    // A later operator stop never overwrites the recorded cause.
    let stop = Cell::new(true);
    let stop_now = || stop.get();
    let clock = LoopClock {
        deadline: None,
        stop: &stop_now,
        now: &std::time::Instant::now,
        interval: super::inventory_test_poll_interval(),
        tick: crate::inventory_capture::SERVICE_TICK,
        collection_tick: crate::inventory_capture::SERVICE_TICK,
    };
    let mut budget = RetainedWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_millis(10),
    };
    let outcome = crate::inventory_capture::poll_retained_classic(
        &mut driver,
        run,
        error,
        &clock,
        &mut budget,
        &mut |_, _| Ok(()),
    );
    let stop = Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (stopped, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "a scan run stops no native lane");
    assert!(error.is_none(), "no error on the stop path");
    let zero = zero_pass.expect("zero passes by deadline report once");
    assert_eq!(zero.cause, ZeroPassCause::Deadline, "cause kept");
    assert_eq!(zero.discarded, 0, "nothing collected past the stop");
    let reason = zero.gap_reason();
    assert!(
        reason.contains("deadline"),
        "the gap reason names the cause: {reason}"
    );
    let line = zero.stderr_line();
    assert!(
        line.contains("deadline"),
        "the stderr line names the cause: {line}"
    );
    let zeros: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == ZERO_PASS_GAP_SUBJECT)
        .collect();
    assert_eq!(zeros.len(), 1, "one zero-pass gap: {:?}", gaps(&mut driver));
    assert!(driver.semantic.is_none(), "the finished lane hands off");
    assert_eq!(driver.joint_finish, JointFinishDriver::Published);

    // Twin: a retained first error is never overwritten by the
    // zero-pass staging, which stays suppressed under error.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        driver.semantic = Some(completed_joint_lane(WindDownIo::completing()));
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = retain_with_cause(
            &mut driver,
            ZeroPassCause::OperatorStop,
            Some(anyhow::anyhow!("the retained failure")),
        );
        let stop = Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let (_, error, zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
        let error = error.expect("the first error is kept");
        assert!(
            format!("{error:#}").contains("the retained failure"),
            "the first error is never overwritten: {error:#}"
        );
        assert!(
            zero_pass.is_none(),
            "no zero-pass report beside a first error"
        );
        let failures: Vec<(String, String)> = gaps(&mut driver)
            .into_iter()
            .filter(|(subject, _)| subject == "inventory capture failed")
            .collect();
        assert_eq!(
            failures.len(),
            1,
            "one failure gap: {:?}",
            gaps(&mut driver)
        );
    }
}

#[test]
fn consumer_keeps_mixed_outcome_and_reports() {
    // Defensive: a retained run beside stopped evidence holds
    // its owners and reports instead of completing either.
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    driver.joint_finish = JointFinishDriver::Polling;
    let outcome = super::tests::retain_with_cause(
        &mut driver,
        crate::inventory_capture::ZeroPassCause::OperatorStop,
        None,
    );
    let (run, _) = retained_run_of(outcome);
    let mixed = ClassicOutcome {
        stopped: None::<Stopped<FacadeLane>>,
        error: None,
        zero_pass: Some(ZeroPassStop {
            cause: ZeroPassCause::Deadline,
            discarded: 0,
            elapsed: std::time::Duration::from_secs(0),
        }),
        retained: Some(run),
    };
    let stop = std::cell::Cell::new(false);
    let stop_now = || stop.get();
    let clock = consume_clock(&stop_now);
    let (stopped, error, zero_pass) = driver.consume_outcome(mixed, &clock, &mut |_, _| Ok(()));
    assert!(stopped.is_none(), "no stopped owner is minted");
    let error = error.expect("the malformed outcome reports");
    assert!(
        format!("{error:#}").contains("mixed"),
        "the report names the mixture: {error:#}"
    );
    assert_eq!(
        zero_pass.map(|zero| zero.cause),
        Some(ZeroPassCause::Deadline),
        "the zero-pass evidence passes through"
    );
    assert_eq!(driver.joint_step_calls, 0, "nothing polls a mixed outcome");
    assert_eq!(driver.commit_calls, 0, "nothing commits a mixed outcome");
    assert!(
        driver.semantic.is_some(),
        "the mixed arm keeps the driver's lane"
    );
}

#[test]
fn dispose_retained_native_waits_in_table_without_stop() {
    use crate::inventory_capture::{RetainedPass, RetainedTerminalPhase};
    use std::time::{Duration, Instant};

    // A planted Native block beside no stop: the driver resolves
    // (it owns no native step) and the table holds the uncovered
    // pairing across polls — finite, inventing nothing. The live
    // N1 wait is the capture loop's (T16a).
    let mut coord = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coord, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), true));
    driver.joint_finish = JointFinishDriver::Polling;
    let outcome = retain_with_error_no_stop(&mut driver, "the retained failure");
    let (mut run, error) = retained_run_of(outcome);
    assert_eq!(run.stop_cause, None, "no stop was sampled");
    run.block = Some(RetainedBlock::Native);
    let mut run = Some(run);
    let mut error = error;
    for hook in 1..=3 {
        let stop = std::cell::Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let mut budget = RetainedWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let outcome = crate::inventory_capture::poll_retained_classic(
            &mut driver,
            run.take().expect("held across hooks"),
            error,
            &clock,
            &mut budget,
            &mut |_, _| Ok(()),
        );
        let held = retained_run_of(outcome);
        run = Some(held.0);
        error = held.1;
        assert_eq!(
            run.as_ref().expect("held").block,
            Some(RetainedBlock::Native),
            "hook {hook} holds the uncovered pairing"
        );
    }
    let error = error.expect("the retained failure is kept");
    assert!(
        format!("{error:#}").contains("the retained failure"),
        "no error is invented while waiting: {error:#}"
    );
    assert!(driver.semantic.is_some(), "the waiting lane is kept");

    // The N1 arm shape without a live lane resolves through as
    // a no-op: nothing waits, nothing errors.
    {
        let mut coordinator2 = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator2, headless.display);
        let io = WindDownIo::completing();
        let detach_polls = std::rc::Rc::clone(&io.polls);
        driver.semantic = Some(completed_joint_lane(io));
        driver.joint_finish = JointFinishDriver::Polling;
        let outcome = retain_with_error_no_stop(&mut driver, "the retained failure");
        let (mut run, error) = retained_run_of(outcome);
        run.block = Some(RetainedBlock::Native);
        run.pass = RetainedPass::Terminal {
            phase: RetainedTerminalPhase::NativeStop,
        };
        let stop = std::cell::Cell::new(false);
        let stop_now = || stop.get();
        let clock = consume_clock(&stop_now);
        let mut budget = RetainedWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let outcome = crate::inventory_capture::poll_retained_classic(
            &mut driver,
            run,
            error,
            &clock,
            &mut budget,
            &mut |_, _| Ok(()),
        );
        // The no-op arm clears the block and the planted terminal
        // phase drains to its outcome: nothing waits, nothing errors.
        match outcome.into_completion() {
            Ok(ClassicCompletion::Finalized { error, .. }) => {
                let error = error.expect("the retained failure is kept");
                assert!(
                    format!("{error:#}").contains("the retained failure"),
                    "no error is invented: {error:#}"
                );
            }
            _ => panic!("the no-op arm drains"),
        }
        assert!(driver.semantic.is_none(), "the finished lane hands off");
        assert_eq!(driver.joint_finish, JointFinishDriver::Published);
        assert!(detach_polls.get() > 0, "the original detach was polled");
    }
}

#[test]
fn take_joined_session_without_recorded_wound_down_refuses() {
    // The §8.3 order enforced in-API: no recorded wound-down,
    // no take — even finished and frameless.
    let coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.take_joined_session(),
            Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
        ),
        "a take without a recorded wound-down refuses"
    );
    // The earlier gates keep their answers: unfinished and
    // framed lanes stay not-ready, not refused.
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_test_joint_frame(false);
    assert!(
        lane.take_joined_session().unwrap().is_none(),
        "an unfinished lane stays not-ready"
    );
    let mut lane = joint_lane(WindDownIo::completing(), true);
    assert!(
        lane.take_joined_session().unwrap().is_none(),
        "a framed lane stays not-ready"
    );
    drop(coord);
}

#[test]
fn take_joined_session_after_recorded_wound_down_proceeds() {
    // Control: once the wound-down poll records its success,
    // the take proceeds (a substituted lane hands no session).
    let mut coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coord, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    assert!(
        lane.take_joined_session().unwrap().is_none(),
        "the recorded wound-down admits the take"
    );
}

#[test]
fn abandon_finish_for_exit_refuses_second_call() {
    use crate::inventory_semantics::SemanticRefusal;

    let mut coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    lane.abandon_finish_for_exit(&mut coord, "native ownership uncertain")
        .expect("the first abandon is admitted");
    coord.commit_batch(false).expect("a fresh coord commits");
    assert_eq!(coord.registry().gaps().len(), 1, "one abandon, one gap");
    assert!(
        matches!(
            lane.abandon_finish_for_exit(&mut coord, "native ownership uncertain"),
            Err(SemanticRefusal::Unavailable)
        ),
        "a second abandon refuses"
    );
    coord.commit_batch(false).expect("a fresh coord commits");
    assert_eq!(
        coord.registry().gaps().len(),
        1,
        "the refused abandon records nothing more"
    );
    assert!(lane.is_finished(), "the lane stays finished");
    assert!(
        matches!(
            lane.take_joined_session(),
            Err(SemanticRefusal::Unavailable)
        ),
        "the lane stays retained"
    );
}

#[test]
fn abandon_finish_for_exit_first_call_abandons() {
    use crate::inventory_semantics::SemanticRefusal;

    // Control: the first abandon still builds its terminal batch
    // and retains the lane.
    let mut coord = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(SemanticRefusal::ProviderStorage);
    let domain = lane.domain();
    let batch = lane
        .abandon_finish_for_exit(&mut coord, "native ownership uncertain")
        .expect("disposition-required admits the abandon");
    assert!(lane.is_finished(), "the abandon finishes the lane");
    assert_eq!(batch.domain(), domain, "the batch names the lane");
    assert!(batch.is_empty(), "an empty finish abandons empty");
    assert!(
        matches!(
            lane.poll_wound_down(&mut coord, &mut std::io::sink()),
            Err(SemanticRefusal::Unavailable)
        ),
        "the retained lane refuses the wound-down"
    );
}

/// The inventory harness's real pending verdict for the
/// presentation-guard tests: a seated Joint driver with an owed
/// commit reads pending; an idle driver does not.
fn harness_pending_verdict(pending: bool) -> bool {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    if pending {
        driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
        driver.joint_commit_pending = true;
    }
    driver.publication_pending()
}

#[test]
fn cgroup_fence_holds_while_a_coordinator_publication_pends() {
    // A tick-begun Joint preparation pends at the coordinator with no
    // driver flag; the cgroup fence must still hold so the loop defers
    // the next collection past it (its apply refuses while the previous
    // publication retains the cgroup continuation).
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the posed publication pends"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.cgroup =
        Some(crate::inventory::CgroupDriverState::new(None, None).expect("cgroup state builds"));
    assert!(
        driver.publication_pending(),
        "a cgroup run defers collection while a coordinator publication pends"
    );
}

#[test]
fn legacy_fence_ignores_coordinator_only_pending() {
    // Scope twin: without a cgroup run the loop keeps its
    // proceed-and-resume shape past coordinator-only pending (the
    // joint-commit path resumes the unfinished publication).
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the posed publication pends"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    assert!(
        !driver.publication_pending(),
        "the legacy path still proceeds past coordinator-only pending"
    );
}

fn empty_pass_report() -> PassReport {
    PassReport {
        pass: 0,
        scanned: 1,
        maps_matched: 1,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    }
}

#[test]
fn presentation_guard_startup_keeps_prior_view() {
    // While a publication pends, the startup prologue writes
    // nothing: the stream keeps its prior bytes (here, the first
    // prologue) instead of a second live-read prologue.
    let pending = harness_pending_verdict(true);
    assert!(pending, "the harness driver pends");
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    assert!(start_event_log(&mut stream, &coordinator, "system", 1).is_none());
    let baseline = stream_sink_records(&mut reader);
    assert_eq!(baseline.len(), 1, "one prologue before the pending drive");
    // The registry advances behind the pending publication...
    coordinator.note_scope_gap("staged behind pending".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    // ...but the guarded prologue neither reads nor emits.
    assert!(start_event_log_guarded(&mut stream, &coordinator, "system", 1, pending).is_none());
    assert_eq!(
        stream_sink_records(&mut reader),
        baseline,
        "no second prologue while pending"
    );
}

#[test]
fn presentation_guard_startup_advances_without_pending() {
    // Twin: with no publication pending, the guarded prologue
    // writes the `started` record from a fresh read.
    let pending = harness_pending_verdict(false);
    assert!(!pending, "the idle driver does not pend");
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    assert!(start_event_log_guarded(&mut stream, &coordinator, "system", 1, pending).is_none());
    let records = stream_sink_records(&mut reader);
    assert_eq!(records.len(), 1, "one prologue: {records:?}");
    assert_eq!(records[0]["kind"], "started");
}

#[test]
fn presentation_guard_stream_keeps_prior_view() {
    // While a publication pends, the stream view is None: the
    // caller emits nothing, so the emitted bytes and the emitter
    // baselines equal the pre-pending snapshot.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    // Baseline: the unpending pass publishes and retains.
    let view = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 2)
        }),
        None
    );
    let baseline = stream_sink_records(&mut reader);
    assert!(
        baseline
            .iter()
            .any(|record| record["kind"] == "pass_committed"),
        "the baseline publishes: {baseline:?}"
    );
    // The registry advances behind the pending publication...
    driver
        .coordinator
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.joint_commit_pending = true;
    assert!(driver.publication_pending(), "the harness driver pends");
    // ...but the guarded view is None, so nothing emits.
    assert!(
        stream_view_guarded(&driver, &mut state, "system", 1, 3).is_none(),
        "no live view while pending"
    );
    assert_eq!(
        stream_sink_records(&mut reader),
        baseline,
        "no emit while pending"
    );
    // The skip left emitter baselines untouched: resolving the
    // publication streams the staged gap fresh.
    driver.joint_commit_pending = false;
    assert!(!driver.publication_pending(), "the commit resolved");
    let view = stream_view_guarded(&driver, &mut state, "system", 1, 3)
        .expect("the resolved pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 3)
        }),
        None
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.iter().any(|record| record["kind"] == "gap_recorded"
            && record["event"]["subject"] == "staged behind pending"),
        "the staged gap still streams fresh: {records:?}"
    );
}

#[test]
fn presentation_guard_stream_advances_without_pending() {
    // Twin: with no publication pending, successive views see
    // staged content and the bytes grow.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    let view =
        stream_view_guarded(&driver, &mut state, "system", 1, 2).expect("the first pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 2)
        }),
        None
    );
    let baseline = stream_sink_records(&mut reader);
    driver
        .coordinator
        .note_scope_gap("second gap".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    let view = stream_view_guarded(&driver, &mut state, "system", 1, 3)
        .expect("the second pass publishes");
    assert_eq!(
        stream.attempt("pass publication", |writer| {
            emit_pass_events(writer, &mut state, &report, &view, 3)
        }),
        None
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.len() > baseline.len(),
        "the second view advances the bytes"
    );
    assert!(
        records
            .iter()
            .any(|record| record["kind"] == "gap_recorded"
                && record["event"]["subject"] == "second gap"),
        "the staged gap streams: {records:?}"
    );
}

#[test]
fn presentation_guard_dashboard_helper_keeps_prior_view() {
    // While a publication pends, the dashboard pass helper
    // yields no views: the caller skips both the stream emit and
    // the display offer, so both keep their prior view.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    // Baseline: the unpending pass publishes and retains.
    let (display, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 2)
            .expect("the unpending pass publishes");
    assert!(error.is_none(), "no stream error on the baseline");
    assert!(
        display.gaps.iter().any(|gap| gap.subject == "baseline gap"),
        "the display view sees the baseline"
    );
    let baseline = stream_sink_records(&mut reader);
    assert!(
        baseline
            .iter()
            .any(|record| record["kind"] == "pass_committed"),
        "the baseline publishes: {baseline:?}"
    );
    // The registry advances behind the pending publication...
    driver
        .coordinator
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.joint_commit_pending = true;
    assert!(driver.publication_pending(), "the harness driver pends");
    // ...but the guarded helper yields no views: no emit, and no
    // display view for the caller to offer.
    assert!(
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 3).is_none(),
        "no live views while pending"
    );
    assert_eq!(
        stream_sink_records(&mut reader),
        baseline,
        "no emit while pending"
    );
    // The skip left emitter baselines untouched: resolving the
    // publication streams the staged gap fresh.
    driver.joint_commit_pending = false;
    assert!(!driver.publication_pending(), "the commit resolved");
    let (display, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 3)
            .expect("the resolved pass publishes");
    assert!(error.is_none(), "no stream error on resolve");
    assert!(
        display
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged behind pending"),
        "the resolved display view advances"
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.iter().any(|record| record["kind"] == "gap_recorded"
            && record["event"]["subject"] == "staged behind pending"),
        "the staged gap still streams fresh: {records:?}"
    );
}

#[test]
fn presentation_guard_dashboard_helper_advances_without_pending() {
    // Twin: with no publication pending, the helper yields both
    // views from fresh reads and the bytes grow.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let (writer, mut reader) = stream_identity_sink();
    let mut stream = EventLogState::new(Some(writer));
    let mut state = StreamState::new();
    let report = empty_pass_report();
    let (_, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 2)
            .expect("the first pass publishes");
    assert!(error.is_none());
    let baseline = stream_sink_records(&mut reader);
    driver
        .coordinator
        .note_scope_gap("second gap".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    let (display, error) =
        dashboard_pass_guarded(&driver, &mut stream, &mut state, &report, "system", 1, 3)
            .expect("the second pass publishes");
    assert!(error.is_none());
    assert!(
        display.gaps.iter().any(|gap| gap.subject == "second gap"),
        "the display view advances"
    );
    let records = stream_sink_records(&mut reader);
    assert!(
        records.len() > baseline.len(),
        "the second view advances the bytes"
    );
}

#[test]
fn presentation_guard_classic_final_keeps_prior_view() {
    // While a publication pends, the classic final reuses the
    // prior stream view instead of a fresh live read.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    let mut state = StreamState::new();
    // The last completed pass retains the prior (with the seated
    // lane's summary, which the reuse keeps).
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    // The registry advances behind the pending publication...
    driver
        .coordinator
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    driver.joint_commit_pending = true;
    assert!(driver.publication_pending(), "the harness driver pends");
    // ...but the final reuses the prior view.
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    assert_eq!(
        render_json_from_presentation(&final_view),
        render_json_from_presentation(&prior),
        "the final reuses the prior view"
    );
    assert!(
        final_view
            .gaps
            .iter()
            .all(|gap| gap.subject != "staged behind pending"),
        "no live read while pending"
    );
}

#[test]
fn presentation_guard_classic_final_advances_without_pending() {
    // Twin: with no publication pending, the classic final reads
    // fresh, including staged content the prior predates.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let mut state = StreamState::new();
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    driver
        .coordinator
        .note_scope_gap("staged late gap".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    assert!(
        final_view
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged late gap"),
        "the fresh final sees staged content"
    );
    assert!(
        prior
            .gaps
            .iter()
            .all(|gap| gap.subject != "staged late gap"),
        "the prior predates it"
    );
}

#[test]
fn presentation_guard_dashboard_final_keeps_prior_view() {
    // While a publication pends, the dashboard final reuses the
    // prior stream view instead of a fresh live read. It shares
    // the final-view core with the classic final; this test pins
    // it from the dashboard-final call shape.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    let mut state = StreamState::new();
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    driver
        .coordinator
        .note_scope_gap("staged behind pending".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    driver.joint_commit_pending = true;
    assert!(driver.publication_pending(), "the harness driver pends");
    let final_view = final_view_guarded(&driver, &state, "system", 1, 99);
    assert_eq!(
        render_json_from_presentation(&final_view),
        render_json_from_presentation(&prior),
        "the final reuses the prior view"
    );
    assert!(
        final_view
            .gaps
            .iter()
            .all(|gap| gap.subject != "staged behind pending"),
        "no live read while pending"
    );
}

#[test]
fn presentation_guard_dashboard_final_advances_without_pending() {
    // Twin: with no publication pending, the dashboard final
    // reads fresh, including staged content.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let driver = driver_with_display(&mut coordinator, headless.display);
    assert!(
        !driver.publication_pending(),
        "the idle driver does not pend"
    );
    let mut state = StreamState::new();
    stream_view_guarded(&driver, &mut state, "system", 1, 2).expect("the unpending pass publishes");
    driver
        .coordinator
        .note_scope_gap("staged late gap".into(), "y".into());
    driver.coordinator.commit_batch(false).unwrap();
    let final_view = final_view_guarded(&driver, &state, "system", 1, 99);
    assert!(
        final_view
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged late gap"),
        "the fresh final sees staged content"
    );
}

#[test]
fn presentation_guard_failed_startup_final_keeps_prior_view() {
    // While a publication pends, the failed-startup final
    // renders the prior view; the failure bookkeeping (the
    // retired stream, the committed failure gap) still runs.
    let pending = harness_pending_verdict(true);
    assert!(pending, "the harness driver pends");
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let prior = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        pending,
        Some(&prior),
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    assert_eq!(
        std::fs::read(&report_path).unwrap(),
        stdout,
        "the report and stdout render the same document"
    );
    assert!(
        std::fs::read(&events_path).unwrap().is_empty(),
        "no event observation started"
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["observation"]["passes"], 1,
        "the prior view renders: {document:?}"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .all(|gap| gap["subject"] != "inventory capture failed"),
        "no live read while pending: {gaps:?}"
    );
}

#[test]
fn failed_startup_discloses_settled_aggregates() {
    // The failed-startup tail is a terminal path too: pending
    // aggregates disclose through the one shared finish
    // function into the failure report (no native Finish ever
    // stages here). Fresh view (nothing pends), one unrouted
    // filing plus one INFO note.
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    finish_failed_startup_guarded(
        false,
        None,
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| false,
        None,
    );
    assert_eq!(
        coordinator.registry().pending_aggregate_loss(),
        0,
        "failed startup drains every pending aggregate"
    );
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let gaps = document["gaps"].as_array().unwrap();
    for subject in ["semantic calls unrouted", "provider info"] {
        assert!(
            gaps.iter().any(|gap| gap["subject"] == subject),
            "failed startup discloses {subject}: {gaps:?}"
        );
    }
}

#[test]
fn presentation_guard_failed_startup_final_advances_without_pending() {
    // Twin: with no publication pending, the failed-startup
    // final reads fresh (ignoring any prior) and reports the
    // failure gap it just committed.
    let pending = harness_pending_verdict(false);
    assert!(!pending, "the idle driver does not pend");
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let prior = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        pending,
        Some(&prior),
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        document["observation"]["passes"],
        coordinator.passes(),
        "the fresh view renders"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory capture failed"),
        "the fresh final reports the failure gap: {gaps:?}"
    );
}

#[test]
fn presentation_guard_final_without_prior_falls_back_to_fresh_capture() {
    // Pending without a prior (only before the opening seed)
    // falls back to a fresh capture: the stop must still write
    // its report. Lock-in: the fallback is the specified
    // behavior, so it holds with and without the guard.
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("staged late gap".into(), "y".into());
    coordinator.commit_batch(false).unwrap();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.joint_commit_pending = true;
    assert!(driver.publication_pending(), "the harness driver pends");
    let state = StreamState::new();
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    let fresh = Presentation::capture(
        driver.coordinator,
        "system",
        1,
        9,
        driver.coordinator.passes(),
    );
    assert_eq!(final_view.passes, fresh.passes);
    assert_eq!(final_view.ended_ns, fresh.ended_ns);
    assert_eq!(final_view.gaps.len(), fresh.gaps.len());
    assert!(
        final_view
            .gaps
            .iter()
            .any(|gap| gap.subject == "staged late gap"),
        "the fallback reads fresh"
    );
}

#[test]
fn presentation_guard_failed_startup_without_prior_falls_back_to_fresh_capture() {
    // Pending without a prior falls back to a fresh capture:
    // the failure must still be reported. Lock-in like the
    // final-view fallback above.
    let pending = harness_pending_verdict(true);
    assert!(pending, "the harness driver pends");
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        pending,
        None,
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory capture failed"),
        "the fallback reports the failure gap: {gaps:?}"
    );
}

/// Pre-arm pinning over one tiny proved-exports provider, compiled
/// like the coordinator twins' fixture: two standard-name functions
/// (proved) — enough to open a watch and end it terminally.
fn prearm_pinning_for_test(
    dir: &tempfile::TempDir,
    name: &str,
) -> crate::discovery::identity::PrearmProvedPinning {
    let src = dir.path().join(format!("{name}.c"));
    std::fs::write(
        &src,
        "unsigned long C_Initialize(void *p){(void)p;return 0;}\n\
             unsigned long C_GetFunctionList(void *l){(void)l;return 0;}\n",
    )
    .unwrap();
    let so = dir.path().join(format!("{name}.so"));
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        &[so],
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves")
}

#[test]
fn lane_stopped_close_ends_stop_for_operator_stop() {
    // The Stop branch through the staged hooks: an operator stop (frozen
    // probe true) ends watches `Stop` in `on_lane_stopped` before the
    // final commit. Kills the mutant that always ends `ScopeEnd`.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "stop-branch"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let stop = || true;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.prearm_stop_probe = Some(&stop);
    driver.on_stop_requested();
    assert_eq!(driver.prearm_probe_stop, Some(true));
    driver.on_lane_stopped();
    let watch = *driver.coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::Ended);
    assert_eq!(watch.ended_by, Some(crate::render::PrearmWatchEnd::Stop));
    assert!(watch.until_ns.is_some());
}

#[test]
fn lane_stopped_close_ends_scope_end_for_deadline() {
    // Deadline twin: a frozen probe false (no operator stop, no failure)
    // ends watches `ScopeEnd` through the same staged hooks.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "deadline-branch"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let stop = || false;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.prearm_stop_probe = Some(&stop);
    driver.on_stop_requested();
    assert_eq!(driver.prearm_probe_stop, Some(false));
    driver.on_lane_stopped();
    let watch = *driver.coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(watch.state, crate::render::PrearmWatchState::Ended);
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
    assert!(watch.until_ns.is_some());
}

#[test]
fn lane_stopped_keeps_first_prearm_probe_result() {
    // First-wins probe: a deadline freeze (probe false) on entry to the
    // retained drain stands even when a Ctrl-C lands during the detach
    // (the probe now reads stop). Without first-wins, the late sample
    // relabels the deadline end as `stop`.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "probe-first-wins"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    // Entry freeze: deadline, no operator stop. Both probes outlive the
    // driver (declared before it), so the late reassignment borrowsck's.
    let deadline = || false;
    let intruded = || true;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.prearm_stop_probe = Some(&deadline);
    driver.prearm_probe_stop = Some(false);
    driver.coordinator.freeze_prearm_stop(Some(5_000));
    // Ctrl-C during detach: the probe now reads stop, but the lane stop
    // keeps the entry freeze.
    driver.prearm_stop_probe = Some(&intruded);
    driver.on_lane_stopped();
    assert_eq!(driver.prearm_probe_stop, Some(false));
    let watch = *driver.coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
}

#[test]
fn presentation_guard_final_refreshes_terminal_prearm_rows() {
    // While a publication pends, the final keeps the prior view —
    // except `prearm[]`, which refreshes to the terminal watches
    // from the live coordinator: the terminal hook already ended
    // them, and the row assembly is a pure read, not a registry
    // publication. Every other section still reuses the prior.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "pending-final"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    let mut state = StreamState::new();
    let prior = stream_view_guarded(&driver, &mut state, "system", 1, 2)
        .expect("the unpending pass publishes");
    assert_eq!(
        prior.prearm[0].watch.as_ref().unwrap().state,
        crate::render::PrearmWatchState::PinnedUnarmed,
        "the prior carries the live watch"
    );
    // The terminal close lands, then the publication pends behind
    // it: the hook's commit refuses and the final keeps the prior.
    driver
        .coordinator
        .finish_prearm_watches(crate::render::PrearmWatchEnd::ScopeEnd, Some(9_000));
    driver.joint_commit_pending = true;
    assert!(driver.publication_pending(), "the harness driver pends");
    let final_view = final_view_guarded(&driver, &state, "system", 1, 9);
    let watch = final_view.prearm[0].watch.as_ref().unwrap();
    assert_eq!(
        watch.state,
        crate::render::PrearmWatchState::Ended,
        "the pending final shows the terminal watch, not the prior's live one"
    );
    assert_eq!(
        watch.ended_by,
        Some(crate::render::PrearmWatchEnd::ScopeEnd)
    );
    assert_eq!(watch.until_ns, Some(9_000));
    assert_eq!(
        render_json_from_presentation(&final_view)["gaps"],
        render_json_from_presentation(&prior)["gaps"],
        "every other section still reuses the prior view"
    );
}

#[test]
fn failed_startup_final_publishes_stop_watches_with_failure_gap() {
    // The failure choke ends pre-arm watches `Stop` (6.13 maps errors
    // to stop) and stages the failure gap before the one commit, so the
    // fresh final publishes both together.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "failed-startup"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let output = private_tempdir();
    let report_path = output.path().join("report.json");
    let events_path = output.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        false,
        None,
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    let rows = document["prearm"]
        .as_array()
        .expect("the fresh final renders prearm[]");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["watch"]["state"], "ended");
    assert_eq!(rows[0]["watch"]["ended_by"], "stop");
    assert!(
        rows[0]["watch"]["until_ns"].as_u64().unwrap() > 0,
        "the choke ends the watch: {rows:?}"
    );
    let gaps = document["gaps"].as_array().unwrap();
    assert!(
        gaps.iter()
            .any(|gap| gap["subject"] == "inventory capture failed"),
        "the failure gap publishes beside the watches: {gaps:?}"
    );
    // A capture startup failure retires the event writer too: the
    // event log's own outcome is `failed`, beside the failed capture.
    assert_eq!(
        document["event_output"],
        serde_json::json!({
            "status": "failed", "lines_lost": 0, "bytes_lost": 0,
            "reason": "event_log_error",
        })
    );
}

/// The D5 scene: a fresh substituted lane (no Joint seams) with a
/// legacy-tick spy, seated on the driver. Returns the tick spy.
fn seat_fresh_joint_candidate(
    driver: &mut ClassicDriver<'_>,
) -> std::rc::Rc<std::cell::Cell<usize>> {
    use std::cell::Cell;
    use std::rc::Rc;
    let ticks = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.ticks = Rc::clone(&ticks);
    driver.semantic = Some(wind_down_lane(io));
    ticks
}

#[test]
fn joint_lane_initializes_before_first_tick_pid() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let ticks = seat_fresh_joint_candidate(&mut driver);
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    {
        let lane = driver.semantic.as_ref().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 initializes the lane before its first tick"
        );
        assert!(
            lane.has_joint_machine(),
            "a successful init marks the lane Joint"
        );
    }
    assert_eq!(ticks.get(), 0, "initialization ticks no legacy quantum");
    // Exactly once: a second call is a no-op on a Joint lane.
    driver.initialize_joint_lane();
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_init_calls_for_test(),
        1,
        "D5 initializes exactly once per lane"
    );
    assert_eq!(ticks.get(), 0, "still no legacy tick");
}

#[test]
fn joint_lane_initializes_before_first_tick_cgroup() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    // The D5 wiring is scope-blind: only the run scope differs.
    driver.scope = InventoryRunScope::Cgroup;
    let ticks = seat_fresh_joint_candidate(&mut driver);
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    {
        let lane = driver.semantic.as_ref().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 initializes the lane before its first tick"
        );
        assert!(
            lane.has_joint_machine(),
            "a successful init marks the lane Joint"
        );
    }
    assert_eq!(ticks.get(), 0, "initialization ticks no legacy quantum");
    driver.initialize_joint_lane();
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_init_calls_for_test(),
        1,
        "D5 initializes exactly once per lane"
    );
    assert_eq!(ticks.get(), 0, "still no legacy tick");
}

#[test]
fn joint_lane_initializes_before_first_tick_system() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    // The D5 wiring is scope-blind: only the run scope differs.
    driver.scope = InventoryRunScope::System;
    driver.inventory_scope = Some(InventoryScope::System);
    let ticks = seat_fresh_joint_candidate(&mut driver);
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    {
        let lane = driver.semantic.as_ref().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 initializes the lane before its first tick"
        );
        assert!(
            lane.has_joint_machine(),
            "a successful init marks the lane Joint"
        );
    }
    assert_eq!(ticks.get(), 0, "initialization ticks no legacy quantum");
    driver.initialize_joint_lane();
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_init_calls_for_test(),
        1,
        "D5 initializes exactly once per lane"
    );
    assert_eq!(ticks.get(), 0, "still no legacy tick");
}

#[test]
fn joint_lane_after_legacy_tick_stays_legacy_and_disclosed() {
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let ticks = seat_fresh_joint_candidate(&mut driver);
    // No scripted init: the natural path on a substituted lane.
    driver.on_tick();
    assert_eq!(ticks.get(), 1, "the first hook ticks the legacy lane");
    driver.initialize_joint_lane();
    {
        let lane = driver.semantic.as_ref().expect("lane stays seated");
        assert_eq!(
            lane.joint_init_calls_for_test(),
            1,
            "D5 attempts the init once"
        );
        assert!(
            !lane.has_joint_machine(),
            "a refused init stays off the Joint path"
        );
    }
    let joint_gaps: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "joint machine unavailable")
        .collect();
    assert_eq!(joint_gaps.len(), 1, "the refusal is disclosed once");
    assert!(
        joint_gaps[0].1.contains("semantic_unavailable"),
        "the gap names the refusal: {:?}",
        joint_gaps[0].1
    );
    // The legacy path continues: the staged gate held the second
    // hook, so clear it (the test's own driver) and tick again.
    driver.semantic_staged = false;
    driver.on_tick();
    assert_eq!(ticks.get(), 2, "a refused lane keeps legacy service");
}

#[test]
fn joint_linked_hook_pumps_live_discovery_alongside_machine() {
    // §6.06: one linked hook services the machine AND pumps live
    // DISCOVERY through the lane's owner seam. The substituted lane
    // refuses machine service (no live machine) yet the pump still
    // runs: transport monitoring survives machine refusals.
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.semantic = Some(wind_down_lane(io));
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_test_joint_linked(true);
    assert!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .has_joint_machine(),
        "a successful init marks the lane Joint"
    );
    driver.on_tick();
    {
        let lane = driver.semantic.as_ref().expect("lane stays seated");
        assert_eq!(
            lane.joint_service_calls_for_test(),
            1,
            "the hook attempts machine service"
        );
        assert_eq!(
            discovery.get(),
            1,
            "the same hook pumps linked live discovery"
        );
    }
    // No wedge, no latch: the second hook services both again.
    driver.on_tick();
    {
        let lane = driver.semantic.as_ref().expect("lane stays seated");
        assert_eq!(
            lane.joint_service_calls_for_test(),
            2,
            "every hook services the machine"
        );
        assert_eq!(discovery.get(), 2, "every hook pumps linked discovery");
    }
}

#[test]
fn joint_unlinked_hook_skips_linked_discovery_pump() {
    // Negative control for the linked pump: the same fixture with
    // the linked flag off services the machine but never the pump
    // (unlinked DD stays with the machine's inline service).
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.semantic = Some(wind_down_lane(io));
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    driver.on_tick();
    let lane = driver.semantic.as_ref().expect("lane stays seated");
    assert_eq!(
        lane.joint_service_calls_for_test(),
        1,
        "the hook attempts machine service"
    );
    assert_eq!(
        discovery.get(),
        0,
        "an unlinked lane never runs the linked pump"
    );
}

#[test]
fn linked_flag_without_machine_keeps_classic_discovery_service() {
    // Preservation: the linked flag on a non-Joint lane changes
    // nothing — the classic arm still services live discovery.
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.semantic = Some(wind_down_lane(io));
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_test_joint_linked(true);
    driver.on_tick();
    let lane = driver.semantic.as_ref().expect("lane stays seated");
    assert_eq!(
        lane.joint_service_calls_for_test(),
        0,
        "no machine service off the Joint path"
    );
    assert_eq!(
        discovery.get(),
        1,
        "the classic arm still services live discovery"
    );
}

#[test]
fn linked_hook_pump_first_share_with_spending_machine() {
    // R1: the pump runs first with `(remaining - 1).min(256)` and
    // spends its drained records; the machine sees the remainder
    // even when it wants the whole budget, so discovery still
    // advances. Order pinned: pump precedes machine service.
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    for (remaining, expect_work) in [(1024usize, 256usize), (300, 256), (100, 99), (2, 1)] {
        let mut coordinator = coordinator();
        let discovery = Rc::new(Cell::new(0));
        let mut io = WindDownIo::completing();
        io.discovery = Rc::clone(&discovery);
        let mut lane = joint_lane(io, false);
        lane.set_test_joint_linked(true);
        lane.set_scripted_pump_drained_for_test(Some(expect_work));
        lane.set_scripted_service_spend_for_test(Some(usize::MAX));
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: remaining,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let mut tick_refusal = None;
        ClassicDriver::service_linked_joint_hook(
            &mut lane,
            &mut coordinator,
            &mut budget,
            None,
            &mut tick_refusal,
        );
        assert_eq!(
            lane.pump_work_seen_for_test(),
            &[expect_work],
            "remaining={remaining}: pump work is (remaining - 1).min(256)"
        );
        assert_eq!(
            lane.service_budget_seen_for_test(),
            &[remaining - expect_work],
            "remaining={remaining}: the machine sees remaining minus drained"
        );
        assert_eq!(
            lane.hook_order_for_test(),
            &["pump", "machine"],
            "remaining={remaining}: the pump precedes machine service"
        );
        assert_eq!(
            discovery.get(),
            1,
            "remaining={remaining}: discovery advances despite a greedy machine"
        );
        assert_eq!(
            budget.remaining_actions, 0,
            "remaining={remaining}: the machine spent the rest"
        );
        assert_eq!(
            tick_refusal, None,
            "remaining={remaining}: no refusal on the healthy path"
        );
        assert!(
            lane.has_joint_machine(),
            "remaining={remaining}: no latch on the healthy path"
        );
    }
}

#[test]
fn linked_hook_one_credit_skips_pump() {
    // R1: a one-credit hook skips the pump and advances the
    // machine, as in the unlinked rule.
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    let mut coordinator = coordinator();
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    let mut lane = joint_lane(io, false);
    lane.set_test_joint_linked(true);
    lane.set_scripted_pump_drained_for_test(Some(1));
    lane.set_scripted_service_spend_for_test(Some(1));
    let mut budget = crate::inventory_semantics::JointWorkBudget {
        remaining_actions: 1,
        deadline: Instant::now() + Duration::from_secs(10),
    };
    let mut tick_refusal = None;
    ClassicDriver::service_linked_joint_hook(
        &mut lane,
        &mut coordinator,
        &mut budget,
        None,
        &mut tick_refusal,
    );
    assert_eq!(
        lane.pump_work_seen_for_test(),
        &[] as &[usize],
        "one credit never pumps"
    );
    assert_eq!(
        lane.hook_order_for_test(),
        &["machine"],
        "one credit still advances the machine"
    );
    assert_eq!(
        lane.service_budget_seen_for_test(),
        &[1],
        "the machine sees the one credit"
    );
    assert_eq!(discovery.get(), 0, "no discovery service on one credit");
    assert_eq!(budget.remaining_actions, 0, "the machine spent it");
    assert_eq!(tick_refusal, None, "no refusal on the one-credit path");
}

#[test]
fn linked_hook_pump_fault_services_machine_without_latch() {
    // R1/D4: a pump fault never latches the machine; the machine
    // is still serviced on the same budget, and the fallback stop
    // reason keeps D4 precedence (the machine's refusal from the
    // same hook wins over the pump's Unavailable).
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    // Fault alone: machine serviced, no latch, Unavailable kept.
    {
        let mut coordinator = coordinator();
        let discovery = Rc::new(Cell::new(0));
        let mut io = WindDownIo::completing();
        io.discovery = Rc::clone(&discovery);
        let mut lane = joint_lane(io, false);
        lane.set_test_joint_linked(true);
        lane.set_scripted_pump_fault_for_test(true);
        lane.set_scripted_service_spend_for_test(Some(0));
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let mut tick_refusal = None;
        ClassicDriver::service_linked_joint_hook(
            &mut lane,
            &mut coordinator,
            &mut budget,
            None,
            &mut tick_refusal,
        );
        assert_eq!(
            lane.hook_order_for_test(),
            &["pump", "machine"],
            "a faulting pump still runs first"
        );
        assert_eq!(lane.pump_work_seen_for_test(), &[256]);
        assert_eq!(
            lane.service_budget_seen_for_test(),
            &[768],
            "a fault charges the pump share, so the machine sees the remainder"
        );
        assert_eq!(discovery.get(), 1, "the faulting pump still ran");
        assert_eq!(
            tick_refusal,
            Some(crate::inventory_semantics::SemanticRefusal::Unavailable),
            "the pump fault names the fallback stop reason"
        );
        assert!(
            lane.has_joint_machine(),
            "a pump fault never latches the machine"
        );
        assert_eq!(
            lane.joint_disposition_reason(),
            None,
            "no disposition latched by a pump fault"
        );
    }
    // Precedence: the machine's refusal from the same hook wins.
    let mut coordinator2 = coordinator();
    let discovery2 = Rc::new(Cell::new(0));
    let mut io2 = WindDownIo::completing();
    io2.discovery = Rc::clone(&discovery2);
    let mut lane2 = joint_lane(io2, false);
    lane2.set_test_joint_linked(true);
    lane2.set_scripted_pump_fault_for_test(true);
    lane2.set_scripted_service_spend_for_test(Some(0));
    lane2.set_scripted_service_outcome_for_test(Some(Err(
        crate::inventory_semantics::SemanticRefusal::ProviderStorage,
    )));
    let mut budget2 = crate::inventory_semantics::JointWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_secs(10),
    };
    let mut tick_refusal2 = None;
    ClassicDriver::service_linked_joint_hook(
        &mut lane2,
        &mut coordinator2,
        &mut budget2,
        None,
        &mut tick_refusal2,
    );
    assert_eq!(
        tick_refusal2,
        Some(crate::inventory_semantics::SemanticRefusal::ProviderStorage),
        "the machine's refusal wins over the pump's Unavailable"
    );
    assert_eq!(
        lane2.hook_order_for_test(),
        &["pump", "machine"],
        "precedence still runs the pump first"
    );
}

#[test]
fn linked_hook_pump_over_work_charges_share_without_latch() {
    // Over-work: a pump that drains past its share refuses
    // `Unavailable`, yet still charges the share it was given, so
    // the machine sees the remainder and the hook keeps its
    // action bound. The machine is still serviced on the
    // same budget, and nothing latches.
    use std::cell::Cell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    let mut coordinator = coordinator();
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    let mut lane = joint_lane(io, false);
    lane.set_test_joint_linked(true);
    lane.set_scripted_pump_drained_for_test(Some(257));
    lane.set_scripted_service_spend_for_test(Some(0));
    let mut budget = crate::inventory_semantics::JointWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_secs(10),
    };
    let mut tick_refusal = None;
    ClassicDriver::service_linked_joint_hook(
        &mut lane,
        &mut coordinator,
        &mut budget,
        None,
        &mut tick_refusal,
    );
    assert_eq!(
        lane.hook_order_for_test(),
        &["pump", "machine"],
        "an over-work pump still runs first"
    );
    assert_eq!(lane.pump_work_seen_for_test(), &[256]);
    assert_eq!(
        lane.service_budget_seen_for_test(),
        &[768],
        "over-work charges the pump share, so the machine sees the remainder"
    );
    assert_eq!(discovery.get(), 1, "the over-work pump still ran");
    assert_eq!(
        tick_refusal,
        Some(crate::inventory_semantics::SemanticRefusal::Unavailable),
        "the over-work pump names the fallback stop reason"
    );
    assert!(
        lane.has_joint_machine(),
        "over-work never latches the machine"
    );
    assert_eq!(
        lane.joint_disposition_reason(),
        None,
        "no disposition latched by over-work"
    );
}

#[test]
fn linked_hook_after_finish_begins_pumps_nothing() {
    // Driver-level Finish pin: once Finish begins, hooks step the
    // finish and never pump linked discovery, so the discovery
    // counter stays put. The machine-level no-re-entry twin lives
    // beside the machine (`linked_finish_never_reenters_running_service`).
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let discovery = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.discovery = Rc::clone(&discovery);
    driver.semantic = Some(wind_down_lane(io));
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_joint_init_for_test(Some(Ok(())));
    driver.initialize_joint_lane();
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_test_joint_linked(true);
    driver.on_tick();
    assert_eq!(discovery.get(), 1, "a running hook pumps linked discovery");
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_finish_begin_for_test(Some(Ok(())));
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated")
        .set_scripted_finish_poll_for_test(Some(Ok(
            crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending,
        )));
    driver.on_stop_requested();
    assert!(
        matches!(driver.joint_finish, JointFinishDriver::Polling),
        "the stop begins the joint finish"
    );
    driver.on_tick();
    assert_eq!(
        discovery.get(),
        1,
        "no pump after Finish begins (first hook)"
    );
    driver.on_tick();
    assert_eq!(
        discovery.get(),
        1,
        "no pump after Finish begins (second hook)"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .pump_work_seen_for_test()
            .len(),
        1,
        "no pump call after Finish begins (driver-level freeze)"
    );
}

#[test]
fn joint_poll_commit_refused_poll_holds_lane_and_publishes() {
    // Structural contract (controller ruling E1: the semantic lane
    // must never end the broad inventory): a refused Joint commit
    // poll holds the lane for exit, discloses it once, commits the
    // pass's native evidence, and publishes, so later passes
    // continue on the legacy path. Replaces the old fail-the-call
    // pin, which is superseded by the ruling.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    driver.semantic = Some(lane);
    // The first call carries the engine change and begins; the
    // poll refuses without a live machine, and the refusal holds
    // the lane instead of failing the call.
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.joint_commit_pending,
        "the held commit pends nothing"
    );
    assert_eq!(driver.joint_commit_polls, 1, "the first call polls once");
    assert_eq!(
        driver.commit_calls, 1,
        "the pass commits past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the poll refusal"
    );
    // Later passes continue on the legacy path: no begin, no poll.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "later passes publish without the lane"
    );
    assert_eq!(
        driver.commit_calls, 2,
        "every pass commits its native evidence"
    );
    assert_eq!(driver.joint_commit_polls, 1, "no further joint poll runs");
}

#[test]
fn joint_poll_commit_rearmed_refusal_keeps_the_lane_seated() {
    // Owner rule "partial, never stop": a refused poll whose quantum
    // the machine re-arms past keeps the lane seated; the bound
    // demand published in the abandon, so the pass publishes with no
    // legacy commit and no stop gap. A later refusal no re-arm
    // admits still holds the lane, named.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_rearm_for_test(Some(true));
    driver.semantic = Some(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the re-armed pass publishes"
    );
    assert!(driver.semantic.is_some(), "the re-armed lane stays seated");
    assert!(!driver.joint_commit_pending, "the bound demand is done");
    assert_eq!(driver.commit_calls, 0, "no legacy commit past a re-arm");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a re-arm is not a stop"
    );
    // The next refusal finds no re-arm (scripted once): it holds.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the held pass still publishes"
    );
    assert!(
        driver.semantic.is_none(),
        "the later refusal holds the lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
}

#[test]
fn joint_poll_commit_rearm_without_bound_demand_polls_again() {
    // A re-arm whose demand was not bound keeps the commit going on
    // the re-armed machine: the driver polls again in the same call
    // (here the poll refuses again and no second re-arm is admitted,
    // so the lane holds, named, and the pass still publishes).
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_rearm_for_test(Some(false));
    driver.semantic = Some(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the pass publishes"
    );
    assert_eq!(
        driver.joint_commit_polls, 2,
        "the re-armed demand polls again"
    );
    assert!(
        driver.semantic.is_none(),
        "the second refusal holds the lane"
    );
    assert_eq!(driver.commit_calls, 1, "the hold commits the pass once");
}

#[test]
fn joint_lane_stop_suffix_names_phase_rearms_and_the_spent_limit() {
    use crate::inventory_semantics::RunningRearmRefusal;
    // The stop gap's suffix, both hold sites: the latched phase,
    // the earlier re-arms, and — when the rate bound is spent —
    // a plain statement that the limit stopped the lane. The
    // limit sentence prints only for a bound-spent refusal: a
    // stop at a phase that never re-arms names its own cause
    // instead, even past earlier re-arms.
    assert_eq!(ClassicDriver::joint_lane_stop_suffix(None, 0, None), "");
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(Some("Audited"), 0, None),
        " at Audited",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(Some("Collecting"), 3, None),
        " at Collecting; the lane had already continued past 3 interruptions",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(Some("Audited"), 1, None),
        " at Audited; the lane had already continued past 1 interruption",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Audited"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::BoundSpent),
        ),
        " at Audited; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes)",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("BindingKeys"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::WrongPhase),
        ),
        " at BindingKeys; after continuing past 32 interruptions, the lane could not continue: only a refusal at the audit or staging step can be continued past",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("BindingKeys"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            None,
        ),
        " at BindingKeys; the lane had already continued past 32 interruptions",
        "no recorded refusal means no limit claim, even at the bound",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Audited"),
            0,
            Some(RunningRearmRefusal::CannotResync),
        ),
        " at Audited; the lane could not continue: the journal stream could not re-sync",
    );
}

#[test]
fn joint_lane_stop_suffix_counts_rearms_at_the_rate_bound_stop() {
    use crate::inventory_semantics::RunningRearmRefusal;
    // The rate-bound stop names the window and its count: 32
    // interruptions inside the last 2 minutes stopped the lane.
    // A run whose total passed the window count discloses the
    // run total too, so a later stop cannot understate it.
    assert_eq!(
        crate::inventory_semantics::RUNNING_REARM_WINDOW,
        std::time::Duration::from_secs(120),
        "the stop sentence's 2-minute window matches the bound"
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Auditing"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::BoundSpent),
        ),
        " at Auditing; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes)",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Auditing"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT + 13,
            Some(RunningRearmRefusal::BoundSpent),
        ),
        " at Auditing; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes); 45 in this run",
    );
}

#[test]
fn joint_lane_stop_suffix_names_every_rearm_refusal_cause() {
    use crate::inventory_semantics::RunningRearmRefusal;
    // Every recorded re-arm refusal renders its plain clause in
    // the stop gap; the bound alone renders the count sentence.
    for (refusal, clause) in [
        (
            RunningRearmRefusal::Consumed,
            "the refusal came from outside the audited pass",
        ),
        (
            RunningRearmRefusal::NotTransient,
            "the refusal was permanent, not transient",
        ),
        (
            RunningRearmRefusal::FinishActive,
            "the lane was already finishing",
        ),
        (
            RunningRearmRefusal::WatchdogTripped,
            "a no-progress trip was already standing",
        ),
        (
            RunningRearmRefusal::FrameMissing,
            "the audited pass had nothing left to abandon",
        ),
        (
            RunningRearmRefusal::WrongPhase,
            "only a refusal at the audit or staging step can be continued past",
        ),
        (
            RunningRearmRefusal::ClockUnread,
            "the clock could not be read",
        ),
        (
            RunningRearmRefusal::LaneNotLive,
            "the lane was no longer live",
        ),
        (
            RunningRearmRefusal::CannotResync,
            "the journal stream could not re-sync",
        ),
        (
            RunningRearmRefusal::PublicationPending,
            "the unfinished pass was still standing after the abandon",
        ),
        (
            RunningRearmRefusal::H3SlotHeld,
            "the interrupted work was still held for another part of the capture",
        ),
    ] {
        assert_eq!(
            ClassicDriver::joint_lane_stop_suffix(None, 0, Some(refusal)),
            format!("; the lane could not continue: {clause}"),
            "the gap names {refusal:?}",
        );
    }
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(None, 0, Some(RunningRearmRefusal::BoundSpent),),
        "; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes)",
        "the bound renders the count sentence",
    );
    assert_eq!(
        RunningRearmRefusal::BoundSpent.describe(),
        "the interruption limit was already spent",
        "the bound keeps its standalone clause",
    );
    assert_eq!(
        ClassicDriver::joint_lane_stop_suffix(
            Some("Auditing"),
            crate::inventory_semantics::RUNNING_REARM_LIMIT,
            Some(RunningRearmRefusal::ClockUnread),
        ),
        " at Auditing; after continuing past 32 interruptions, the lane could not continue: the clock could not be read",
        "an unreadable clock renders its own clause, never the count sentence",
    );
}

#[test]
fn joint_poll_commit_spent_rearm_limit_names_the_limit_in_the_stop() {
    // A stop past the spent re-arm bound says plainly that the
    // limit stopped the lane, through the real driver hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_latched_phase_for_test(Some("Audited"));
    lane.set_scripted_joint_rearms_for_test(crate::inventory_semantics::RUNNING_REARM_LIMIT);
    lane.set_scripted_joint_rearm_refusal_for_test(Some(
        crate::inventory_semantics::RunningRearmRefusal::BoundSpent,
    ));
    driver.semantic = Some(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable at Audited; the lane stops: it already continued past 32 interruptions in the last 2 minutes (the limit is 32 interruptions per 2 minutes); broad inventory continues; semantic probes stay attached until exit",
        "the gap names the spent limit as the stop cause"
    );
}

#[test]
fn joint_poll_commit_refused_rearm_names_its_cause_in_the_stop() {
    // The stopped-adapter shape through the real driver hold: the
    // poll refuses, the re-arm is refused (posed: substituted
    // lanes seat no live machine), and the stop gap names the
    // recorded cause instead of a bare phase label.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_joint_latched_phase_for_test(Some("Audited"));
    lane.set_scripted_joint_rearm_refusal_for_test(Some(
        crate::inventory_semantics::RunningRearmRefusal::CannotResync,
    ));
    driver.semantic = Some(lane);
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable at Audited; the lane could not continue: the journal stream could not re-sync; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the refused re-arm's cause"
    );
}

#[test]
fn joint_poll_commit_absent_machine_falls_back_to_legacy() {
    // No live machine (the natural NotInitialized): a Joint-marked
    // lane with nothing to begin on commits the legacy way, like
    // D5's Err path, so the retained pump keeps progress-or-pend.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let lane = joint_lane(WindDownIo::completing(), false);
    driver.semantic = Some(lane);
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the fallback publishes at once"
    );
    assert_eq!(driver.commit_calls, 1, "one legacy commit runs");
    assert!(!driver.joint_commit_pending, "the fallback pends nothing");
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "the begin is attempted once"
    );
    assert_eq!(driver.joint_commit_polls, 0, "the fallback never polls");
}

#[test]
fn joint_poll_commit_begin_refusal_holds_lane_and_publishes() {
    // Structural contract (controller ruling E1: the semantic lane
    // must never end the broad inventory): a refused Joint begin
    // (DispositionRequired from any machine latch) holds the lane
    // for exit, discloses it once, commits the pass, and publishes,
    // with no poll. The tick that latched names the stop: the
    // driver keeps the first tick-service refusal instead of
    // dropping it, and the gap carries it. Replaces the old
    // fail-the-call pin, which is superseded by the ruling.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.semantic = Some(lane);
    // The latch lands on the tick first (production shape: the tick
    // service latches, the next begin refuses); the driver keeps
    // the reason instead of dropping it.
    driver.on_tick();
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused begin publishes the pass past the held lane"
    );
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.joint_commit_pending,
        "a refused begin pends nothing"
    );
    assert_eq!(driver.joint_commit_polls, 0, "a refused begin never polls");
    assert_eq!(
        driver.commit_calls, 1,
        "the pass commits past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the latched tick refusal"
    );
}

#[test]
fn joint_poll_commit_latched_lane_abandons_for_lane_stop_and_continues() {
    // Production-shape conversion: a latched lane (latched via
    // note_joint_finish_failure, as a machine latch leaves it)
    // whose begin refuses DispositionRequired converts mid-run.
    // The abandon runs (H0 stops) with a lane-stop subject, never
    // "for exit": the run continues. The pass commits and
    // publishes, and later passes continue on the legacy path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.note_joint_finish_failure(crate::inventory_semantics::SemanticRefusal::Unavailable);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.semantic = Some(lane);
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused begin publishes the pass past the held lane"
    );
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.joint_commit_pending,
        "a refused begin pends nothing"
    );
    assert_eq!(
        driver.commit_calls, 1,
        "the pass commits past the held lane"
    );
    let abandons: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "joint finish abandoned for lane stop")
        .collect();
    assert_eq!(abandons.len(), 1, "the mid-run abandon is disclosed once");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "joint finish abandoned for exit"),
        "a mid-run abandon never says for exit"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    // Later passes continue on the legacy path: no panic, no
    // re-hold, every pass commits its native evidence.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "later passes publish without the lane"
    );
    assert_eq!(driver.commit_calls, 2, "every pass commits");
}

#[test]
fn converted_commit_hold_reports_partial_summary() {
    // A mid-run hold marks the seated summary Partial: the lane
    // stopped with declared loss for the rest of the run, so the
    // report must never read "active" past the hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.semantic = Some(lane);
    driver.on_tick();
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused begin publishes the pass past the held lane"
    );
    assert_eq!(
        driver.semantic_summary().status,
        crate::inventory_semantics::SemanticCaptureStatus::Partial,
        "a held lane reads partial, never active"
    );
}

#[test]
fn retained_tick_conversion_reports_partial_summary() {
    // Stop-time parity: a Tick-cursor conversion marks the seated
    // summary Partial, exactly like the Poll path.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.suspended = true;
    driver.joint_commit_pending = true;
    driver.on_tick();
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    assert_eq!(
        driver.semantic_summary().status,
        crate::inventory_semantics::SemanticCaptureStatus::Partial,
        "a held lane reads partial, never active"
    );
}

#[test]
fn joint_poll_commit_outstanding_begin_holds_lane_on_poll_refusal() {
    // Structural contract (controller ruling E1: the semantic lane
    // must never end the broad inventory): an outstanding demand
    // without the flag repairs the flag and resumes polling its
    // original ownership, and the resumed poll's refusal holds the
    // lane and publishes instead of failing the call. Replaces the
    // old fail-the-call pin, which is superseded by the ruling.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::OutstandingRequest,
    )));
    driver.semantic = Some(lane);
    // An outstanding demand without the flag repairs the flag and
    // resumes polling; the resumed poll refuses without a live
    // machine, and the refusal holds the lane.
    let outcome = driver.poll_commit(false);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused resumed poll publishes past the held lane"
    );
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.joint_commit_pending,
        "the held commit pends nothing"
    );
    assert_eq!(driver.joint_commit_polls, 1, "the call polls once");
    assert_eq!(
        driver.commit_calls, 1,
        "the pass commits past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the poll refusal"
    );
}

#[test]
fn joint_poll_commit_partway_latch_publishes_and_continues() {
    // Partway twin (controller ruling E1): pass 1 publishes
    // healthy, the lane latches mid-run (the tick refuses, then
    // the next begin refuses DispositionRequired), the latched pass
    // still publishes with the named gap, and later passes continue
    // on the legacy path: the run reaches its deadline with every
    // pass's native evidence committed.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    // Pass 1: a Joint lane with no live machine commits the legacy
    // way and publishes, with no stop gap.
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the healthy pass publishes"
    );
    assert_eq!(driver.commit_calls, 1, "the healthy pass commits");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a healthy pass discloses no lane stop"
    );
    // The latch lands mid-run: the tick refuses, then the next
    // pass's begin refuses DispositionRequired.
    driver
        .semantic
        .as_mut()
        .expect("lane stays seated until the latch")
        .set_scripted_joint_begin_for_test(Some(Err(
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
        )));
    driver.on_tick();
    let second = driver.poll_commit(true);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the latched pass still publishes"
    );
    assert!(
        driver.semantic.is_none(),
        "the latched lane is held for exit"
    );
    assert!(!driver.publication_pending(), "nothing pends past the hold");
    assert_eq!(
        driver.commit_calls, 2,
        "the latched pass commits its native evidence"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the latched tick refusal"
    );
    // Pass 3: broad inventory continues without the lane.
    let third = driver.poll_commit(false);
    assert!(
        matches!(
            third,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "later passes publish without the lane"
    );
    assert_eq!(driver.commit_calls, 3, "every pass commits");
}

#[test]
fn retained_tick_commit_refusal_converts_like_poll() {
    // Stop-time twin (Tick sees the refusal first): the deadline
    // lands while a Joint commit is pending, the suspended tick's
    // retained step polls the same commit and it refuses. The
    // outcome must match the Poll path for the same event
    // (controller ruling E1): hold, name the stop, publish past
    // it, no run error — never exit 1 with a bare disposition.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.suspended = true;
    driver.joint_commit_pending = true;
    // The Tick cursor polls the pending commit first and refuses.
    driver.on_tick();
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    assert_eq!(
        driver.joint_finish,
        JointFinishDriver::Abandoned,
        "the commit refusal abandons the unbegun finish"
    );
    assert!(
        !driver.joint_commit_pending,
        "the held commit pends nothing"
    );
    assert!(
        driver.joint_first_error.is_none(),
        "a converted commit refusal keeps no run error"
    );
    // The Poll cursor then commits the legacy way past the held
    // lane and publishes the staged stop gap.
    let polled = driver.poll_commit(false);
    assert!(
        matches!(
            polled,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the pass publishes past the held lane"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the commit refusal"
    );
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "the retained run folds no error from the conversion"
    );
}

#[test]
fn retained_poll_commit_refusal_converts_before_tick() {
    // Stop-time twin (Poll sees the refusal first): the same
    // deadline-during-pending-commit shape, but the Poll cursor
    // polls before the suspended tick. The outcome must equal the
    // Tick-first twin above: hold, one named stop gap, published
    // pass, no retained error.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.suspended = true;
    driver.joint_commit_pending = true;
    // The Poll cursor polls the pending commit first and refuses.
    let polled = driver.poll_commit(false);
    assert!(
        matches!(
            polled,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a refused poll publishes the pass past the held lane"
    );
    assert!(
        driver.semantic.is_none(),
        "the refused lane is held for exit"
    );
    assert!(
        !driver.joint_commit_pending,
        "the held commit pends nothing"
    );
    // The suspended tick past the hold is a no-op.
    driver.on_tick();
    assert!(
        driver.joint_first_error.is_none(),
        "a converted commit refusal keeps no run error"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the hold is disclosed once");
    assert_eq!(
        stops[0].1,
        "semantic_unavailable; broad inventory continues; semantic probes stay attached until exit",
        "the gap names the commit refusal"
    );
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "the retained run folds no error from the conversion"
    );
}

fn stage_observed_s1_edge(coordinator: &mut InventoryCoordinator<OsProcessSource>) {
    let pid = std::process::id();
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 100)
        .unwrap();
    let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
    coordinator.registry_mut().note_mapping(
        caller,
        pid,
        ModuleInfo {
            path: "/lib/a.so".into(),
            key: key.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission: AdmissionState::Admitted,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(2),
            admission_reasons: Vec::new(),
        },
        100,
    );
    coordinator
        .registry_mut()
        .note_counted_use(caller, &key, 336, 100, 200, 0);
    coordinator.registry_mut().publish();
    assert_eq!(
        coordinator.registry().counter_census(),
        (1, 0),
        "the staged edge is observed and unsaturated"
    );
}

#[test]
fn joint_unavailable_fold_degrades_with_observed_s1() {
    // Overload healthy twin: a joint Unavailable finish with S1 data
    // degrades to its counted gaps with rc 0, never rc 1. Calls
    // happened, so the report shows data.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    // The first kept hold carried a typed no-progress overload trip.
    coordinator.set_joint_first_overload(true);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.suspended = true;
    driver.joint_first_error = Some(
        crate::inventory_semantics::SemanticRefusal::Unavailable
            .code()
            .to_string(),
    );
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "an Unavailable finish with observed S1 folds no run error"
    );
    assert!(
        driver.joint_first_error.is_none(),
        "the degraded error is consumed, never revived later"
    );
}

#[test]
fn joint_unavailable_fold_refuses_without_observed_s1() {
    // Failure twin: the same Unavailable finish with no observed S1
    // edge keeps today's refusal, so an empty run still ends rc 1.
    let mut coordinator = coordinator();
    assert_eq!(
        coordinator.registry().counter_census(),
        (0, 0),
        "the twin stages no observed edge"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.suspended = true;
    driver.joint_first_error = Some(
        crate::inventory_semantics::SemanticRefusal::Unavailable
            .code()
            .to_string(),
    );
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("semantic_unavailable"),
        "an Unavailable finish with no S1 data still ends the run"
    );
    assert!(
        driver.joint_first_error.is_none(),
        "the folded error is consumed"
    );
}

#[test]
fn joint_internal_unavailable_fold_still_fails_with_observed_s1() {
    // No false green: the same Unavailable code with S1 data but no
    // typed overload trip (an internal invariant refusal) still ends
    // the run rc 1; observed data elsewhere never excuses it.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    assert!(!coordinator.joint_first_overload());
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.suspended = true;
    driver.joint_first_error = Some(
        crate::inventory_semantics::SemanticRefusal::Unavailable
            .code()
            .to_string(),
    );
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("semantic_unavailable"),
        "an internal Unavailable ends the run even with S1 data"
    );
}

#[test]
fn joint_other_fold_still_fails_with_observed_s1() {
    // Only the exact Unavailable code degrades: any other joint
    // finish error still ends the run even with S1 data.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.suspended = true;
    driver.joint_first_error = Some("joint finish disposition required".to_string());
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("joint finish disposition required"),
        "a non-Unavailable finish still ends the run with S1 data"
    );
}

#[test]
fn joint_unavailable_fold_degrades_on_stop_requested_abandoned() {
    // Stop-requested twin of the overload degradation: the same
    // Unavailable finish with S1 data folds no error through the
    // stop-requested plus abandoned arm either.
    let mut coordinator = coordinator();
    stage_observed_s1_edge(&mut coordinator);
    // The first kept hold carried a typed no-progress overload trip.
    coordinator.set_joint_first_overload(true);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_requested = true;
    driver.joint_finish = JointFinishDriver::Abandoned;
    driver.joint_first_error = Some(
        crate::inventory_semantics::SemanticRefusal::Unavailable
            .code()
            .to_string(),
    );
    assert!(
        driver.fold_retained_joint_error(None).is_none(),
        "the stop-requested arm degrades with observed S1 too"
    );
}

#[test]
fn joint_unavailable_fold_refuses_on_stop_requested_abandoned_without_s1() {
    // Stop-requested failure twin: no S1 data, so the Unavailable
    // finish still ends the run through that arm.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.stop_requested = true;
    driver.joint_finish = JointFinishDriver::Abandoned;
    driver.joint_first_error = Some(
        crate::inventory_semantics::SemanticRefusal::Unavailable
            .code()
            .to_string(),
    );
    let error = driver.fold_retained_joint_error(None);
    assert_eq!(
        error.as_ref().map(|error| error.to_string()).as_deref(),
        Some("semantic_unavailable"),
        "the stop-requested arm keeps the refusal without S1 data"
    );
}

#[test]
fn retained_deadline_with_pending_publication_names_the_retained_run() {
    // When the deadline retains the run while a Joint publication
    // pends, the consumer names the retained drain on stderr, so a
    // slow drain is visible instead of a silent hang. The
    // conversion still finalizes the run without an error.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.joint_commit_pending = true;
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::Deadline, None);
    assert!(outcome.retained.is_some(), "the deadline retains the run");
    assert!(driver.suspended, "the run suspends beside the driver");
    super::take_warned_for_test();
    let stop_now = || false;
    let clock = consume_clock(&stop_now);
    let (stopped, error, _zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(
        stopped.is_some() || error.is_none(),
        "the retained run finalizes"
    );
    assert!(error.is_none(), "the conversion folds no run error");
    let warned = super::take_warned_for_test();
    assert!(
        warned.iter().any(|line| line.contains("deadline")
            && line.contains("joint publication")
            && line.contains("retained run")),
        "the retained drain is named on stderr: {warned:?}"
    );
}

#[test]
fn retained_operator_stop_freezes_prearm_probe_and_stop() {
    // A scan-only retained run with a pending Joint publication and an
    // operator stop freezes the pre-arm probe and stop instant on entry
    // to the retained drain. Without the freeze, the probe stays None
    // and the terminal watch ends `scope_end` with `until` omitted;
    // with it, the watch ends `stop` with a bound.
    let dir = tempfile::tempdir().unwrap();
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(prearm_pinning_for_test(&dir, "retained-stop"));
    coordinator.absorb_prearm_plan(1_000);
    coordinator.take_target_delta();
    let headless = headless_display();
    let stop = || true;
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.prearm_stop_probe = Some(&stop);
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    driver.joint_commit_pending = true;
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::OperatorStop, None);
    assert!(outcome.retained.is_some(), "the stop retains the run");
    let stop_now = || false;
    let clock = consume_clock(&stop_now);
    let (stopped, error, _zero_pass) = driver.consume_outcome(outcome, &clock, &mut |_, _| Ok(()));
    assert!(error.is_none(), "the retained run finalizes");
    assert_eq!(driver.prearm_probe_stop, Some(true));
    assert!(stopped.is_none(), "a scan lane stops nothing");
    assert!(driver.coordinator.has_prearm());
    let stop = driver.prearm_probe_stop.unwrap_or(false) || driver.coordinator.capture_failed();
    let cause = if stop {
        crate::render::PrearmWatchEnd::Stop
    } else {
        crate::render::PrearmWatchEnd::ScopeEnd
    };
    driver.coordinator.finish_prearm_watches(cause, None);
    let watch = *driver.coordinator.prearm_rows()[0].watch.as_ref().unwrap();
    assert_eq!(watch.ended_by, Some(crate::render::PrearmWatchEnd::Stop));
    assert!(
        watch.until_ns.is_some(),
        "the frozen stop bounds the watch: {watch:?}"
    );
}

#[test]
fn retained_stuck_joint_publication_holds_for_report_within_bound() {
    // A Joint commit stuck Pending past the retained wall bound is
    // held so the report still writes: the hold names its own gap,
    // marks the summary Partial, drops the hold error (exit 0),
    // and the pump finalizes past the held lane. The sticky
    // Pending stands in for the unbounded production wedge;
    // without the bound this test never ends.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_commit_poll_for_test(Some(Ok(JointCommitProgress::Pending)));
    driver.semantic = Some(lane);
    driver.joint_commit_pending = true;
    let outcome = retain_with_cause(&mut driver, ZeroPassCause::Deadline, None);
    assert!(outcome.retained.is_some(), "the deadline retains the run");
    let (run, error) = retained_run_of(outcome);
    let stop_now = || false;
    let clock = consume_clock(&stop_now);
    let started = std::time::Instant::now();
    let (stopped, error, _zero_pass) = driver.consume_retained_run_with_bound(
        run,
        error,
        &clock,
        &mut |_, _| Ok(()),
        std::time::Duration::from_millis(200),
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "the bound ends a stuck publication finitely"
    );
    assert!(
        stopped.is_some() || error.is_none(),
        "the retained run finalizes"
    );
    assert!(error.is_none(), "the bound hold folds no run error");
    assert!(driver.semantic.is_none(), "the stuck lane is held for exit");
    assert!(
        !driver.joint_commit_pending,
        "the held commit pends nothing"
    );
    assert!(
        driver.joint_first_error.is_none(),
        "the bound hold keeps no run error"
    );
    assert_eq!(
        driver.semantic_summary().status,
        crate::inventory_semantics::SemanticCaptureStatus::Partial,
        "a bound-held lane reads partial"
    );
    let timeouts: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "retained joint publication timed out")
        .collect();
    assert_eq!(timeouts.len(), 1, "the bound hold is disclosed once");
    assert!(
        timeouts[0].1.contains("still pending") && timeouts[0].1.contains("report written"),
        "the gap words the hold in plain words: {:?}",
        timeouts[0].1
    );
}

#[test]
fn joint_poll_commit_healthy_run_carries_no_semantic_stop_gap() {
    // Healthy twin: legacy commits and unbegun-Joint fallbacks
    // publish with no "semantic lane stopped" gap; the gap fires
    // only on a real hold.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    let legacy = driver.poll_commit(true);
    assert!(
        matches!(
            legacy,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a legacy commit publishes at once"
    );
    driver.semantic = Some(joint_lane(WindDownIo::completing(), false));
    let fallback = driver.poll_commit(true);
    assert!(
        matches!(
            fallback,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "an unbegun Joint lane falls back and publishes"
    );
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a healthy run discloses no lane stop"
    );
}

#[test]
fn joint_poll_commit_conversion_commit_failure_still_fails() {
    // Negative twin: the conversion commits the pass through the
    // coordinator, and a broad (non-semantic) commit failure still
    // fails the call: only semantic-lane refusals convert.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.semantic = Some(lane);
    fail_next_classic_commit_for_test("broad commit exploded");
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("a broad commit failure still fails the call");
    assert!(
        error.to_string().contains("broad commit exploded"),
        "the broad failure surfaces, not the converted refusal: {error:#}"
    );
    assert!(
        driver.semantic.is_none(),
        "the lane is already held past the failure"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the stop stages before the failed commit");
}

#[test]
fn joint_poll_commit_wedged_publication_names_semantic_cause() {
    // Wedged-publication mitigation: the machine latched after
    // physically preparing the commit, so the coordinator still
    // holds the unfinished Joint publication and the conversion's
    // plain commit refuses. The driver names the semantic cause
    // on stderr and in the error — never the internal
    // resume-original-frame message. A full hold-and-publish past
    // this wedge needs a coordinator abandon API (reported
    // residual); this twin pins the honest failure.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Err(
        crate::inventory_semantics::JointCommitRefusal::DispositionRequired,
    )));
    driver.semantic = Some(lane);
    driver.on_tick();
    fail_next_classic_commit_for_test(
        "an unfinished Joint publication must resume its original frame",
    );
    super::take_warned_for_test();
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("a wedged publication still fails the call");
    assert!(
        error.to_string().contains("semantic lane stopped"),
        "the error names the semantic cause: {error:#}"
    );
    assert!(
        !error.to_string().contains("must resume its original frame"),
        "never the internal message: {error:#}"
    );
    assert!(
        driver.semantic.is_none(),
        "the lane is already held past the failure"
    );
    let warned = super::take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.contains("unfinished joint publication")),
        "stderr names the wedge: {warned:?}"
    );
    let stops: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|gap| gap.0 == "semantic lane stopped")
        .collect();
    assert_eq!(stops.len(), 1, "the stop stages before the failed commit");
}

#[test]
fn joint_poll_commit_held_lane_wedge_names_cause() {
    // Terminal-commit twin (soak shape): the lane is already held
    // but the coordinator still holds its unfinished Joint
    // publication, so the plain commit refuses. The driver names
    // the semantic cause on stderr and in the error — never the
    // internal resume-original-frame message.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    assert!(driver.semantic.is_none(), "the lane is already held");
    fail_next_classic_commit_for_test(
        "an unfinished Joint publication must resume its original frame",
    );
    super::take_warned_for_test();
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("a wedged publication still fails the call");
    assert!(
        error.to_string().contains("semantic lane held"),
        "the error names the held lane: {error:#}"
    );
    assert!(
        !error.to_string().contains("must resume its original frame"),
        "never the internal message: {error:#}"
    );
    let warned = super::take_warned_for_test();
    assert!(
        warned
            .iter()
            .any(|line| line.contains("unfinished joint publication")),
        "stderr names the wedge: {warned:?}"
    );
}

#[test]
fn joint_poll_commit_live_legacy_wedge_propagates_raw() {
    // No-lie guard: a live legacy lane that hits the wedge shape
    // is NOT stopped, so its commit failure propagates unchanged.
    // Only the already-held lane renames.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    fail_next_classic_commit_for_test(
        "an unfinished Joint publication must resume its original frame",
    );
    let outcome = driver.poll_commit(true);
    let error = outcome.expect_err("the failure still fails the call");
    assert!(
        error.to_string().contains("must resume its original frame"),
        "a live lane keeps the raw failure: {error:#}"
    );
}

#[test]
fn scan_terminal_prearm_commit_failure_stages_named_gap() {
    // A failing pre-arm terminal commit stages its named gap and the
    // tail continues: the run still ends clean and the staged gap
    // publishes with the next publication.
    let dir = private_tempdir();
    let path = dir.path().join("prearm.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let proved = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        std::slice::from_ref(&path),
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(proved);
    assert!(coordinator.has_prearm(), "the pinning poses pre-arm");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    fail_next_classic_commit_for_test("scripted tail commit failure");
    driver.commit_scan_terminal_disclosures(false);
    assert_eq!(driver.commit_calls, 1, "exactly the pre-arm leg commits");
    let failures: Vec<(String, String)> = driver
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal prearm commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "scan terminal prearm commit failed".to_string(),
            "scripted tail commit failure".to_string()
        )],
        "the failed pre-arm commit stages its named gap"
    );
    let published: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal prearm commit failed")
        .collect();
    assert_eq!(
        published, failures,
        "the staged failure gap publishes exactly"
    );
}

#[test]
fn scan_terminal_disclosure_commit_failure_stages_named_gap() {
    // No pre-arm: the unseated-seal disclosure runs the second leg,
    // and its commit failure stages the disclosure gap, never
    // aborting the tail.
    let mut coordinator = coordinator();
    assert!(!coordinator.has_prearm(), "no pre-arm poses the leg");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    fail_next_classic_commit_for_test("scripted tail commit failure");
    driver.commit_scan_terminal_disclosures(false);
    assert_eq!(driver.commit_calls, 1, "exactly the disclosure leg commits");
    let failures: Vec<(String, String)> = driver
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal disclosure commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "scan terminal disclosure commit failed".to_string(),
            "scripted tail commit failure".to_string()
        )],
        "the failed disclosure commit stages its named gap"
    );
    let published: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal disclosure commit failed")
        .collect();
    assert_eq!(
        published, failures,
        "the staged failure gap publishes exactly"
    );
}

#[test]
fn tail_disclosure_guard_stages_each_subject_on_failure() {
    // The shared guard stages whatever subject the leg names: every
    // terminal disclosure fails closed under its own name.
    for subject in [
        "scan terminal prearm commit failed",
        "scan terminal disclosure commit failed",
        "scan terminal reclaim commit failed",
    ] {
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        fail_next_classic_commit_for_test("scripted tail commit failure");
        driver.commit_tail_disclosure(subject);
        let failures: Vec<(String, String)> = driver
            .coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .into_iter()
            .filter(|(candidate, _)| candidate == subject)
            .collect();
        assert_eq!(
            failures,
            vec![(
                subject.to_string(),
                "scripted tail commit failure".to_string()
            )],
            "the failed disclosure stages its subject: {subject}"
        );
    }
}

#[test]
fn tail_disclosure_guard_healthy_commit_publishes_silently() {
    // Healthy twin: without a fault the disclosure leg commits and
    // publishes its disclosure, staging no failure gap.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.commit_scan_terminal_disclosures(false);
    assert_eq!(driver.commit_calls, 1, "exactly the disclosure leg commits");
    let failures: Vec<(String, String)> = driver
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject.ends_with("commit failed"))
        .collect();
    assert!(
        failures.is_empty(),
        "a healthy tail stages no failure gap: {failures:?}"
    );
    let seal: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "key operations unavailable")
        .collect();
    assert_eq!(seal.len(), 1, "the healthy leg publishes its disclosure");
}

#[test]
fn scan_terminal_disclosures_ignore_reclaim_stall() {
    // The scan-only helper owns the pre-arm/newcomer/seal legs alone:
    // even with a stalled reclaim it stages no reclaim disclosure
    // (the all-lane reclaim helper owns that leg, unconditionally, so
    // stopped native-lane runs disclose it too).
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    assert!(coordinator.reclaim_counts().held > 0, "the stall is posed");
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_scan_terminal_disclosures(false);
    // Published, not staged: the legs' own commits publish what they
    // stage, so only the published record proves the reclaim leg ran.
    let reclaim: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| {
            subject == "pass-heap reclaim stalled"
                || subject == "scan terminal reclaim commit failed"
        })
        .collect();
    assert!(
        reclaim.is_empty(),
        "the scan-only helper publishes no reclaim disclosure: {reclaim:?}"
    );
}

#[test]
fn scan_tail_reclaim_stall_discloses_exactly() {
    // The stopped (native-lane) shape runs only the reclaim helper:
    // with a posed stall it commits once and publishes the exact
    // stall gap. Both finals call this helper unconditionally, so
    // this twin covers the stopped shape of each; the unstopped
    // shape adds the scan-only helper beside it.
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_reclaim_stall_disclosure();
    assert_eq!(driver.commit_calls, 1, "the stalled leg commits once");
    let disclosed: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "pass-heap reclaim stalled")
        .collect();
    assert_eq!(
            disclosed,
            vec![(
                "pass-heap reclaim stalled".to_string(),
                "0 handoffs found the reclaim worker busy; 1 transient held (a file close is blocked, e.g. on a stopped FUSE daemon); 1 service retained custody without a running worker".to_string()
            )],
            "the stall discloses exactly"
        );
}

#[test]
fn scan_tail_reclaim_commit_failure_stages_named_gap() {
    // Failure twin: when the reclaim commit fails, the reclaim leg
    // stages its named failure gap and the tail continues.
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    fail_next_classic_commit_for_test("scripted tail commit failure");
    driver.commit_reclaim_stall_disclosure();
    assert_eq!(driver.commit_calls, 1, "the stalled leg commits once");
    let failures: Vec<(String, String)> = driver
        .coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal reclaim commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "scan terminal reclaim commit failed".to_string(),
            "scripted tail commit failure".to_string()
        )],
        "the failed reclaim commit stages its named gap"
    );
    let published: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| subject == "scan terminal reclaim commit failed")
        .collect();
    assert_eq!(
        published, failures,
        "the staged failure gap publishes exactly"
    );
}

#[test]
fn scan_tail_reclaim_absent_commits_nothing() {
    // Negative twin: without a stall the reclaim helper attempts no
    // commit and stages nothing.
    let mut coordinator = coordinator();
    assert_eq!(
        coordinator.reclaim_counts(),
        ReclaimCounts {
            worker_busy: 0,
            held: 0,
            handed: 0,
            unavailable: 0,
        },
        "a fresh coordinator pends no reclaim"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_reclaim_stall_disclosure();
    assert_eq!(driver.commit_calls, 0, "no stall means no commit");
    let reclaim: Vec<(String, String)> = gaps(&mut driver)
        .into_iter()
        .filter(|(subject, _)| {
            subject == "pass-heap reclaim stalled"
                || subject == "scan terminal reclaim commit failed"
        })
        .collect();
    assert!(
        reclaim.is_empty(),
        "no stall means no disclosure: {reclaim:?}"
    );
}

/// Stage the two pending settled aggregates the terminal
/// twins share (one unrouted filing, one INFO-lane receipt,
/// never settled): every terminal path must disclose both.
fn stage_two_pending_aggregates<Source: ProcessSource>(
    coordinator: &mut InventoryCoordinator<Source>,
) {
    coordinator.registry_mut().record_aggregated_unrouted(
        "semantic calls unrouted".into(),
        5,
        vec![("NoFile".into(), 5)],
        0,
    );
    coordinator.registry_mut().publish();
    coordinator
        .registry_mut()
        .note_info_lane_receipt(Some("injected".into()), 3);
    assert_eq!(
        coordinator.registry().pending_aggregate_loss(),
        2,
        "both aggregates stage pending"
    );
}

#[test]
fn final_dispatcher_stopped_shape_discloses_reclaim_only() {
    // The stopped (native-lane) final path through the production
    // dispatcher: the scan-only legs are skipped and the reclaim
    // disclosure always runs. A posed stall publishes the exact
    // reclaim gap with exactly one commit, and a pending seal stays
    // undisclosed (the scan helper never runs).
    let mut coordinator = coordinator();
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.commit_calls, 1, "only the reclaim leg commits");
    let published = gaps(&mut driver);
    let stall: Vec<(String, String)> = published
        .iter()
        .filter(|(subject, _)| subject == "pass-heap reclaim stalled")
        .cloned()
        .collect();
    assert_eq!(
            stall,
            vec![(
                "pass-heap reclaim stalled".to_string(),
                "0 handoffs found the reclaim worker busy; 1 transient held (a file close is blocked, e.g. on a stopped FUSE daemon); 1 service retained custody without a running worker".to_string()
            )],
            "the stopped shape discloses the stall exactly"
        );
    assert!(
        published
            .iter()
            .all(|(subject, _)| subject != "key operations unavailable"),
        "the stopped shape runs no scan leg: {published:?}"
    );
}

#[test]
fn final_dispatcher_unstopped_shape_discloses_both() {
    // The unstopped final path through the production dispatcher:
    // the scan-only legs run (here the pre-arm close beside the
    // pending seal) and then the reclaim disclosure, one commit
    // each, both records exact.
    let dir = private_tempdir();
    let path = dir.path().join("prearm.so");
    std::fs::copy("/bin/sh", &path).unwrap();
    let proved = crate::discovery::identity::pin_prearm_proved_in_views_with_budget(
        std::slice::from_ref(&path),
        &[],
        None,
        0,
        0,
        &mut crate::discovery::scan::CaptureWorkBudget::default(),
    )
    .expect("test pre-arm proves");
    let mut coordinator = coordinator();
    coordinator.set_prearm_pinning(proved);
    coordinator.pose_reclaim_stall_for_test();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_pending = true;
    driver.commit_terminal_disclosures_for_final(false, false);
    assert_eq!(driver.commit_calls, 2, "one commit per leg group");
    let published = gaps(&mut driver);
    let stall: Vec<(String, String)> = published
        .iter()
        .filter(|(subject, _)| subject == "pass-heap reclaim stalled")
        .cloned()
        .collect();
    assert_eq!(
            stall,
            vec![(
                "pass-heap reclaim stalled".to_string(),
                "0 handoffs found the reclaim worker busy; 1 transient held (a file close is blocked, e.g. on a stopped FUSE daemon); 1 service retained custody without a running worker".to_string()
            )],
            "the unstopped shape discloses the stall exactly"
        );
    let seal: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "key operations unavailable")
        .collect();
    assert_eq!(seal.len(), 1, "the unstopped shape publishes its seal");
}

#[test]
fn final_dispatcher_stopped_shape_discloses_settled_aggregates() {
    // The stopped (native-lane) shape discloses settled
    // aggregates through the one shared finish function: one
    // staged filing (unrouted) plus one direct note (INFO lane)
    // publish exactly two immutable rows with one extra commit.
    // Nothing else is posed, so the settle leg owns the commit.
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_terminal_disclosures_for_final(true, false);
    assert_eq!(driver.commit_calls, 1, "only the settle leg commits");
    let published = gaps(&mut driver);
    let settled: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "semantic calls unrouted" || subject == "provider info")
        .collect();
    assert_eq!(
        settled,
        vec![
            (
                "semantic calls unrouted".to_string(),
                "5 calls shed without a route (NoFile=5) with 0 bindings".to_string()
            ),
            (
                "provider info".to_string(),
                "provider info unavailable: injected; 3 info endpoint(s) kept usage entries only"
                    .to_string()
            ),
        ],
        "the stopped shape discloses every pending aggregate exactly once"
    );
}

#[test]
fn final_dispatcher_unstopped_shape_discloses_settled_aggregates() {
    // The unstopped (scan-only/fallback) shape discloses settled
    // aggregates exactly like the stopped shape: no native
    // Finish exists on these paths, so the dispatcher leg is the
    // only disclosure. Same accumulation, same two rows, one
    // settle commit beside the scan legs' own (none posed here).
    let mut coordinator = coordinator();
    stage_two_pending_aggregates(&mut coordinator);
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.commit_terminal_disclosures_for_final(false, false);
    assert_eq!(driver.commit_calls, 1, "only the settle leg commits");
    let published = gaps(&mut driver);
    let settled: Vec<(String, String)> = published
        .into_iter()
        .filter(|(subject, _)| subject == "semantic calls unrouted" || subject == "provider info")
        .collect();
    assert_eq!(settled.len(), 2, "both aggregates disclose: {settled:?}");
}

#[test]
fn every_terminal_dispatcher_shape_discloses_pending_aggregates() {
    // The fix4 terminal-path self-check: the classic and
    // dashboard finals both call the one shared dispatcher
    // with only these two flags, whose four shapes cover
    // every successful run mode (capture, scan-only,
    // scan-fallback; the capture-failure flag marks the
    // fallback tail). Each row stages the same two pending
    // aggregates and finishes through the production
    // dispatcher: every shape must disclose both rows exactly
    // once with nothing pending after. The remaining terminal
    // path, the failed-startup guard, is the fifth row, pinned
    // by failed_startup_discloses_settled_aggregates.
    for (stopped, capture_failed) in [(false, false), (true, false), (false, true), (true, true)] {
        let shape = format!("stopped={stopped} capture_failed={capture_failed}");
        let mut coordinator = coordinator();
        stage_two_pending_aggregates(&mut coordinator);
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        driver.commit_terminal_disclosures_for_final(stopped, capture_failed);
        assert_eq!(
            driver.coordinator.registry().pending_aggregate_loss(),
            0,
            "the {shape} tail drains every pending aggregate"
        );
        let published = gaps(&mut driver);
        let settled: Vec<(String, String)> = published
            .into_iter()
            .filter(|(subject, _)| {
                subject == "semantic calls unrouted" || subject == "provider info"
            })
            .collect();
        assert_eq!(
            settled.len(),
            2,
            "the {shape} tail discloses both aggregates: {settled:?}"
        );
    }
}

/// The code half of a source line: anything past a `//`
/// comment never counts as a call site in the sweep below.
fn sweep_code(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

/// The nearest enclosing function above a source line: the
/// first `fn` definition scanning upward, by name. Parses every
/// visibility form (shared helper); a fixed prefix list would
/// misattribute sites inside `pub(super)`/`pub(in …)` functions.
fn sweep_enclosing_fn(lines: &[&str], site: usize) -> String {
    crate::test_support::fn_prefix::enclosing_fn(lines, site).0
}

/// The closing line of the module opened at `open`: brace
/// matching over comment-stripped code. The close must be a
/// bare `}` at column zero (every swept module is top-level),
/// so brace-shaped strings fail loudly instead of drifting.
fn sweep_mod_close(lines: &[&str], open: usize) -> usize {
    let mut depth = 0usize;
    for (offset, line) in lines.iter().enumerate().skip(open) {
        let code = sweep_code(line);
        depth += code.matches('{').count();
        depth = depth.saturating_sub(code.matches('}').count());
        if offset > open && depth == 0 {
            assert!(
                lines[offset].eq("}"),
                "the swept module must close at column zero"
            );
            return offset;
        }
    }
    panic!("unbalanced module opened at line {}", open + 1);
}

/// B3 helper: `stage_settled_aggregates` definition and call
/// sites over production chunks of the caller-registry split
/// closure. The definition check fails closed against a reader
/// that silently drops the defining file (zero calls would
/// otherwise pass without checking anything).
fn registry_staging_sites(
    chunks: &[crate::test_support::split_sources::Chunk],
) -> (Vec<String>, Vec<String>) {
    let mut defs = Vec::new();
    let mut calls = Vec::new();
    for chunk in chunks {
        for (index, line) in chunk.text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if !code.contains("stage_settled_aggregates(") {
                continue;
            }
            let site = format!("{}:{}", chunk.file, index + 1);
            if crate::test_support::fn_prefix::fn_def_name(code)
                .is_some_and(|name| name == "stage_settled_aggregates")
            {
                defs.push(site);
            } else {
                calls.push(format!("{site}: {}", code.trim()));
            }
        }
    }
    (defs, calls)
}

/// Production items past the test-module opener at `tests_open`: a
/// `fn` definition at column zero, or a module not gated
/// `#[cfg(test)]` within 5 lines above (the A5/B2 shape). Empty
/// when the tail is tests only; callers panic on the first
/// violation exactly as the inline loop did.
fn tail_violations(lines: &[&str], tests_open: usize, what: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (offset, line) in lines.iter().enumerate().skip(tests_open) {
        if crate::test_support::fn_prefix::fn_def_name_col0(line).is_some() {
            out.push(format!("a production function follows {what}: {line}"));
        }
        if crate::test_support::fn_prefix::mod_def_name_col0(line).is_some() {
            let gated = (offset.saturating_sub(5)..offset)
                .any(|above| lines[above].trim() == "#[cfg(test)]");
            if !gated {
                out.push(format!("the tail module is test-gated: {line}"));
            }
        }
    }
    out
}

/// Restored B3 tail clauses (the a523a943a conversion kept the
/// staging checks but dropped these): the registry root keeps its
/// test-module declaration, and no top-level item follows it. The
/// production-chunks check cannot see past the marker, so B3 scans
/// the raw root chunk through this helper. Gated or not, a col0
/// `fn`/`mod` after the declaration reports, exactly as before.
fn registry_tail_violations(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let open = lines.iter().position(|line| {
        line.trim() == "pub(crate) mod tests {" || line.trim() == "pub(crate) mod tests;"
    });
    let Some(decl) = open else {
        out.push("the registry test module declaration is missing".to_string());
        return out;
    };
    for line in lines.iter().skip(decl + 1) {
        if crate::test_support::fn_prefix::fn_def_name_col0(line).is_some()
            || crate::test_support::fn_prefix::mod_def_name_col0(line).is_some()
        {
            out.push(format!(
                "no top-level item follows the registry test module: {line}"
            ));
        }
    }
    out
}

/// Killing fixture for B3: a staging call planted in a split
/// child must be found. The old root-only read never scanned
/// children, so it passed whatever they contained.
#[test]
fn registry_staging_funnel_catches_a_planted_child_call() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let root = dir.path().join("src/discovery/caller_registry.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    let root_text =
        "pub(crate) fn stage_settled_aggregates(&mut self) -> bool {\n    true\n}\nmod planted;\n";
    std::fs::write(&root, root_text).expect("root writes");
    let child = dir.path().join("src/discovery/caller_registry/planted.rs");
    std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
    std::fs::write(
            &child,
            "//! split-from: src/discovery/caller_registry.rs\nfn publish(&mut self) {\n    self.stage_settled_aggregates();\n}\n",
        )
        .expect("child writes");
    let chunks = crate::test_support::split_sources::production_chunks_at(
        dir.path(),
        "src/discovery/caller_registry.rs",
    )
    .expect("fixture graph validates");
    let (defs, calls) = registry_staging_sites(&chunks);
    assert_eq!(defs.len(), 1, "one staging definition: {defs:?}");
    assert_eq!(calls.len(), 1, "the planted child call is found: {calls:?}");
    assert!(calls[0].contains("planted.rs"), "call site: {calls:?}");
    // The old defect, demonstrated: the root file alone holds no
    // call, so a root-only read passes while the closure flags it.
    let root_calls: Vec<&str> = root_text
        .lines()
        .filter(|line| {
            line.contains("stage_settled_aggregates(")
                && !line.contains("fn stage_settled_aggregates")
        })
        .collect();
    assert!(
        root_calls.is_empty(),
        "root-only read must miss the planted child call"
    );
}

/// MECHANICAL (the fix4 terminal-path sweep): settled
/// aggregates reach the event stream through exactly one
/// funnel — every terminal tail calls the one shared finish
/// function, staging reaches the registry only through it,
/// and no production code follows the test modules. The
/// production scan covers the code before the first test
/// module in each file; this test's own body sits inside the
/// test module, so its literals never self-match.
#[test]
fn every_terminal_path_funnels_through_the_shared_finish_function() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/inventory/mod.rs"),
    )
    .expect("read inventory root source");
    let lines: Vec<&str> = source.lines().collect();
    let tests_open = (0..lines.len())
        .find(|index| crate::test_support::fn_prefix::tests_opener_at(&lines, *index))
        .expect("the test module opens");
    let production_text = crate::test_support::split_sources::production("src/inventory/mod.rs");
    let production_lines: Vec<&str> = production_text.lines().collect();
    let production: &[&str] = &production_lines;
    // A1: exactly two shared-finish call sites in production:
    // the dispatcher leg and the failed-startup guard.
    let settle: Vec<usize> = production
        .iter()
        .enumerate()
        .filter(|(_, line)| sweep_code(line).contains("disclose_settled_aggregates_for_final("))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(settle.len(), 2, "two shared-finish call sites: {settle:?}");
    let mut enclosing: Vec<String> = settle
        .iter()
        .map(|site| sweep_enclosing_fn(production, *site))
        .collect();
    enclosing.sort();
    assert_eq!(
        enclosing,
        vec![
            "commit_settled_aggregate_disclosure",
            "finish_failed_startup_guarded",
        ],
        "the dispatcher leg and the failed-startup guard own the calls"
    );
    // A2: exactly two dispatcher call sites: the classic and
    // dashboard final tails.
    let tails: Vec<usize> = production
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            let code = sweep_code(line);
            code.contains("commit_terminal_disclosures_for_final(")
                && !code.contains("fn commit_terminal_disclosures_for_final")
        })
        .map(|(index, _)| index)
        .collect();
    assert_eq!(tails.len(), 2, "two dispatcher call sites: {tails:?}");
    let mut tail_fns: Vec<String> = tails
        .iter()
        .map(|site| sweep_enclosing_fn(production, *site))
        .collect();
    tail_fns.sort();
    assert_eq!(
        tail_fns,
        vec!["run_dashboard", "run_with_terminal_budget"],
        "the classic and dashboard tails own the dispatcher calls"
    );
    // A3: the dispatcher settle leg sits at body top level,
    // outside the stopped gate an indent deeper would nest it in.
    let legs: Vec<usize> = production
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == "        self.commit_settled_aggregate_disclosure();")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(legs.len(), 1, "one top-level settle leg: {legs:?}");
    // A4: the failed-startup guard settles before its terminal
    // commit, so the failure report carries the disclosure.
    let guard = production
        .iter()
        .position(|line| line.contains("fn finish_failed_startup_guarded"))
        .expect("the failed-startup guard");
    let settled = settle
        .iter()
        .find(|site| **site > guard)
        .expect("the guard settles");
    let committed = production[guard..]
        .iter()
        .position(|line| sweep_code(line).contains("commit_batch("))
        .map(|offset| guard + offset)
        .expect("the guard commits");
    assert!(settled < &committed, "the guard settles before it commits");
    // A5: past the test module only test modules follow — no
    // production tail can hide another terminal path.
    let tail = tail_violations(&lines, tests_open, "the test module");
    if let Some(first) = tail.first() {
        panic!("{first}");
    }
    // B1: staging reaches the registry only through the shared
    // finish function: its body holds the one production call,
    // and the definition is the only other production mention
    // (no Finish arm stages anything).
    let coord = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/discovery/inventory_coordinator.rs"),
    )
    .expect("read coordinator source");
    let coord_lines: Vec<&str> = coord.lines().collect();
    let coord_tests = (0..coord_lines.len())
        .find(|index| crate::test_support::fn_prefix::tests_opener_at(&coord_lines, *index))
        .expect("the coordinator test module opens");
    let coord_production_text =
        crate::test_support::split_sources::production("src/discovery/inventory_coordinator.rs");
    let coord_production_lines: Vec<&str> = coord_production_text.lines().collect();
    let coord_production: &[&str] = &coord_production_lines;
    let staged: Vec<usize> = coord_production
        .iter()
        .enumerate()
        .filter(|(_, line)| sweep_code(line).contains("stage_settled_aggregates("))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(staged.len(), 1, "one production staging call: {staged:?}");
    assert_eq!(
        sweep_enclosing_fn(coord_production, staged[0]),
        "disclose_settled_aggregates_for_final",
        "staging lives inside the shared finish function"
    );
    let mentions: Vec<usize> = coord_production
        .iter()
        .enumerate()
        .filter(|(_, line)| sweep_code(line).contains("disclose_settled_aggregates_for_final("))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(mentions.len(), 1, "one production mention: {mentions:?}");
    assert!(
        coord_production[mentions[0]].contains("fn "),
        "the one mention is the definition"
    );
    // B2: the coordinator tail past its test module is tests only.
    let coord_tail = tail_violations(&coord_lines, coord_tests, "the coordinator tests");
    if let Some(first) = coord_tail.first() {
        panic!("{first}");
    }
    // B3: staging reaches the registry only through the one
    // definition. The 654-line root holds declarations only, so
    // the check scans the whole split closure's production
    // chunks (test-gated children excluded by the reader).
    let chunks =
        crate::test_support::split_sources::production_chunks("src/discovery/caller_registry.rs");
    let (defs, calls) = registry_staging_sites(&chunks);
    assert_eq!(defs.len(), 1, "one staging definition: {defs:?}");
    assert!(
        calls.is_empty(),
        "production staging calls outside the definition: {calls:?}"
    );
    // B3-tail: the restored clauses. The chunks above truncate at
    // the test-module marker, so the declaration check and the
    // nothing-follows check scan the raw root chunk instead.
    let registry_root =
        crate::test_support::split_sources::read_chunks("src/discovery/caller_registry.rs")
            .into_iter()
            .find(|chunk| chunk.file == "src/discovery/caller_registry.rs")
            .expect("registry root chunk")
            .text;
    let registry_lines: Vec<&str> = registry_root.lines().collect();
    let registry_tail = registry_tail_violations(&registry_lines);
    if let Some(first) = registry_tail.first() {
        panic!("{first}");
    }
    // B4: every staging call in the semantics file sits inside
    // a test-gated module range.
    let semantics = crate::test_support::split_sources::read(
        "src/discovery/inventory_coordinator/semantics.rs",
    );
    let semantics_lines: Vec<&str> = semantics.lines().collect();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (offset, line) in semantics_lines.iter().enumerate() {
        if crate::test_support::fn_prefix::mod_def_name_col0(line).is_some() && line.ends_with('{')
        {
            let gated = (offset.saturating_sub(3)..offset)
                .any(|above| semantics_lines[above].trim() == "#[cfg(test)]");
            if gated {
                ranges.push((offset, sweep_mod_close(&semantics_lines, offset)));
            }
        }
    }
    assert!(!ranges.is_empty(), "the semantics test ranges exist");
    for (offset, line) in semantics_lines.iter().enumerate() {
        if sweep_code(line).contains("stage_settled_aggregates(")
            && !line.contains("fn stage_settled_aggregates")
        {
            assert!(
                ranges
                    .iter()
                    .any(|(open, close)| *open < offset && offset < *close),
                "a production staging call in semantics at line {}",
                offset + 1
            );
        }
    }
}

/// Killing fixture for the tail tripwires (F2-7..F2-10): a
/// production function and an ungated module past the opener both
/// report; blind finders report neither.
#[test]
fn tail_violations_catches_planted_production_tail() {
    let text = "#[cfg(test)]\nmod tests {\n}\nfn late_production() {}\n// pad\n// pad\n// pad\n// pad\n// pad\n// pad\nmod late_ungated {\n}\n";
    let lines: Vec<&str> = text.lines().collect();
    let opener = (0..lines.len())
        .find(|index| crate::test_support::fn_prefix::tests_opener_at(&lines, *index))
        .expect("the planted opener");
    let violations = tail_violations(&lines, opener, "the test module");
    assert_eq!(violations.len(), 2, "both planted tails report");
}

/// Killing fixture for the restored B3 tail clauses: a production
/// `fn` past the tests declaration reports (the truncated reader
/// passed it before the restore).
#[test]
fn registry_tail_rejects_a_production_fn_after_the_tests_declaration() {
    let text = "pub(crate) mod other {}\npub(crate) mod tests;\nfn production_after_tests() {}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert_eq!(tail.len(), 1, "the planted fn reports: {tail:?}");
    assert!(
        tail[0].contains("production_after_tests"),
        "violation names the line: {tail:?}"
    );
}

/// Killing fixture for the restored B3 tail clauses, second
/// top-level form: a `mod` past the declaration reports too.
#[test]
fn registry_tail_rejects_a_top_level_mod_after_the_tests_declaration() {
    let text = "pub(crate) mod tests;\nmod late_ungated {\n}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert_eq!(tail.len(), 1, "the planted mod reports: {tail:?}");
}

/// Killing fixture for the restored declaration clause: without
/// the tests declaration the helper reports instead of passing.
#[test]
fn registry_tail_requires_the_tests_declaration() {
    let text = "fn only_production() {}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert_eq!(tail.len(), 1, "the missing declaration reports: {tail:?}");
    assert!(
        tail[0].contains("declaration is missing"),
        "violation names the clause: {tail:?}"
    );
}

/// Positive control for the restored clauses: indented test
/// bodies and comments past the declaration stay silent, so the
/// helper cannot pass by reporting everything.
#[test]
fn registry_tail_accepts_a_clean_test_tail() {
    let text = "pub(crate) mod tests {\n    fn clean() {}\n    // trailing comment\n}\n";
    let lines: Vec<&str> = text.lines().collect();
    let tail = registry_tail_violations(&lines);
    assert!(tail.is_empty(), "a clean tail stays silent: {tail:?}");
}

#[test]
fn failed_startup_commit_failure_stages_named_gap() {
    // The failed-startup commit failure stages its named gap while
    // the guarded final still renders the prior view (never abort).
    let mut coordinator = coordinator();
    coordinator.note_scope_gap("baseline gap".into(), "x".into());
    coordinator.commit_batch(false).unwrap();
    let prior = Presentation::capture(&coordinator, "system", 1, 2, 1);
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the posed publication pends"
    );
    let dir = private_tempdir();
    let report_path = dir.path().join("report.json");
    let events_path = dir.path().join("events.jsonl");
    let writer = EventWriter::anonymous_test_sink(std::fs::File::create(&events_path).unwrap());
    let mut stream = EventLogState::new(Some(writer));
    let mut stdout: Vec<u8> = Vec::new();
    let error = anyhow::anyhow!("scripted native failure");
    let finalized = std::cell::Cell::new(false);
    finish_failed_startup_guarded(
        coordinator.publication_pending(),
        Some(&prior),
        &mut coordinator,
        "system",
        1,
        Some(crate::output::atomic_file_test_fixture(&report_path)),
        &mut stream,
        None,
        true,
        &mut crate::inventory_output::WriterStdout(&mut stdout),
        &error,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        None,
    );
    assert!(finalized.get(), "outputs were attempted");
    let failures: Vec<(String, String)> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "failed startup terminal commit failed")
        .collect();
    assert_eq!(
        failures,
        vec![(
            "failed startup terminal commit failed".to_string(),
            "an unfinished Joint publication must resume its original frame".to_string()
        )],
        "the failed startup commit stages its named gap"
    );
}

#[test]
fn abandon_unfinished_joint_publication_without_pending_work_is_a_quiet_noop() {
    // Healthy twin: with no unfinished publication the abandon is
    // a quiet no-op (no gap, nothing cleared), and the later plain
    // commit succeeds.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    assert!(
        lane.take_joint_frame_for_abandon().is_none(),
        "a substituted lane holds no frame to abandon"
    );
    assert!(
        !coordinator.publication_pending(),
        "the bare coordinator pends nothing"
    );
    coordinator.abandon_unfinished_joint_publication(&mut lane, None, "test noop".to_string());
    assert!(
        !coordinator.publication_pending(),
        "the no-op clears nothing"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .all(|(subject, _)| subject != "unfinished joint publication abandoned"),
        "the no-op stages no abandon gap"
    );
    coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds");
}

#[test]
fn hold_joint_lane_for_exit_abandons_a_pending_publication_before_its_abandon_commit() {
    // The exit hold abandons the coordinator's unfinished Joint
    // publication before its abandon commit: the prepared physical
    // work publishes, the abandon stages its named gap, and the
    // later plain commit succeeds instead of refusing past the wedge.
    let mut coordinator = coordinator();
    coordinator.pose_pending_joint_publication_for_test();
    assert!(
        coordinator.publication_pending(),
        "the pose stands in for the wedge"
    );
    let lane = joint_lane(WindDownIo::completing(), false);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test wedge",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.publication_pending(),
        "the hold abandons the unfinished publication"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .any(|(subject, _)| subject == "unfinished joint publication abandoned"),
        "the abandon stages its named gap"
    );
    coordinator
        .commit_batch(false)
        .expect("a later plain commit succeeds past the abandoned publication");
}

#[test]
fn hold_joint_lane_for_exit_drains_a_pending_staged_disposal() {
    // The exit hold settles a pending staged disposal before its
    // terminal commits: the drain disposes the staged heads, the
    // void's history loss discloses exactly like a machine
    // completion, no abandon gap stages, no instance is lost, and
    // the departed fold proceeds past the hold (no permanent
    // deferral). Gap strings are pinned by literal, like the
    // fold-deferral twin.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    assert!(
        coordinator.registry().staged_disposal_pending(),
        "premise: the pose leaves a disposal pending"
    );
    let lane = joint_lane(WindDownIo::completing(), false);
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test exit",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "the hold drains the pending disposal"
    );
    let mut gaps = coordinator.registry().staged_scope_gaps_for_test();
    gaps.extend(
        coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| (gap.subject.clone(), gap.reason.clone())),
    );
    assert_eq!(
        gaps.iter()
            .filter(
                |(subject, reason)| subject == "Joint key operations unavailable; retained S1"
                    && reason == "joint_void_ingest_break_loss_history_loss"
            )
            .count(),
        1,
        "the drained void discloses its history loss exactly once: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|(subject, _)| subject != "staged disposal abandoned for exit"),
        "a drained disposal stages no abandon gap: {gaps:?}"
    );
    assert!(
        gaps.iter()
            .all(|(subject, _)| subject != "staged disposal instance retired mid-disposal"),
        "no instance is lost across the exit drain: {gaps:?}"
    );
    assert!(
        coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the settled disposal"
    );
}

#[test]
fn complete_final_joint_lane_settles_a_pending_staged_disposal() {
    // Defense in depth beside the hold twin above: the wound-down
    // release settles a pending staged disposal before releasing
    // the lane shell. Unreachable through the machine, which
    // publishes only past a drained disposal; the settle is a
    // no-op then. The posed disposal proves the release drains
    // rather than orphaning it.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    assert!(
        coordinator.registry().staged_disposal_pending(),
        "premise: the pose leaves a disposal pending"
    );
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the handoff releases the lane shell"
    );
    assert!(
        !driver.coordinator.registry().staged_disposal_pending(),
        "the release drains the pending disposal"
    );
    assert!(
        driver
            .coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the settled disposal"
    );
}

#[test]
fn exit_disposal_settle_abandons_past_its_poll_bound() {
    // The exit settle abandons what its poll bound cannot drain:
    // with zero polls the posed disposal abandons at once. The
    // void's history loss still discloses exactly once (the
    // machine never completed) beside the named abandon gap, and
    // the departed fold proceeds past the abandon.
    let mut coordinator = coordinator();
    let id = coordinator.pose_staged_disposal_for_test();
    coordinator.settle_staged_disposal_for_exit(0);
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "the zero-bound settle abandons the disposal"
    );
    let gaps = coordinator.registry().staged_scope_gaps_for_test();
    assert_eq!(
        gaps.iter()
            .filter(
                |(subject, reason)| subject == "Joint key operations unavailable; retained S1"
                    && reason == "joint_void_ingest_break_loss_history_loss"
            )
            .count(),
        1,
        "the abandoned void still discloses its history loss once: {gaps:?}"
    );
    assert_eq!(
            gaps.iter()
                .filter(|(subject, reason)| subject == "staged disposal abandoned for exit"
                    && reason
                        == "the exit hold stopped a void disposal before it disposed every staged call; the remaining calls' preserved completions are lost")
                .count(),
            1,
            "the abandon stages its named gap exactly once: {gaps:?}"
        );
    assert!(
        coordinator
            .registry_mut()
            .take_instance_for_fold(id)
            .is_some(),
        "the departed fold proceeds past the abandoned disposal"
    );
}

#[test]
fn exit_disposal_settle_without_disposal_is_quiet() {
    // The exit settle without a disposal stages nothing: no
    // history-loss gap for a void that never happened.
    let mut coordinator = coordinator();
    assert!(!coordinator.registry().staged_disposal_pending());
    coordinator.settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
    assert!(
        !coordinator.registry().staged_disposal_pending(),
        "no disposal appears from the settle"
    );
    assert!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .is_empty(),
        "a quiet settle stages no gap"
    );
}

#[test]
fn scripted_decoder_total_answers_without_a_live_drain() {
    // The posed retained-decoder total stands in for a live
    // drain's terminal total, so the release snapshot and tail
    // fallback run unprivileged.
    let mut lane = joint_lane(WindDownIo::completing(), false);
    assert_eq!(
        lane.joint_decoder_malformed(),
        None,
        "an unposed substituted lane reads unknown"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    assert_eq!(
        lane.joint_decoder_malformed(),
        Some(0),
        "the posed healthy zero answers"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(3));
    assert_eq!(
        lane.joint_decoder_malformed(),
        Some(3),
        "the posed positive answers exactly"
    );
    lane.set_scripted_decoder_malformed_for_test(None);
    assert_eq!(
        lane.joint_decoder_malformed(),
        None,
        "posing no drain reads unknown again"
    );
}

#[test]
fn complete_final_joint_lane_retains_the_decoder_total_for_the_tail() {
    // The healthy wound-down path hands the live session away
    // before the verbose tails print: the release snapshots the
    // posed healthy zero while the drain still reads, so the
    // tails prove zero instead of unknown.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(0));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the handoff releases the lane shell"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(0),
        "the release retains the posed healthy zero"
    );
}

#[test]
fn complete_final_joint_lane_refused_take_keeps_the_old_decoder_total() {
    // A refused take stores nothing: the coordinator keeps its
    // older snapshot while the posed readable total waits on
    // the held lane, and the retry stores the new total only
    // after the transfer hands the session away (codex fix3
    // residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let mut lane = joint_lane(WindDownIo::completing(), true);
    lane.set_test_joint_frame(false);
    lane.set_scripted_decoder_malformed_for_test(Some(1));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    let held = driver
        .semantic
        .as_ref()
        .expect("the refused lane stays seated");
    assert_eq!(
        held.joint_decoder_malformed(),
        Some(1),
        "the posed total stays readable on the held lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(7),
        "the refused take keeps the older snapshot"
    );
    {
        let lane = driver
            .semantic
            .as_mut()
            .expect("the refused lane stays seated");
        let wound = lane.poll_wound_down(&mut *driver.coordinator, &mut std::io::sink());
        assert!(
            matches!(wound, Ok(true)),
            "the completing detach joins on retry"
        );
    }
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the retry hands the session off and releases the lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(1),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn complete_final_joint_lane_not_ready_take_keeps_the_old_decoder_total() {
    // A not-ready take (framed lane) stores nothing either: the
    // older snapshot stands until the frame clears and the
    // retry transfers (codex fix3 residual).
    let mut coordinator = coordinator();
    coordinator.note_joint_decoder_malformed(Some(7));
    let mut lane = joint_lane(WindDownIo::completing(), true);
    assert!(
        matches!(
            lane.poll_wound_down(&mut coordinator, &mut std::io::sink()),
            Ok(true)
        ),
        "the completing detach joins"
    );
    lane.set_scripted_decoder_malformed_for_test(Some(2));
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(lane);
    driver.complete_final_joint_lane();
    let held = driver
        .semantic
        .as_ref()
        .expect("the framed lane stays seated");
    assert!(
        held.has_joint_frame(),
        "the take leaves the framed lane finishable"
    );
    assert_eq!(
        held.joint_decoder_malformed(),
        Some(2),
        "the posed total stays readable on the held lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(7),
        "the not-ready take keeps the older snapshot"
    );
    driver
        .semantic
        .as_mut()
        .expect("the framed lane stays seated")
        .set_test_joint_frame(false);
    driver.complete_final_joint_lane();
    assert!(
        driver.semantic.is_none(),
        "the retry hands the session off and releases the lane"
    );
    assert_eq!(
        driver.coordinator.joint_decoder_diagnosis(),
        Some(2),
        "the retry stores the new total only after transfer"
    );
}

#[test]
fn hold_joint_lane_for_exit_retains_the_decoder_total_for_the_tail() {
    // Every abandon/disposition path funnels through the exit
    // hold, which consumes the lane: the hold snapshots the
    // posed positive at entry, before the live drain is gone.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_decoder_malformed_for_test(Some(3));
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let _ = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test hold",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(3),
        "the hold retains the posed positive exactly"
    );
}

/// Scripted stash counters for the interrupted-Finish hold tests:
/// split insert/mismatch reads plus the terminal tuple read, with
/// failure poses. All other lane I/O uses quiet defaults (the
/// hold under test runs no ticks, drains, or terminal cleanup).
#[derive(Default)]
struct HoldStashStub {
    insert: std::collections::VecDeque<u64>,
    insert_fail: std::collections::VecDeque<bool>,
    mismatch: std::collections::VecDeque<u64>,
    mismatch_fail: std::collections::VecDeque<bool>,
    tuple: std::collections::VecDeque<(u64, u64)>,
    tuple_fail: std::collections::VecDeque<bool>,
}

impl crate::inventory_semantics::LaneTestIo for HoldStashStub {
    fn length_stash_insert_loss(&mut self) -> Option<u64> {
        self.insert.pop_front()
    }

    fn length_stash_insert_loss_fails(&mut self) -> bool {
        self.insert_fail.pop_front().unwrap_or(false)
    }

    fn length_stash_mismatch_loss(&mut self) -> Option<u64> {
        self.mismatch.pop_front()
    }

    fn length_stash_mismatch_loss_fails(&mut self) -> bool {
        self.mismatch_fail.pop_front().unwrap_or(false)
    }

    fn length_stash_loss(&mut self) -> Option<(u64, u64)> {
        self.tuple.pop_front()
    }

    fn length_stash_loss_fails(&mut self) -> bool {
        self.tuple_fail.pop_front().unwrap_or(false)
    }

    fn validate_current(
        &mut self,
        _receipt: &crate::semantic_capture::CurrentPartitionReceipt,
        _report: &mut crate::semantic_capture::TickReport,
    ) -> Result<(), crate::semantic_capture::CurrentReceiptRefusal> {
        Ok(())
    }

    fn tick(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> Result<
        crate::inventory_semantics::SemanticBatch,
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok(crate::inventory_semantics::SemanticBatch::scripted(
            domain,
            Vec::new(),
            0,
        ))
    }

    fn refresh(
        &mut self,
        pin: std::sync::Arc<crate::process::PidPin>,
        _slot: u32,
    ) -> Result<
        (
            Vec<p11scope_ebpf_common::ImageIdentity>,
            std::sync::Arc<crate::process::PidPin>,
        ),
        crate::inventory_semantics::SemanticRefusal,
    > {
        Ok((Vec::new(), pin))
    }

    fn has_pending_evidence(&self) -> bool {
        false
    }

    fn finish(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
    ) -> crate::inventory_semantics::SemanticBatch {
        crate::inventory_semantics::SemanticBatch::scripted(domain, Vec::new(), 0)
    }

    fn quiescent(&mut self) -> bool {
        true
    }

    fn positions(&mut self) -> Option<[(usize, usize); 2]> {
        Some([(0, 0), (0, 0)])
    }

    fn drain_events_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }

    fn drain_discovery_to(
        &mut self,
        _stop: usize,
        _quantum: usize,
    ) -> crate::inventory_semantics::LaneDrainOutcome {
        crate::inventory_semantics::LaneDrainOutcome::default()
    }
}

#[test]
fn hold_joint_lane_for_exit_keeps_the_insert_delta_after_interrupted_finish() {
    // An interrupted Finish: the machine polled the insert counter
    // (baseline advanced, delta undisclosed) and yielded before the
    // mismatch read; the terminal hold's tuple read sees unchanged
    // totals. The held summary must carry the insert delta, not drop
    // it, and one named gap must cover both counters.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.install_test_io(Box::new(HoldStashStub {
        insert: std::collections::VecDeque::from([3]),
        tuple: std::collections::VecDeque::from([(3, 1)]),
        ..Default::default()
    }));
    assert_eq!(
        lane.poll_length_stash_insert_loss(),
        Some(3),
        "the interrupted insert poll reads the rise"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let (_, summary) = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test hold",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        (
            summary.length_insert_failures,
            summary.length_stash_mismatches
        ),
        (3, 1),
        "the held summary keeps the undisclosed insert delta"
    );
    let staged: Vec<_> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "key sizes lost some lengths")
        .collect();
    let published = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "key sizes lost some lengths")
        .count();
    assert_eq!(
        staged.len() + published,
        1,
        "one named gap covers both counters"
    );
}

#[test]
fn hold_joint_lane_for_exit_recovers_after_failed_mismatch_read() {
    // A failed mismatch read latches unknown; the terminal hold's
    // tuple read recovers the mismatch counter while the insert
    // delta is still undisclosed. The held summary must carry both
    // counters, with one named gap plus one unknown gap.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.install_test_io(Box::new(HoldStashStub {
        insert: std::collections::VecDeque::from([3]),
        mismatch_fail: std::collections::VecDeque::from([true]),
        tuple: std::collections::VecDeque::from([(3, 1)]),
        ..Default::default()
    }));
    assert_eq!(
        lane.poll_length_stash_insert_loss(),
        Some(3),
        "the interrupted insert poll reads the rise"
    );
    assert_eq!(
        lane.poll_length_stash_mismatch_loss(),
        None,
        "the posed mismatch read fails"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let (_, summary) = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test hold",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        (
            summary.length_insert_failures,
            summary.length_stash_mismatches
        ),
        (3, 1),
        "the held summary keeps the insert delta across the failure"
    );
    let staged = coordinator.registry().staged_scope_gaps_for_test();
    let named_staged = staged
        .iter()
        .filter(|(subject, _)| subject == "key sizes lost some lengths")
        .count();
    let unknown_staged = staged
        .iter()
        .filter(|(subject, _)| subject == "key sizes loss unknown")
        .count();
    let named_published = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "key sizes lost some lengths")
        .count();
    let unknown_published = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "key sizes loss unknown")
        .count();
    assert_eq!(
        (
            named_staged + named_published,
            unknown_staged + unknown_published
        ),
        (1, 1),
        "one named gap plus one unknown gap"
    );
}

#[test]
fn dropped_winding_lane_retains_the_decoder_total_for_the_tail() {
    // A promotion lane still winding down at driver drop is held
    // for exit with its live drain intact but unreachable: the
    // drop snapshots the posed total first, ahead of the tails.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_decoder_malformed_for_test(Some(5));
        driver.retiring = Some(RetiringDomain::winding(lane, true));
    }
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(5),
        "the drop retains the winding lane's posed total"
    );
}

#[test]
fn resolve_joint_decoder_malformed_prefers_live_then_retained() {
    // The tails read the seated lane's live drain while it
    // answers, else the last release snapshot, else unknown.
    let mut coordinator = coordinator();
    let mut live = joint_lane(WindDownIo::completing(), false);
    live.set_scripted_decoder_malformed_for_test(Some(7));
    coordinator.note_joint_decoder_malformed(Some(3));
    assert_eq!(
        resolve_joint_decoder_malformed(Some(&live), &coordinator),
        Some(7),
        "the live drain wins over a retained snapshot"
    );
    let quiet = joint_lane(WindDownIo::completing(), false);
    assert_eq!(
        resolve_joint_decoder_malformed(Some(&quiet), &coordinator),
        Some(3),
        "a drain-less seated lane falls back to the snapshot"
    );
    assert_eq!(
        resolve_joint_decoder_malformed(None, &coordinator),
        Some(3),
        "a released lane falls back to the snapshot"
    );
    coordinator.note_joint_decoder_malformed(None);
    assert_eq!(
        resolve_joint_decoder_malformed(None, &coordinator),
        None,
        "no lane and no snapshot reads unknown"
    );
}

#[test]
fn joint_poll_commit_legacy_lane_keeps_sync_commit() {
    // Lock-in: a legacy lane's poll_commit is today's sync commit
    // plus Published, with no Joint flag, begin or poll.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.semantic = Some(wind_down_lane(WindDownIo::completing()));
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a legacy commit publishes at once"
    );
    assert_eq!(driver.commit_calls, 1, "one sync commit runs");
    assert!(
        !driver.joint_commit_pending,
        "a legacy commit pends nothing"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        0,
        "a legacy commit never begins"
    );
    assert_eq!(driver.joint_commit_polls, 0, "a legacy commit never polls");
}

#[test]
fn classic_driver_forwards_acquisition_handle_to_coordinator_commit() {
    // The production driver hands the loop's acquisition handle
    // to the coordinator commit entry unchanged: `Some` forwards
    // its domain, `None` stays explicitly handle-less.
    use crate::discovery::engine::inventory::image_guard::ScriptedAcquisition;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let mut acquisition = ScriptedAcquisition::new(domain);
    let _ = take_last_commit_acquisition_for_test();
    let outcome = driver.poll_commit_with_acquisition(true, Some(&mut acquisition));
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the handled poll publishes"
    );
    assert_eq!(
        take_last_commit_acquisition_for_test(),
        Some(Some(domain)),
        "the coordinator commit saw the forwarded handle"
    );
    let outcome = driver.poll_commit_with_acquisition(false, None);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the handle-less poll publishes"
    );
    assert_eq!(
        take_last_commit_acquisition_for_test(),
        Some(None),
        "the coordinator commit saw no handle"
    );
}

#[test]
fn joint_poll_commit_pending_repolls_without_rebeginning() {
    // Begin-once lock-in (the E1 rewrites kept the fail-the-call
    // parts superseded but must keep this): a commit still Pending
    // is re-polled without a new begin. Only the first call
    // carries engine_changed; every call polls.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_commit_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Published(BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        })),
    ]);
    driver.semantic = Some(lane);
    // The first call carries the engine change, begins once, and
    // polls Pending; the commit pends across the call.
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Pending)
        ),
        "a pending poll stays pending"
    );
    assert!(
        driver.joint_commit_pending,
        "a begun commit pends across hooks"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "begin runs once per publication"
    );
    assert_eq!(driver.joint_commit_polls, 1, "the first call polls once");
    // Retries pass false and resume polling without re-beginning.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Pending)
        ),
        "the resumed poll still pends"
    );
    assert!(
        driver.joint_commit_pending,
        "the commit still pends between calls"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "retries never re-begin"
    );
    assert_eq!(driver.joint_commit_polls, 2, "every call polls");
    let third = driver.poll_commit(false);
    assert!(
        matches!(
            third,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the final poll publishes"
    );
    assert!(
        !driver.joint_commit_pending,
        "a published commit pends nothing"
    );
    assert_eq!(
        driver
            .semantic
            .as_ref()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "one publication begins exactly once"
    );
    assert_eq!(driver.joint_commit_polls, 3, "all three calls polled");
    assert_eq!(driver.commit_calls, 0, "no legacy commit on the Joint path");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a healthy commit discloses no lane stop"
    );
}

#[test]
fn joint_service_runs_during_slow_scan_and_staged_retry() {
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    // A Joint lane with a freshly staged quantum: the legacy path
    // would hold hooks behind the staged gate and retry the commit
    // at the 1 s staleness deadline; the Joint path services every
    // hook instead, without waiting out the staged age.
    let ticks = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.ticks = Rc::clone(&ticks);
    let mut lane = joint_lane(io, false);
    lane.note_semantic_staged();
    driver.semantic = Some(lane);
    driver.semantic_staged = true;
    // Thirty hooks is about 300 ms at the 10 ms service cadence:
    // the same hook body the loop runs while a collection blocks.
    for _ in 0..30 {
        driver.on_tick();
    }
    let lane = driver.semantic.as_ref().expect("lane stays seated");
    assert_eq!(
        lane.joint_service_calls_for_test(),
        30,
        "every hook services the Joint lane (contract: at least 20)"
    );
    assert_eq!(
        driver.commit_calls, 0,
        "no staged-commit retry on the Joint path"
    );
    assert_eq!(ticks.get(), 0, "no legacy lane tick on the Joint path");
    assert!(
        driver.semantic_staged,
        "Joint service leaves the staged flag alone"
    );
    assert!(
        lane.staged_semantic_age()
            .is_some_and(|age| age < STAGED_SEMANTIC_MAX_AGE),
        "the staged age stays under 1 s: never waited out"
    );
}

/// Identity output must never wait on a lock a detached worker may hold.
///
/// A system-collection worker wedged in session creation holds
/// `IdentityShared` across the blocking creation, and abandonment detaches
/// it without releasing the mutex. These twins hold that same lock on a
/// holder thread (modelling the detached worker, whose hold is the locked
/// region of `take_session_for_pass`), stop the run before any collection,
/// and demand that classic and dashboard output still return with the named
/// gap instead of hanging behind the held lock.
///
/// Runs a full system inventory with the identity state optionally held, on
/// an owned thread bounded by timeouts: whether the run finished before the
/// release, its exit result, and its rendered report bytes. The release is
/// the positive control (the hang is the output lock, not the fixture).
fn run_inventory_with_identity_state(
    dashboard: bool,
    hold: bool,
) -> (bool, anyhow::Result<i32>, Vec<u8>) {
    use std::os::fd::FromRawFd as _;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    let shared = Arc::new(std::sync::Mutex::new(
        crate::inspect_system::IdentityRunShared::new(
            crate::cli::IdentityBackendSelection::Auto,
            Box::new(crate::inspect_system::LiveIdentityChecks),
        ),
    ));
    let held = Arc::new(AtomicBool::new(false));
    let holder = hold.then(|| {
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = std::thread::spawn({
            let shared = Arc::clone(&shared);
            let held = Arc::clone(&held);
            move || {
                let _guard = shared.lock().unwrap();
                held.store(true, Ordering::SeqCst);
                let _ = release_rx.recv();
            }
        });
        (handle, release_tx)
    });
    if hold {
        for _ in 0..500 {
            if held.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            held.load(Ordering::SeqCst),
            "the holder takes the lock immediately"
        );
    }
    let (done_tx, done_rx) = mpsc::channel();
    let worker = std::thread::spawn({
        let shared = Arc::clone(&shared);
        move || {
            let dir = private_tempdir();
            let report = dir.path().join("report.json");
            let mut stdout = Vec::new();
            // The dashboard twin needs a terminal to take over; drain the
            // master so display writes never block the run instead.
            let mut pty_master = -1;
            let mut pty_slave = -1;
            if dashboard {
                assert_eq!(
                    unsafe {
                        libc::openpty(
                            &mut pty_master,
                            &mut pty_slave,
                            std::ptr::null_mut(),
                            std::ptr::null(),
                            std::ptr::null(),
                        )
                    },
                    0
                );
                let drain = unsafe { std::fs::File::from_raw_fd(pty_master) };
                std::thread::spawn(move || {
                    use std::io::Read as _;
                    let mut drain = drain;
                    let mut sink = [0u8; 8192];
                    loop {
                        match drain.read(&mut sink) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });
            }
            let _pty_slave =
                (pty_slave >= 0).then(|| unsafe { std::fs::File::from_raw_fd(pty_slave) });
            let io = if dashboard {
                crate::inventory_dashboard::DashboardIo {
                    output: pty_slave,
                    input: None,
                    account: None,
                    stderr_fd: 2,
                    stderr: crate::inventory_dashboard::StderrRoute::Leave,
                }
            } else {
                crate::inventory_dashboard::DashboardIo::stdio()
            };
            let result = run_with_terminal_budget(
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
                dashboard,
                None,
                None,
                None,
                None,
                CaptureMode::Scan,
                crate::attach::BackendSelection::Singles,
                None,
                false,
                &|| true,
                &|| false,
                dashboard,
                &mut WriterStdout(&mut stdout),
                &io,
                DiagnosticRequest::disabled(),
                None,
                &|| Ok(crate::attach::MultiCapableHost::for_test()),
                None,
                None,
                false,
                false,
                false,
                Some(shared),
            );
            let bytes = std::fs::read(&report).unwrap_or_default();
            let _ = done_tx.send((result, bytes));
        }
    });
    let first = done_rx.recv_timeout(std::time::Duration::from_secs(30));
    let in_time = first.is_ok();
    if let Some((holder, release_tx)) = holder {
        drop(release_tx);
        holder.join().expect("the holder joins after the release");
    }
    let outcome = first
        .ok()
        .or_else(|| {
            done_rx
                .recv_timeout(std::time::Duration::from_secs(60))
                .ok()
        })
        .expect("releasing the held state must free the run");
    worker
        .join()
        .expect("the run thread joins after the release");
    (in_time, outcome.0, outcome.1)
}

fn assert_identity_output_survives_held_identity_state(dashboard: bool) {
    let (in_time, result, bytes) = run_inventory_with_identity_state(dashboard, true);
    assert!(
        in_time,
        "output must return while the identity state is still held"
    );
    let code = result.expect("the run succeeds with gaps");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("a rendered report");
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter().any(|gap| gap["subject"]
            == crate::inspect_system::IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT
            && gap["reason"] == crate::inspect_system::identity_summary_unavailable_reason()),
        "the identity gap discloses the omitted summary: {gaps:?}"
    );
}

fn assert_identity_output_keeps_free_identity_state(dashboard: bool) {
    let (in_time, result, bytes) = run_inventory_with_identity_state(dashboard, false);
    assert!(in_time, "the healthy run finishes");
    let code = result.expect("the run succeeds");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("a rendered report");
    assert_eq!(
        document["observation"]["identity"]["backend"], "userspace",
        "the free state's summary renders"
    );
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter().all(
            |gap| gap["subject"] != crate::inspect_system::IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT
        ),
        "no spurious unavailable gap on a healthy run: {gaps:?}"
    );
}

#[test]
fn classic_output_returns_while_identity_state_is_held() {
    assert_identity_output_survives_held_identity_state(false);
}

#[test]
fn dashboard_output_returns_while_identity_state_is_held() {
    assert_identity_output_survives_held_identity_state(true);
}

#[test]
fn classic_output_keeps_free_identity_state() {
    assert_identity_output_keeps_free_identity_state(false);
}

#[test]
fn dashboard_output_keeps_free_identity_state() {
    assert_identity_output_keeps_free_identity_state(true);
}
