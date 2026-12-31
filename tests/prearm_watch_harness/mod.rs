//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: tests/prearm_watch_intervals.rs
//!
//! Pre-arm watch harness: provider lifecycle, barrier driver and discovery
//! glue. Lives outside the binary's ratchet row; included via `mod`.

use crate::support::DieWithParent as _;
use p11scope::attach::{BackendSelection, Scope};
use p11scope::cli::{CaptureArgs, Kind, ScopeArg};
use p11scope::discovery::engine::Engine;
use p11scope::discovery::hooks::HookRegistry;
use p11scope::process::{ProcessView, ProcessViewId};
use p11scope_manifest::manifest::Manifest;

#[path = "../../src/test_support/runtime_manifest.rs"]
mod runtime_manifest;
use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) fn tmpdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("prearm-613-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(crate) fn gcc(output: &Path, source: &Path, extra: &[&str], libs: &[&str]) {
    let mut cmd = Command::new("gcc");
    cmd.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
        .args(extra)
        .arg(source)
        .arg("-o")
        .arg(output)
        .args(libs);
    assert!(
        cmd.status().unwrap().success(),
        "compile {}",
        output.display()
    );
}

/// Offline attestation for a provider, walked from its running tables (the
/// same walk the `discovery::engine::tests` lifecycle fixture makes in its
/// isolated manifest helper). The observer never executes provider code.
pub(crate) fn read_manifest(provider: &Path) -> Manifest {
    runtime_manifest::legacy_manifest(provider)
        .unwrap_or_else(|error| panic!("walk {}: {error}", provider.display()))
}

pub(crate) fn write_manifest(dir: &Path, provider: &Path) -> PathBuf {
    let manifest = read_manifest(provider);
    let path = dir.join("provider.json");
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    path
}

pub(crate) fn capture_args(
    modules: Vec<PathBuf>,
    manifests: Vec<PathBuf>,
    prearm: Vec<PathBuf>,
    pid: u32,
) -> CaptureArgs {
    CaptureArgs {
        kind: Kind::Profile,
        modules,
        module_only: vec![],
        exclude_modules: vec![],
        manifests,
        prearm_modules: prearm,
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Pid(pid),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        track_short_lived: false,
        verbose: false,
        quiet: false,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    }
}

pub(crate) fn discover_pid(args: &CaptureArgs, pid: u32) -> Engine {
    let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the pid view");
    Engine::discover(args, &Scope::Pid(pid), Some(view)).expect("unprivileged pid discover")
}

pub(crate) fn discovery_json(engine: &Engine) -> serde_json::Value {
    serde_json::to_value(engine.discovery()).expect("discovery evidence serializes")
}

pub(crate) fn manifest_key(path: &Path) -> scopekit_procfs::maps::ObjectKey {
    let file = scopekit_heldfile::open_object(path).unwrap();
    let key = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    scopekit_procfs::maps::ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: key.device_major,
            minor: key.device_minor,
        },
        inode: key.inode,
    }
}

/// The R2-D1-2(b) proved set, computed independently of the engine under
/// test: the manifest's claimed names that are defined ELF exports of the
/// held provider file and proved executable in held bytes.
pub(crate) fn proved_export_offsets(provider: &Path, manifest: &Path) -> BTreeSet<u64> {
    let manifest_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(manifest).unwrap()).unwrap();
    let wanted: Vec<String> = manifest_json["surfaces"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|surface| surface["functions"].as_array().unwrap().iter())
        .filter_map(|function| function["name"].as_str().map(str::to_string))
        .collect();
    assert!(
        !wanted.is_empty(),
        "the oracle manifest claims no functions at all"
    );
    let wanted_refs: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let file = std::fs::File::open(provider).unwrap();
    let snapshot = scopekit_elf::ElfSnapshot::read(&file).unwrap();
    let exports = snapshot.exports_matching(&wanted_refs).unwrap();
    exports
        .into_iter()
        .filter(|(_, offset)| snapshot.is_executable_offset(*offset))
        .map(|(_, offset)| offset)
        .collect()
}

/// Distinct file offsets the manifest claims for the module object itself.
pub(crate) fn claimed_module_offsets(manifest: &Path) -> BTreeSet<u64> {
    let manifest_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(manifest).unwrap()).unwrap();
    let module_path = manifest_json["module_path"].as_str().unwrap();
    let module_id = manifest_json["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|object| object["path"].as_str() == Some(module_path))
        .and_then(|object| object["id"].as_u64())
        .unwrap();
    manifest_json["surfaces"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|surface| surface["functions"].as_array().unwrap().iter())
        .filter_map(|function| {
            let resolution = &function["resolution"];
            (resolution["object"].as_u64() == Some(module_id))
                .then(|| resolution["file_offset"].as_u64())
                .flatten()
        })
        .collect()
}

/// A throwaway shared object (never attested, never discovered): rename-over
/// payload for the replacement tests.
pub(crate) fn cc_so(dir: &Path, name: &str, body: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, body).unwrap();
    let so = dir.join(format!("{name}.so"));
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    so
}

pub(crate) struct Lifecycle {
    pub(crate) dir: PathBuf,
    pub(crate) driver: PathBuf,
    pub(crate) provider: PathBuf,
    pub(crate) manifest: PathBuf,
}

/// The `tests/fixtures/discovery-lifecycle.c` provider (68-entry file-backed
/// 2.40 table) plus its acknowledged loader driver and offline manifest.
pub(crate) fn build_lifecycle(name: &str) -> Lifecycle {
    let dir = tmpdir(name);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/discovery-lifecycle.c");
    let provider = dir.join("lifecycle-provider.so");
    let driver = dir.join("lifecycle-driver");
    gcc(
        &provider,
        &source,
        &["-shared", "-fPIC", "-DDISCOVERY_LIFECYCLE_PROVIDER"],
        &["-ldl"],
    );
    gcc(&driver, &source, &[], &["-ldl"]);
    let manifest = write_manifest(&dir, &provider);
    Lifecycle {
        dir,
        driver,
        provider,
        manifest,
    }
}

/// The acknowledged loader behind its pre-load barrier: `READY <pid>`,
/// `L` → `LOADED <pid> <dev> <ino> 68`, `X` → clean exit. Drop terminates.
pub(crate) struct Barrier {
    pub(crate) guard: crate::support::ChildGuard,
    pub(crate) stdout: std::process::ChildStdout,
    pid: u32,
}

impl Barrier {
    pub(crate) fn start(driver: &Path, provider: &Path) -> Self {
        let mut guard = crate::support::ChildGuard::new(
            Command::new(driver)
                .arg(provider)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .die_with_parent()
                .spawn()
                .expect("start the owned loader behind its pre-load barrier"),
        );
        let pid = guard.child.id();
        let mut barrier = Self {
            stdout: guard.child.stdout.take().unwrap(),
            guard,
            pid,
        };
        assert_eq!(barrier.read_ack(), format!("READY {pid}\n"));
        barrier
    }

    pub(crate) fn read_ack(&mut self) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ack = Vec::new();
        while !ack.ends_with(b"\n") {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero() && ack.len() < 256,
                "bounded fixture acknowledgement: {ack:?}"
            );
            assert!(crate::support::poll_fd(self.stdout.as_raw_fd(), remaining).unwrap());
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

    pub(crate) fn load(&mut self) {
        self.guard
            .child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"L")
            .unwrap();
        let ack = self.read_ack();
        assert!(
            ack.starts_with(&format!("LOADED {} ", self.pid)) && ack.ends_with(" 68\n"),
            "unexpected load acknowledgement: {ack:?}"
        );
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn shutdown(&mut self) {
        if let Some(stdin) = self.guard.child.stdin.as_mut() {
            let _ = stdin.write_all(b"X");
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match self.guard.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }
}

/// A live pid that maps nothing of ours: the never-mapped scope member.
pub(crate) fn sleep_child() -> crate::support::ChildGuard {
    crate::support::ChildGuard::new(
        Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    )
}
