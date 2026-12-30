//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Integration tests for `build_support/bpf_stage.rs`.
//!
//! Every test drives the real staging flow against temporary roots
//! (never the real `/var/tmp/p11scope-bpf-stage`): ownership refusal,
//! mode refusal, symlinked components, source symlinks, staged-content
//! tampering, concurrent writers, crash-leftover cleanup, the private
//! root override, and the remap derivation. The foreign-owner case that
//! needs a genuinely distinct UID in the runtime user namespace; the
//! live fixture reports a skip when its mapping preserves ownership.
//! A same-process identity simulation always exercises the refusal.
#[path = "../build_support/bpf_stage.rs"]
mod bpf_stage;

use bpf_stage::{STAGE_ROOT_ENV, StageError};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn fake_manifest(root: &Path) -> PathBuf {
    let files = [
        ("crates/ebpf/Cargo.toml", "[package]\nname = \"ebpf\"\n"),
        ("crates/ebpf/Cargo.lock", "# lock\n"),
        (
            "crates/ebpf/rust-toolchain.toml",
            "[toolchain]\nchannel = \"nightly-2026-05-20\"\n",
        ),
        ("crates/ebpf/src/lib.rs", "pub fn f() {}\n"),
        ("crates/ebpf/native/unit.c", "int f(void){return 0;}\n"),
        (
            "crates/ebpf-common/Cargo.toml",
            "[package]\nname = \"common\"\n",
        ),
        ("crates/ebpf-common/src/lib.rs", "pub fn g() {}\n"),
    ];
    for (relative, content) in files {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("file has a parent"))
            .expect("create fake manifest dir");
        std::fs::write(&path, content).expect("write fake manifest file");
    }
    root.to_path_buf()
}

fn stage_root(case: &str) -> (tempfile::TempDir, PathBuf) {
    let holder = tempfile::tempdir().expect("temporary stage parent");
    let root = holder.path().join(case);
    (holder, root)
}

fn staged_content(stage: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = vec![];
    let mut stack = vec![stage.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("list staged tree") {
            let entry = entry.expect("read staged entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let relative = path
                    .strip_prefix(stage)
                    .expect("staged path under stage")
                    .to_path_buf();
                found.push((relative, std::fs::read(&path).expect("read staged file")));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn publish_and_reuse_is_stable() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("reuse");
    let first = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
    let before = staged_content(first.path());
    assert!(!before.is_empty(), "staged tree must hold sources");
    let witness = first.path().join("ebpf/src/lib.rs");
    let mtime = witness
        .metadata()
        .expect("stat staged file")
        .modified()
        .expect("mtime");
    let second = bpf_stage::stage_with_root(&manifest, &root).expect("reuse stage");
    assert_eq!(
        first.path(),
        second.path(),
        "same sources reuse the same stage"
    );
    assert_eq!(
        witness
            .metadata()
            .expect("stat staged file")
            .modified()
            .expect("mtime"),
        mtime,
        "reuse must not recopy"
    );
    assert_eq!(
        staged_content(second.path()),
        before,
        "reused content is intact"
    );
}

#[test]
fn tampered_content_rebuilds() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("tamper");
    let stage = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
    let address = stage.path().to_path_buf();
    let victim = address.join("ebpf/src/lib.rs");
    drop(stage);
    std::fs::write(&victim, "tampered").expect("tamper with staged file");
    let rebuilt = bpf_stage::stage_with_root(&manifest, &root).expect("rebuild stage");
    assert_eq!(rebuilt.path(), address, "rebuild keeps the content address");
    assert_eq!(
        std::fs::read(&victim).expect("read rebuilt file"),
        b"pub fn f() {}\n",
        "rebuild restores source bytes"
    );
}

#[test]
fn source_symlinks_are_refused() {
    for (case, target) in [
        ("file-link", "src/lib.rs"),
        ("dir-link", "src"),
        ("absolute-link", "/etc/hostname"),
        ("escaping-link", "../../../outside"),
    ] {
        let manifest_holder = tempfile::tempdir().expect("manifest parent");
        let manifest = fake_manifest(manifest_holder.path());
        std::os::unix::fs::symlink(target, manifest.join("crates").join("ebpf").join(case))
            .expect("plant source symlink");
        let (_root_holder, root) = stage_root(case);
        match bpf_stage::stage_with_root(&manifest, &root) {
            Err(StageError::SourceSymlink { path }) => {
                assert!(path.ends_with(case), "refusal names {case}: {path}");
            }
            other => panic!("{case} symlink must refuse, got {other:?}"),
        }
    }
}

#[test]
fn declared_crate_root_symlink_refuses_with_or_without_a_cached_stage() {
    for name in ["ebpf", "ebpf-common"] {
        let manifest_holder = tempfile::tempdir().expect("manifest parent");
        let manifest = fake_manifest(manifest_holder.path());
        let (_warm_holder, warm_root) = stage_root("warm");
        let (_cold_holder, cold_root) = stage_root("cold");
        drop(bpf_stage::stage_with_root(&manifest, &warm_root).expect("ordinary first stage"));
        let declared = manifest.join("crates").join(name);
        let moved = declared.with_file_name("moved-source");
        std::fs::rename(&declared, &moved).expect("move the private fixture crate");
        std::os::unix::fs::symlink(&moved, &declared).expect("use a symlink as the crate root");
        for (root, label) in [(&cold_root, "cold"), (&warm_root, "warm")] {
            match bpf_stage::stage_with_root(&manifest, root) {
                Err(StageError::SourceSymlink { path }) => assert_eq!(Path::new(&path), declared),
                other => panic!("{label} {name} must refuse a symlinked root: {other:?}"),
            }
        }
    }
}

#[test]
fn staged_symlink_triggers_rebuild() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("staged-link");
    let stage = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
    let address = stage.path().to_path_buf();
    let victim = address.join("ebpf/src/lib.rs");
    drop(stage);
    std::fs::remove_file(&victim).expect("remove staged file");
    std::os::unix::fs::symlink("/etc/hostname", &victim).expect("plant staged symlink");
    let rebuilt = bpf_stage::stage_with_root(&manifest, &root).expect("rebuild stage");
    assert_eq!(rebuilt.path(), address);
    let metadata = std::fs::symlink_metadata(&victim).expect("stat rebuilt file");
    assert!(metadata.is_file(), "rebuild restores a regular file");
    assert_eq!(
        std::fs::read(&victim).expect("read rebuilt file"),
        b"pub fn f() {}\n"
    );
}

#[test]
fn group_writable_staged_file_rebuilds() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("mode-file");
    let stage = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
    let victim = stage.path().join("ebpf/src/lib.rs");
    drop(stage);
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644))
        .expect("loosen staged file");
    bpf_stage::stage_with_root(&manifest, &root).expect("rebuild stage");
    assert_eq!(
        victim.metadata().expect("stat rebuilt file").mode() & 0o777,
        0o600,
        "rebuild restores owner-only modes"
    );
}

#[test]
fn group_writable_stage_dir_rebuilds() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("mode-dir");
    let stage = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
    let address = stage.path().to_path_buf();
    drop(stage);
    std::fs::set_permissions(&address, std::fs::Permissions::from_mode(0o755))
        .expect("loosen stage dir");
    bpf_stage::stage_with_root(&manifest, &root).expect("rebuild stage");
    assert_eq!(
        address.metadata().expect("stat rebuilt dir").mode() & 0o777,
        0o700,
        "rebuild restores owner-only modes"
    );
}

#[test]
fn foreign_root_is_refused() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("foreign");
    std::fs::create_dir_all(&root).expect("pre-create root");
    // Owned by us but group/world-accessible: untrusted all the same.
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).expect("loosen root");
    match bpf_stage::stage_with_root(&manifest, &root) {
        Err(StageError::RootUntrusted { path, reason }) => {
            assert!(path.contains("foreign"), "{path}");
            assert!(reason.contains("permission bits"), "{reason}");
        }
        other => panic!("loose root must refuse, got {other:?}"),
    }
}

#[test]
fn symlinked_path_component_is_refused() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let holder = tempfile::tempdir().expect("link parent");
    let real = holder.path().join("real");
    std::fs::create_dir_all(&real).expect("create real dir");
    let link = holder.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("plant symlinked component");
    match bpf_stage::stage_with_root(&manifest, &link) {
        Err(StageError::RootUntrusted { path, reason }) => {
            assert!(path.contains("link"), "{path}");
            assert!(reason.contains("symlink"), "{reason}");
        }
        other => panic!("symlinked root must refuse, got {other:?}"),
    }
}

#[test]
fn concurrent_writers_agree() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("concurrent");
    let paths: Vec<PathBuf> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    bpf_stage::stage_with_root(&manifest, &root)
                        .expect("concurrent stage")
                        .path()
                        .to_path_buf()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("worker finished"))
            .collect()
    });
    let first = &paths[0];
    assert!(paths.iter().all(|path| path == first), "one winning copy");
    let source = std::fs::read(
        manifest
            .join("crates")
            .join("ebpf")
            .join("src")
            .join("lib.rs"),
    )
    .expect("read source");
    assert_eq!(
        std::fs::read(first.join("ebpf").join("src").join("lib.rs")).expect("read staged"),
        source,
        "staged content matches the source tree"
    );
}

#[test]
fn equal_sources_in_distinct_checkouts_share_a_leased_address() {
    let left_holder = tempfile::tempdir().expect("left source parent");
    let right_holder = tempfile::tempdir().expect("right source parent");
    let left = fake_manifest(left_holder.path());
    let right = fake_manifest(right_holder.path());
    assert_ne!(left, right);
    let source = right.join("crates/ebpf/src/lib.rs");
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o700))
        .expect("different source metadata");
    let (_root_holder, root) = stage_root("two-checkouts");
    let first = bpf_stage::stage_with_root(&left, &root).expect("first checkout");
    let second = bpf_stage::stage_with_root(&right, &root).expect("second checkout");
    assert_eq!(first.path(), second.path());
    let staged = second.path().join("ebpf/src/lib.rs");
    assert_eq!(
        std::fs::read(&staged).unwrap(),
        std::fs::read(&source).unwrap()
    );
    assert_eq!(staged.metadata().unwrap().mode() & 0o777, 0o600);
}

fn age_a_week(folder: &Path) {
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(8 * 24 * 3600);
    std::fs::File::open(folder)
        .and_then(|handle| handle.set_modified(old))
        .expect("age folder");
}

#[test]
fn aged_stage_cannot_be_pruned_until_reader_finishes() {
    let source_holder = tempfile::tempdir().expect("source parent");
    let changed_holder = tempfile::tempdir().expect("changed source parent");
    let source = fake_manifest(source_holder.path());
    let changed = fake_manifest(changed_holder.path());
    std::fs::write(
        changed.join("crates/ebpf/src/lib.rs"),
        "pub fn changed() {}\n",
    )
    .expect("different source bytes");
    let (_root_holder, root) = stage_root("lease");
    let published = bpf_stage::stage_with_root(&source, &root).expect("publish A");
    let address = published.path().to_path_buf();
    let token = root.join(format!(
        ".lock-{}",
        address.file_name().unwrap().to_string_lossy()
    ));
    let lock_inode = token.metadata().expect("A lock token").ino();
    let staged_file = address.join("ebpf/src/lib.rs");
    drop(published);
    let reader = bpf_stage::stage_with_root(&source, &root).expect("acquire A for use");
    age_a_week(&address);
    let other = bpf_stage::stage_with_root(&changed, &root).expect("publish B and prune");
    assert_ne!(other.path().join("ebpf/src/lib.rs"), staged_file);
    assert_eq!(
        std::fs::read(&staged_file).expect("the live reader still needs A"),
        b"pub fn f() {}\n"
    );
    drop(reader);
    drop(other);
    age_a_week(&address);
    bpf_stage::stage_with_root(&changed, &root).expect("prune without A reader");
    assert!(!address.exists(), "unleased old stage can now be pruned");
    assert_eq!(
        token.metadata().expect("A lock token persists").ino(),
        lock_inode
    );
}

#[test]
fn a_stage_used_today_is_not_pruned_for_its_first_use() {
    let source_holder = tempfile::tempdir().expect("source parent");
    let changed_holder = tempfile::tempdir().expect("changed source parent");
    let source = fake_manifest(source_holder.path());
    let changed = fake_manifest(changed_holder.path());
    std::fs::write(
        changed.join("crates/ebpf/src/lib.rs"),
        "pub fn changed() {}\n",
    )
    .expect("different source bytes");
    let (_root_holder, root) = stage_root("renewed");
    let address = bpf_stage::stage_with_root(&source, &root)
        .expect("publish A")
        .path()
        .to_path_buf();
    age_a_week(&address);
    drop(bpf_stage::stage_with_root(&source, &root).expect("use A today"));
    bpf_stage::stage_with_root(&changed, &root).expect("publish B and prune");
    assert!(address.exists(), "a stage used today is kept");
}

#[test]
fn crash_leftovers_are_owned_and_bounded() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("crash");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .expect("pre-create root");
    let euid = root.metadata().expect("stat root").uid();
    let stale = root.join(format!(".tmp-{euid}-424242-1"));
    std::fs::create_dir_all(&stale).expect("plant stale tmp");
    std::fs::write(stale.join("junk"), "junk").expect("fill stale tmp");
    let touched = std::process::Command::new("touch")
        .args(["-d", "2 hours ago", &stale.display().to_string()])
        .status()
        .expect("backdate stale tmp");
    assert!(touched.success(), "touch must backdate the stale tmp");
    let fresh = root.join(format!(".tmp-{euid}-{}-2", std::process::id()));
    std::fs::create_dir_all(&fresh).expect("plant fresh tmp");
    bpf_stage::stage_with_root(&manifest, &root).expect("stage with leftovers");
    assert!(!stale.exists(), "stale owned tmp is cleaned");
    assert!(fresh.is_dir(), "fresh tmp survives the age gate");
}

#[test]
fn override_root_is_respected() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let holder = tempfile::tempdir().expect("override parent");
    let custom = holder.path().join("custom-root");
    let saved = std::env::var_os(STAGE_ROOT_ENV);
    // SAFETY: this test is the only mutator of STAGE_ROOT_ENV in the process.
    unsafe { std::env::set_var(STAGE_ROOT_ENV, &custom) };
    let result = bpf_stage::stage_bpf_sources(&manifest);
    match saved {
        // SAFETY: restoring the pre-test value (see above).
        Some(value) => unsafe { std::env::set_var(STAGE_ROOT_ENV, value) },
        None => unsafe { std::env::remove_var(STAGE_ROOT_ENV) },
    }
    let stage = result.expect("stage under the override root");
    assert!(
        stage.path().starts_with(&custom),
        "override root is used: {}",
        stage.path().display()
    );
}

#[test]
fn missing_crate_is_refused() {
    let holder = tempfile::tempdir().expect("empty manifest parent");
    let (_root_holder, root) = stage_root("missing");
    match bpf_stage::stage_with_root(holder.path(), &root) {
        Err(StageError::SourceUnreadable { path, .. }) => {
            assert!(path.contains("ebpf"), "{path}");
        }
        other => panic!("missing crate must refuse, got {other:?}"),
    }
}

/// Identity probe with two modes. Without `BPF_STAGE_PROBE_ROOT` this
/// is the positive control: our own root verifies. The namespace
/// driver supplies a root only after verifying that its observed owner
/// differs from the child EUID.
#[test]
fn verified_chain_identity_modes() {
    match std::env::var_os("BPF_STAGE_PROBE_ROOT") {
        None => {
            let manifest_holder = tempfile::tempdir().expect("manifest parent");
            let manifest = fake_manifest(manifest_holder.path());
            let (_root_holder, root) = stage_root("positive");
            bpf_stage::stage_with_root(&manifest, &root).expect("own root verifies");
        }
        Some(root) => {
            let manifest_holder = tempfile::tempdir().expect("manifest parent");
            let manifest = fake_manifest(manifest_holder.path());
            match bpf_stage::stage_with_root(&manifest, Path::new(&root)) {
                Err(StageError::RootUntrusted { reason, .. }) => {
                    assert!(reason.contains("not by the current user"), "{reason}");
                }
                other => panic!("foreign-owned root must refuse, got {other:?}"),
            }
        }
    }
}

#[test]
fn userns_foreign_owner_refused() {
    let probe = std::process::Command::new("unshare")
        .args(["-Ur", "true"])
        .status();
    if !probe.map(|status| status.success()).unwrap_or(false) {
        eprintln!("SKIP userns_foreign_owner_refused: `unshare -Ur` unavailable");
        return;
    }
    let holder = tempfile::tempdir().expect("probe parent");
    let root = holder.path().join("foreign-root");
    std::fs::create_dir_all(&root).expect("create outer-owned root");
    let exe = std::env::current_exe().expect("test binary path");
    let output = std::process::Command::new("unshare")
        .args([
            "-Ur",
            "sh",
            "-c",
            r#"owner=$(stat -c %u -- "$1") && self=$(id -u) || exit 1
               [ "$owner" != "$self" ] || exit 77
               shift
               exec "$@""#,
            "bpf-stage-owner-probe",
        ])
        .arg(&root)
        .arg(&exe)
        .args(["--exact", "verified_chain_identity_modes", "--nocapture"])
        .env("BPF_STAGE_PROBE_ROOT", &root)
        .output()
        .expect("run probe under userns");
    if output.status.code() == Some(77) {
        eprintln!("SKIP userns_foreign_owner_refused: root owner maps to the child EUID");
        return;
    }
    assert!(
        output.status.success(),
        "probe must refuse a distinct foreign owner: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn remap_prefixes_cases() {
    let saved_cargo = std::env::var_os("CARGO_HOME");
    let saved_home = std::env::var_os("HOME");
    let saved_prepared = std::env::var_os("P11SCOPE_PREPARED_BPF_RUSTC");
    let result = (|| -> Result<(), String> {
        // The library queries the configured rustc, never a home guess:
        // point it at a fake rustc and every remap must follow.
        // (A fake keeps this hermetic: no real toolchain is needed.)
        let holder = tempfile::tempdir().map_err(|error| error.to_string())?;
        let fake = holder.path().join("rustc");
        std::fs::write(&fake, "#!/bin/sh\necho /probe-sysroot\n")
            .map_err(|error| error.to_string())?;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| error.to_string())?;
        // SAFETY: this test is the only mutator of these variables.
        unsafe { std::env::set_var("P11SCOPE_PREPARED_BPF_RUSTC", &fake) };
        let prefixes =
            bpf_stage::remap_prefixes(Path::new("/stage")).map_err(|error| error.to_string())?;
        assert_eq!(
            prefixes.len(),
            3,
            "stage, cargo home, sysroot: {prefixes:?}"
        );
        assert_eq!(prefixes[0].1, "/p11scope/crates");
        assert_eq!(prefixes[0].0, "/stage", "the stage path is in the flags");
        assert_eq!(prefixes[1].1, "/p11scope/cargo");
        assert_eq!(prefixes[2].1, "/p11scope/sysroot");
        assert_eq!(
            prefixes[2].0, "/probe-sysroot",
            "remap follows the configured rustc"
        );
        let sysroot = PathBuf::from(&prefixes[2].0);
        assert!(sysroot.is_absolute(), "sysroot is absolute");
        // An explicit CARGO_HOME wins over the HOME fallback.
        unsafe { std::env::set_var("CARGO_HOME", "/probe-cargo-home") };
        let overridden =
            bpf_stage::remap_prefixes(Path::new("/stage")).map_err(|error| error.to_string())?;
        assert_eq!(overridden[1].0, "/probe-cargo-home");
        // With neither variable set the remap refuses instead of leaking.
        unsafe {
            std::env::remove_var("CARGO_HOME");
            std::env::remove_var("HOME");
        }
        match bpf_stage::remap_prefixes(Path::new("/stage")) {
            Err(StageError::CargoHomeUnknown) => {}
            other => return Err(format!("missing cargo home must refuse, got {other:?}")),
        }
        Ok(())
    })();
    // SAFETY: restoring pre-test values (this test is their only mutator).
    unsafe {
        match saved_cargo {
            Some(value) => std::env::set_var("CARGO_HOME", value),
            None => std::env::remove_var("CARGO_HOME"),
        }
        match saved_home {
            Some(value) => std::env::set_var("HOME", value),
            None => std::env::remove_var("HOME"),
        }
        match saved_prepared {
            Some(value) => std::env::set_var("P11SCOPE_PREPARED_BPF_RUSTC", value),
            None => std::env::remove_var("P11SCOPE_PREPARED_BPF_RUSTC"),
        }
    }
    result.expect("remap cases hold");
}

#[test]
fn linked_input_path_depends_on_content_and_salt_not_on_the_checkout() {
    let (_root_holder, root) = stage_root("inputs");
    let checkouts = [(); 2].map(|()| tempfile::tempdir().expect("manifest parent"));
    let paths = checkouts.each_ref().map(|checkout| {
        let manifest = fake_manifest(checkout.path());
        let stage = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
        let publish = |bytes: &[u8], salt: &str| {
            let kept = bpf_stage::publish_linked_input(&stage, "unit.bc", bytes, salt)
                .expect("keep input");
            assert_eq!(std::fs::read(kept.path()).expect("read input"), bytes);
            assert!(kept.path().starts_with(&root));
            assert!(!kept.path().starts_with(checkout.path()));
            kept.path().to_path_buf()
        };
        [
            publish(b"bitcode", "linker 1"),
            publish(b"bitcode2", "linker 1"),
            publish(b"bitcode", "linker 2"),
        ]
    });
    assert_eq!(paths[0], paths[1], "two checkouts name one path");
    let [first, other_bytes, other_linker] = &paths[0];
    assert!(first != other_bytes && first != other_linker && other_bytes != other_linker);
}

#[test]
fn linked_input_is_never_taken_on_trust() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("inputs-tamper");
    let stage = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
    let publish = || bpf_stage::publish_linked_input(&stage, "unit.bc", b"bitcode", "linker");
    let path = publish().expect("keep input").path().to_path_buf();
    std::fs::write(&path, b"other").expect("tamper");
    let again = publish().expect("rewrite input");
    assert_eq!(std::fs::read(again.path()).expect("read input"), b"bitcode");
    drop(again);
    let elsewhere = manifest_holder.path().join("elsewhere");
    std::fs::write(&elsewhere, b"bitcode").expect("write target");
    std::fs::remove_file(&path).expect("remove input");
    std::os::unix::fs::symlink(&elsewhere, &path).expect("plant link");
    let again = publish().expect("replace link");
    let metadata = std::fs::symlink_metadata(again.path()).expect("stat input");
    assert!(metadata.is_file(), "a link is replaced, never followed");
    assert_eq!(std::fs::read(&elsewhere).expect("read target"), b"bitcode");
    drop(again);
    let folder = path.parent().expect("input folder");
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o750)).expect("open folder");
    assert!(matches!(publish(), Err(StageError::RootUntrusted { .. })));
}

#[test]
fn old_linked_inputs_are_pruned_and_held_ones_stay() {
    let manifest_holder = tempfile::tempdir().expect("manifest parent");
    let manifest = fake_manifest(manifest_holder.path());
    let (_root_holder, root) = stage_root("inputs-prune");
    let stage = bpf_stage::stage_with_root(&manifest, &root).expect("publish stage");
    let publish = |bytes: &[u8]| {
        bpf_stage::publish_linked_input(&stage, "unit.bc", bytes, "linker").expect("keep input")
    };
    let held = publish(b"held");
    let dropped = publish(b"dropped").path().to_path_buf();
    age_a_week(held.path().parent().expect("input folder"));
    age_a_week(dropped.parent().expect("input folder"));
    bpf_stage::stage_with_root(&manifest, &root).expect("build again");
    assert!(held.path().exists(), "a held input is never removed");
    assert!(!dropped.exists(), "an old input nobody holds is removed");
}
