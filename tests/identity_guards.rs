//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Held-descriptor hashing: a provider swapped under its pathname is not
//! the file that was pinned.

use scopekit_heldfile::UnboundedProbeBudget;
use scopekit_identity::file::probe::{KernelSelfMappingProbe, SelfMappingProbe};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::io::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

struct PinOutput {
    sha256: String,
    maps_major: u64,
    maps_minor: u64,
    ino: u64,
}

fn pin_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mapped-provider-pin.py")
}

fn parse_pin_json(stdout: &[u8]) -> PinOutput {
    let value: serde_json::Value =
        serde_json::from_slice(stdout).expect("the pin script prints one JSON object");
    PinOutput {
        sha256: value["sha256"].as_str().expect("sha256 field").to_string(),
        maps_major: value["mapping"]["dev"][0].as_u64().expect("maps major"),
        maps_minor: value["mapping"]["dev"][1].as_u64().expect("maps minor"),
        ino: value["ino"].as_u64().expect("ino field"),
    }
}

fn run_pin_script(cmd: &mut Command) -> PinOutput {
    let output = cmd.output().expect("python3 runs the pin script");
    assert!(
        output.status.success(),
        "the pin script failed: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    parse_pin_json(&output.stdout)
}

/// Pin through a pathname (the script's ordinary interface).
fn pin_path(path: &Path) -> PinOutput {
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(pin_script()).arg(path);
    run_pin_script(&mut cmd)
}

/// Pin through the held descriptor itself: the child inherits only this
/// fd (its `CLOEXEC` cleared in `pre_exec`) and the script opens it as
/// `/dev/fd/N`, so every byte hashed and every mapping anchored comes
/// from the held file, never from a pathname re-resolution.
fn pin_held_fd(held: &std::fs::File) -> PinOutput {
    let fd = held.as_raw_fd();
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(pin_script()).arg(format!("/dev/fd/{fd}"));
    unsafe {
        cmd.pre_exec(move || {
            // SAFETY: runs after `fork`, before `exec`; `fcntl` is
            // async-signal-safe; touches only our own fd.
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    run_pin_script(&mut cmd)
}

/// A held object is hashed and mapped through its descriptor, never
/// reopened by pathname: both `KernelSelfMappingProbe::kernel_maps_key` and
/// the pin script follow that rule. Fixture shape follows the
/// fanotify ancestor-swap twin: the ancestor directory is renamed away
/// and its name is symlinked at a decoy, so the pathname now spells a
/// different live file.
///
/// Negative control (executed below): the swapped pathname pins a
/// different digest, so a path reopen would report the wrong file.
#[test]
fn held_fd_pin_survives_ancestor_swap() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let ancestor = dir.path().join("real");
    let decoy = dir.path().join("evil");
    std::fs::create_dir(&ancestor).expect("ancestor creates");
    std::fs::create_dir(&decoy).expect("decoy creates");
    let path = ancestor.join("provider.so");
    let original: Vec<u8> = [&b"held-provider-original-v1\n"[..]; 64].concat();
    let swapped: Vec<u8> = [&b"swapped-provider-evil-v2\n"[..]; 200].concat();
    std::fs::write(&path, &original).expect("original writes");
    std::fs::write(decoy.join("provider.so"), &swapped).expect("decoy writes");
    let expected = std::fs::metadata(&path).expect("original stats");

    // Baseline through the production rule, before the swap. The probe
    // and the script must agree: both read the same held file.
    let baseline = pin_path(&path);
    let held = std::fs::File::open(&path).expect("held fd opens");
    let probe = KernelSelfMappingProbe;
    let mut budget = UnboundedProbeBudget;
    let key = probe
        .kernel_maps_key(&held, &mut budget)
        .expect("the probe maps the held fd");
    assert_eq!(
        (key.device.major, key.device.minor, key.inode),
        (baseline.maps_major, baseline.maps_minor, expected.ino()),
        "probe and script agree on the held file before the swap",
    );

    // The swap: rename the ancestor away, symlink its name at the decoy.
    let moved = dir.path().join("real.moved");
    std::fs::rename(&ancestor, &moved).expect("ancestor renames away");
    std::os::unix::fs::symlink(&decoy, &ancestor).expect("decoy symlinks in");
    let swapped_meta = std::fs::metadata(&path).expect("swapped pathname stats");
    assert_ne!(
        swapped_meta.ino(),
        expected.ino(),
        "the fixture really swapped the pathname onto another file",
    );

    // Held-fd facts still describe the ORIGINAL file.
    let held_pin = pin_held_fd(&held);
    assert_eq!(
        held_pin.sha256, baseline.sha256,
        "held-fd hash is swap-immune",
    );
    assert_eq!(
        (held_pin.maps_major, held_pin.maps_minor, held_pin.ino),
        (baseline.maps_major, baseline.maps_minor, expected.ino()),
        "held-fd maps anchor is swap-immune",
    );
    assert_eq!(
        probe.kernel_maps_key(&held, &mut budget),
        Some(key),
        "held-fd probe key is swap-immune",
    );

    // A path reopen sees the swapped bytes instead.
    let swapped_pin = pin_path(&path);
    assert_ne!(
        swapped_pin.sha256, baseline.sha256,
        "control: the swapped pathname pins different bytes, proving the fixture swaps",
    );
    assert_eq!(
        swapped_pin.ino,
        swapped_meta.ino(),
        "control: the path pin follows the pathname to the decoy",
    );
}
