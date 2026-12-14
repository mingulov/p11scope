//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential parity: the same inputs through the in-tree
//! `p11scope-manifest` functions and this crate, asserting identical
//! outcomes. Public in-tree functions are called directly; the private
//! read core (`read_object_bytes_with`) is driven through the public
//! `inspect_file_with_reader`, whose read errors are exactly the core's
//! errors (reads precede parsing) and whose `sha256` is exactly the
//! core's streamed digest.

use p11scope_manifest::identity as intree;
use scopekit_heldfile as held;
use std::cell::Cell;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

fn lane_tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "scopekit-heldfile-differential-{}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Deterministic filler so the suite needs no RNG dependency.
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 251) as u8
        })
        .collect()
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// The open corpus: every shape the existing unit tests plus the call
/// sites exercise — missing, directory, regular, symlinks (file, dir,
/// dangling), FIFO, device node, proc files, and real objects.
fn open_corpus(dir: &Path) -> Vec<PathBuf> {
    let mut paths = vec![
        PathBuf::from("/private/definitely-missing-scopekit-heldfile.so"),
        std::env::temp_dir(),
        PathBuf::from("/bin/sh"),
        PathBuf::from("/dev/null"),
        PathBuf::from("/proc/version"),
    ];
    let target = write_fixture(dir, "target.txt", b"target bytes");
    let link = dir.join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    paths.push(link);
    let dir_link = dir.join("dir-link");
    std::os::unix::fs::symlink(dir, &dir_link).unwrap();
    paths.push(dir_link);
    let dangling = dir.join("dangling");
    std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
    paths.push(dangling);
    let fifo = dir.join("pipe");
    assert_eq!(
        unsafe {
            libc::mkfifo(
                std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
                    .unwrap()
                    .as_ptr(),
                0o644,
            )
        },
        0
    );
    paths.push(fifo);
    paths.push(write_fixture(dir, "empty.txt", b""));
    paths.push(write_fixture(dir, "small.bin", &pattern(999, 7)));
    // Unreadable regular file: EACCES for unprivileged runners; both
    // sides agree whatever this lane's privileges produce.
    let locked = write_fixture(dir, "locked.bin", b"locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    paths.push(locked);
    // Non-UTF-8 name, present and absent.
    let weird = dir.join(std::ffi::OsStr::from_bytes(b"weird-\xff.bin"));
    std::fs::write(&weird, b"weird").unwrap();
    paths.push(weird);
    paths.push(dir.join(std::ffi::OsStr::from_bytes(b"absent-\xff.bin")));
    paths
}

fn same_opened_file(a: &std::fs::File, b: &std::fs::File) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let (ma, mb) = (a.metadata().unwrap(), b.metadata().unwrap());
    ma.dev() == mb.dev() && ma.ino() == mb.ino()
}

#[test]
fn differential_open_regular_matches_in_tree() {
    let dir = lane_tempdir("open-regular");
    for path in open_corpus(&dir) {
        let old = intree::open_regular(&path);
        let old_errno = intree::open_regular_errno(&path);
        let new = held::open_regular(&path);
        match (&old, &new) {
            (Ok(old_file), Ok(new_file)) => {
                assert!(
                    same_opened_file(old_file, new_file),
                    "same inode for {}",
                    path.display()
                );
                assert!(old_errno.is_ok(), "errno twin agrees on {}", path.display());
            }
            (Err(old_reason), Err(new_error)) => {
                assert_eq!(
                    new_error.reason(),
                    old_reason,
                    "reason for {}",
                    path.display()
                );
                assert_eq!(
                    format!("{new_error}"),
                    *old_reason,
                    "Display for {}",
                    path.display()
                );
                let typed = old_errno.unwrap_err();
                assert_eq!(typed.reason, *old_reason);
                assert_eq!(
                    new_error.errno(),
                    typed.errno,
                    "errno for {}",
                    path.display()
                );
            }
            (old, new) => panic!(
                "open_regular disagrees on {}: in-tree {old:?} vs new {new:?}",
                path.display()
            ),
        }
    }
}

#[test]
fn differential_open_object_matches_in_tree() {
    let dir = lane_tempdir("open-object");
    // The sparse 2 GiB v0.8.0 case: opening stats only.
    let huge = dir.join("huge.bin");
    std::fs::File::create(&huge)
        .unwrap()
        .set_len(2 * 1024 * 1024 * 1024)
        .unwrap();
    let mut corpus = open_corpus(&dir);
    corpus.push(huge);
    for path in corpus {
        let old = intree::open_object(&path);
        let old_errno = intree::open_object_errno(&path);
        let new = held::open_object(&path);
        match (&old, &new) {
            (Ok(old_file), Ok(new_file)) => {
                assert!(
                    same_opened_file(old_file, new_file),
                    "same inode for {}",
                    path.display()
                );
                assert!(old_errno.is_ok(), "errno twin agrees on {}", path.display());
            }
            (Err(old_reason), Err(new_error)) => {
                assert_eq!(
                    new_error.reason(),
                    old_reason,
                    "reason for {}",
                    path.display()
                );
                let typed = old_errno.unwrap_err();
                assert_eq!(typed.reason, *old_reason);
                assert_eq!(
                    new_error.errno(),
                    typed.errno,
                    "errno for {}",
                    path.display()
                );
            }
            (old, new) => panic!(
                "open_object disagrees on {}: in-tree {old:?} vs new {new:?}",
                path.display()
            ),
        }
    }
}

#[test]
fn differential_open_agrees_on_generated_names() {
    // Generated presence/absence matrix over awkward names.
    let dir = lane_tempdir("open-generated");
    for index in 0..64u64 {
        let name = format!("gen-{index:02}-{}.bin", "x".repeat((index % 17) as usize));
        let path = dir.join(&name);
        if index % 3 == 0 {
            std::fs::write(&path, pattern((index % 205) as usize, index)).unwrap();
        }
        match (intree::open_regular(&path), held::open_regular(&path)) {
            (Ok(_), Ok(_)) => {}
            (Err(old_reason), Err(new_error)) => {
                assert_eq!(new_error.reason(), old_reason, "generated name {name}");
            }
            (old, new) => panic!("generated name {name} disagrees: in-tree {old:?} vs new {new:?}"),
        }
    }
}

#[test]
fn differential_hex_matches_in_tree() {
    let mut inputs: Vec<Vec<u8>> = vec![vec![], vec![0x00], vec![0xab, 0x01, 0xf0]];
    inputs.push((0..=255u32).map(|b| b as u8).collect());
    for (index, len) in [1usize, 2, 3, 31, 32, 33, 64, 255, 4096].iter().enumerate() {
        inputs.push(pattern(*len, 1000 + index as u64));
    }
    for input in &inputs {
        assert_eq!(held::hex(input), intree::hex(input), "len {}", input.len());
    }
}

#[test]
fn differential_unbounded_budget_matches_in_tree() {
    use p11scope_manifest::identity::ProbeBudget as OldBudget;
    use scopekit_heldfile::ProbeBudget as NewBudget;

    // A fixed operation script over both implementations; every return
    // must agree.
    let mut old = intree::UnboundedProbeBudget;
    let mut new = held::UnboundedProbeBudget;
    for (operation_bytes, wanted) in [(0u64, 0usize), (0, 4096), (7, 9), (u64::MAX, usize::MAX)] {
        assert_eq!(old.probe_expired(), new.probe_expired());
        assert_eq!(
            old.probe_allowed_io(operation_bytes, wanted),
            new.probe_allowed_io(operation_bytes, wanted)
        );
        assert_eq!(old.probe_spend(), new.probe_spend());
        old.probe_record_io(wanted);
        new.probe_record_io(wanted);
    }
}

/// Whether an in-tree `inspect_file_with_reader` error came from the read
/// core (which runs first) rather than the ELF parse (which runs after).
fn is_read_error(reason: &str) -> bool {
    [
        "metadata failed",
        "not a regular file",
        "object length does not fit usize",
        "read failed",
        "short read",
    ]
    .iter()
    .any(|prefix| reason.starts_with(prefix))
}

/// Scripted readers shared by both sides: read-layer behaviors the
/// existing unit tests pin, plus hostile shapes.
fn scripted_readers() -> Vec<(&'static str, ScriptKind)> {
    vec![
        ("passthrough", ScriptKind::Passthrough),
        ("zero-always", ScriptKind::ZeroAlways),
        ("one-byte", ScriptKind::OneByte),
        ("zero-after-100", ScriptKind::ZeroAfter(100)),
        ("error-other", ScriptKind::ErrorOther),
        ("error-eintr", ScriptKind::ErrorEintr),
        ("half-then-zero", ScriptKind::HalfThenZero),
    ]
}

#[derive(Clone, Copy)]
enum ScriptKind {
    Passthrough,
    ZeroAlways,
    OneByte,
    ZeroAfter(u64),
    ErrorOther,
    ErrorEintr,
    HalfThenZero,
}

fn run_script(
    kind: ScriptKind,
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
    covered: &Cell<u64>,
) -> std::io::Result<usize> {
    match kind {
        ScriptKind::Passthrough => file.read_at(bytes, offset),
        ScriptKind::ZeroAlways => Ok(0),
        ScriptKind::OneByte => {
            let width = 1.min(bytes.len());
            file.read_at(&mut bytes[..width], offset)
        }
        ScriptKind::ZeroAfter(limit) => {
            if covered.get() >= limit {
                Ok(0)
            } else {
                let end = ((limit - covered.get()) as usize).min(bytes.len());
                let read = file.read_at(&mut bytes[..end], offset)?;
                covered.set(covered.get() + read as u64);
                Ok(read)
            }
        }
        ScriptKind::ErrorOther => Err(std::io::Error::other("scripted ceiling")),
        ScriptKind::ErrorEintr => Err(std::io::Error::from_raw_os_error(libc::EINTR)),
        ScriptKind::HalfThenZero => {
            let len = file.metadata().unwrap().len();
            if offset >= len / 2 {
                Ok(0)
            } else {
                let end = ((len / 2 - offset) as usize).min(bytes.len());
                file.read_at(&mut bytes[..end], offset)
            }
        }
    }
}

/// The read corpus: edge sizes around the 1 MiB chunk bound, empty, text,
/// real ELF objects (the lane's shell and this test binary), and sparse.
fn read_corpus(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut corpus = vec![
        ("empty", write_fixture(dir, "empty.bin", b"")),
        ("text", write_fixture(dir, "text.bin", b"not an ELF at all")),
        ("one", write_fixture(dir, "one.bin", b"X")),
        (
            "chunk-minus-1",
            write_fixture(dir, "m1.bin", &pattern(held::READ_CHUNK_BYTES - 1, 1)),
        ),
        (
            "chunk",
            write_fixture(dir, "m0.bin", &pattern(held::READ_CHUNK_BYTES, 2)),
        ),
        (
            "chunk-plus-1",
            write_fixture(dir, "p1.bin", &pattern(held::READ_CHUNK_BYTES + 1, 3)),
        ),
        (
            "two-chunks-tail",
            write_fixture(dir, "m2.bin", &pattern(2 * held::READ_CHUNK_BYTES + 3, 4)),
        ),
        ("bin-sh", PathBuf::from("/bin/sh")),
    ];
    if let Ok(exe) = std::env::current_exe() {
        corpus.push(("self-exe", exe));
    }
    let sparse = dir.join("sparse.bin");
    std::fs::File::create(&sparse)
        .unwrap()
        .set_len(3 * 1024 * 1024 + 11)
        .unwrap();
    corpus.push(("sparse", sparse));
    corpus
}

#[test]
fn differential_read_core_matches_in_tree_through_inspect() {
    let dir = lane_tempdir("read-core");
    let corpus = read_corpus(&dir);
    let mut elf_ok = 0u32;
    for (name, path) in &corpus {
        let file = held::open_object(path).unwrap();
        let len = file.metadata().unwrap().len();
        for (script_name, kind) in scripted_readers() {
            // One byte per call re-zeros a 1 MiB window per step on both
            // sides (identical code, identical cost): restrict it to
            // small files, where it still proves convergence.
            if matches!(kind, ScriptKind::OneByte) && len > 64 * 1024 {
                continue;
            }
            // In-tree side: the public inspect drives the private read
            // core first; read errors surface verbatim, and on success
            // the sha256 is the core's streamed digest.
            let covered = Cell::new(0u64);
            let old = intree::inspect_file_with_reader(&file, |file, bytes, offset| {
                run_script(kind, file, bytes, offset, &covered)
            });
            let covered = Cell::new(0u64);
            let new = held::read_object_bytes_with(&file, |file, bytes, offset| {
                run_script(kind, file, bytes, offset, &covered)
            });
            match (&old, &new) {
                (Err(old_reason), Err(new_error)) if is_read_error(old_reason) => {
                    assert_eq!(
                        new_error.reason(),
                        *old_reason,
                        "read error for {name}/{script_name}"
                    );
                }
                (Err(old_reason), Ok(_)) if !is_read_error(old_reason) => {
                    // Parse refused after a successful read on both sides.
                }
                (Ok(inspected), Ok((_, digest))) => {
                    elf_ok += 1;
                    assert_eq!(
                        Some(held::hex(digest).as_str()),
                        inspected.identity.sha256.as_deref(),
                        "streamed digest for {name}/{script_name}"
                    );
                }
                (old, new) => panic!(
                    "read core disagrees on {name}/{script_name}: in-tree {} vs new {}",
                    match old {
                        Ok(_) => "Ok".to_string(),
                        Err(reason) => format!("Err({reason})"),
                    },
                    match new {
                        Ok(_) => "Ok".to_string(),
                        Err(error) => format!("Err({})", error.reason()),
                    }
                ),
            }
        }
    }
    assert!(
        elf_ok > 0,
        "the corpus must prove the digest path on at least one real ELF"
    );
}

#[test]
fn differential_read_bytes_match_in_tree_digest_on_generated_inputs() {
    use sha2::Digest as _;

    // Generated contents × generated chunk-hostile readers: the new
    // digest must equal an independent in-test hash whenever the read
    // converges, and converge exactly when the in-tree read does.
    let dir = lane_tempdir("read-generated");
    for index in 0..32u64 {
        // Narrow widths only on small files: a 1-byte reader re-zeros a
        // 1 MiB window per step on both sides, so large files stream wide.
        let (len, width) = match index % 8 {
            0 => (0, 1),
            1 => (1, 1),
            2 => (4096, 2),
            3 => (5000, 3),
            4 => (8191, 5),
            5 => ((index * 7919 % 5000) as usize, 7),
            6 => (held::READ_CHUNK_BYTES - 1, usize::MAX),
            _ => (2 * held::READ_CHUNK_BYTES + 3, 65536),
        };
        let path = write_fixture(
            &dir,
            &format!("gen-{index}.bin"),
            &pattern(len, 500 + index),
        );
        let file = held::open_object(&path).unwrap();
        // Cap each reader call at the generated width: partial chunks
        // must converge to the same whole.
        let (data, digest) = held::read_object_bytes_with(&file, |file, bytes, offset| {
            let end = width.min(bytes.len());
            file.read_at(&mut bytes[..end], offset)
        })
        .unwrap();
        assert_eq!(data.len(), len, "generated input {index}");
        assert_eq!(
            digest,
            <[u8; 32]>::from(sha2::Sha256::digest(&data)),
            "generated input {index}"
        );
        // The in-tree read agrees it converges: inspect reaches the parse
        // (any non-read outcome) rather than refusing the read.
        let outcome = intree::inspect_file_with_reader(&file, |file, bytes, offset| {
            let end = width.min(bytes.len());
            file.read_at(&mut bytes[..end], offset)
        });
        if let Err(reason) = outcome {
            assert!(
                !is_read_error(&reason),
                "in-tree read refuses generated input {index}: {reason}"
            );
        }
    }
}
