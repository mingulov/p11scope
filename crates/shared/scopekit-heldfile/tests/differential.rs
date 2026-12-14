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
    // Fresh start: a stale same-name dir (pid reuse, previous
    // run) must never poison fixtures or block on a stale FIFO.
    let _ = std::fs::remove_dir_all(&dir);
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

/// The read-layer expectation for one (script, file length) scenario,
/// derived from the typed script kind — never from matching error text.
/// Both read cores run the same deterministic script over the same fd,
/// so both must hit the same expectation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReadExpectation {
    /// The script cannot fail the read: both cores return the whole file.
    WholeFile,
    /// The script fails the read with exactly this kind and reason on
    /// both sides.
    ReadError {
        kind: held::ReadKind,
        reason: String,
    },
}

fn read_expectation(kind: ScriptKind, len: u64) -> ReadExpectation {
    // An empty file never consults the reader: every script converges.
    if len == 0 {
        return ReadExpectation::WholeFile;
    }
    match kind {
        ScriptKind::Passthrough | ScriptKind::OneByte => ReadExpectation::WholeFile,
        ScriptKind::ZeroAlways => ReadExpectation::ReadError {
            kind: held::ReadKind::ShortRead,
            reason: format!("short read: 0 of {len} bytes"),
        },
        ScriptKind::ZeroAfter(limit) if len <= limit => ReadExpectation::WholeFile,
        ScriptKind::ZeroAfter(limit) => ReadExpectation::ReadError {
            kind: held::ReadKind::ShortRead,
            reason: format!("short read: {limit} of {len} bytes"),
        },
        ScriptKind::ErrorOther => ReadExpectation::ReadError {
            kind: held::ReadKind::Read,
            reason: "read failed: scripted ceiling".into(),
        },
        ScriptKind::ErrorEintr => ReadExpectation::ReadError {
            kind: held::ReadKind::Read,
            reason: format!(
                "read failed: {}",
                std::io::Error::from_raw_os_error(libc::EINTR)
            ),
        },
        ScriptKind::HalfThenZero => ReadExpectation::ReadError {
            kind: held::ReadKind::ShortRead,
            reason: format!("short read: {} of {len} bytes", len / 2),
        },
    }
}

/// One recorded reader call: offset, offered length, and the outcome.
/// Both cores must produce identical traces: same bounds, same sequence.
type ReadTrace = Vec<(u64, usize, Result<usize, String>)>;

fn traced(
    trace: &std::cell::RefCell<ReadTrace>,
    kind: ScriptKind,
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
    covered: &Cell<u64>,
) -> std::io::Result<usize> {
    let ret = run_script(kind, file, bytes, offset, covered);
    trace.borrow_mut().push((
        offset,
        bytes.len(),
        ret.as_ref()
            .map(|read| *read)
            .map_err(|error| error.to_string()),
    ));
    ret
}

/// Bytes one side's trace moved: full coverage proves that side's read
/// converged, independent of what its caller did next (parse or return).
fn trace_coverage(trace: &ReadTrace) -> usize {
    trace
        .iter()
        .map(|(_, _, ret)| ret.as_ref().map(|read| *read).unwrap_or(0))
        .sum()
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

/// Recorded in-tree parse outcomes for the fixed non-ELF corpus under
/// read-succeeding scripts: (corpus, script, exact in-tree `Err` string).
/// `recorded_parse_outcomes_match_live_in_tree_code` (below) rebuilds
/// them from the live in-tree code every run and asserts equality, so
/// the record cannot drift silently. Host ELF inputs (`bin-sh`,
/// `self-exe`) are checked live instead: their bytes vary by host, but
/// both sides must agree Ok with equal digests.
const IN_TREE_PARSE_RECORDS: &[(&str, &str, &str)] = &[
    (
        "empty",
        "passthrough",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "empty",
        "zero-always",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "empty",
        "one-byte",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "empty",
        "zero-after-100",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "empty",
        "error-other",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "empty",
        "error-eintr",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "empty",
        "half-then-zero",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "text",
        "passthrough",
        "not parseable as an ELF object: Unknown file magic",
    ),
    (
        "text",
        "one-byte",
        "not parseable as an ELF object: Unknown file magic",
    ),
    (
        "text",
        "zero-after-100",
        "not parseable as an ELF object: Unknown file magic",
    ),
    (
        "one",
        "passthrough",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "one",
        "one-byte",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "one",
        "zero-after-100",
        "not parseable as an ELF object: Could not read file magic",
    ),
    (
        "chunk-minus-1",
        "passthrough",
        "not parseable as an ELF object: Unknown file magic",
    ),
    (
        "chunk",
        "passthrough",
        "not parseable as an ELF object: Unknown file magic",
    ),
    (
        "chunk-plus-1",
        "passthrough",
        "not parseable as an ELF object: Unknown file magic",
    ),
    (
        "two-chunks-tail",
        "passthrough",
        "not parseable as an ELF object: Unknown file magic",
    ),
    (
        "sparse",
        "passthrough",
        "not parseable as an ELF object: Unknown file magic",
    ),
];

/// Regeneration check for [`IN_TREE_PARSE_RECORDS`]: rebuilds every
/// row from the live in-tree code and asserts exact equality, so the
/// record cannot drift silently. Set `SCOPEKIT_HELDFILE_RECORD=1` to
/// print fresh rows for pasting after an intentional in-tree change.
/// A plain always-run test: the repo forbids new ignored sites.
#[test]
fn recorded_parse_outcomes_match_live_in_tree_code() {
    let dir = lane_tempdir("read-record");
    let corpus = read_corpus(&dir);
    let mut fresh: Vec<(String, String, String)> = Vec::new();
    for (name, path) in &corpus {
        if matches!(name, &"bin-sh" | &"self-exe") {
            continue;
        }
        let file = held::open_object(path).unwrap();
        let len = file.metadata().unwrap().len();
        // Same matrix as the differential: every read-succeeding script
        // needs its recorded parse row.
        for (script_name, kind) in scripted_readers() {
            if matches!(kind, ScriptKind::OneByte) && len > 64 * 1024 {
                continue;
            }
            if !matches!(read_expectation(kind, len), ReadExpectation::WholeFile) {
                continue;
            }
            let covered = Cell::new(0u64);
            let outcome = intree::inspect_file_with_reader(&file, |file, bytes, offset| {
                run_script(kind, file, bytes, offset, &covered)
            });
            match outcome {
                Ok(_) => {
                    panic!("recorded parse input {name}/{script_name} unexpectedly inspects Ok")
                }
                Err(reason) => {
                    if std::env::var("SCOPEKIT_HELDFILE_RECORD").is_ok() {
                        println!("    (\"{name}\", \"{script_name}\", \"{reason}\"),");
                    }
                    fresh.push((name.to_string(), script_name.to_string(), reason));
                }
            }
        }
    }
    let recorded: Vec<(String, String, String)> = IN_TREE_PARSE_RECORDS
        .iter()
        .map(|(name, script, reason)| (name.to_string(), script.to_string(), reason.to_string()))
        .collect();
    assert_eq!(fresh, recorded);
}

fn new_kind(error: &held::HeldError) -> held::ReadKind {
    match error {
        held::HeldError::Read(error) => error.kind(),
        other => panic!("read kind expected, got {other:?}"),
    }
}

#[test]
fn differential_read_core_matches_in_tree_through_inspect() {
    use sha2::Digest as _;

    let dir = lane_tempdir("read-core");
    let corpus = read_corpus(&dir);
    let mut elf_ok = 0u32;
    for (name, path) in &corpus {
        let file = held::open_object(path).unwrap();
        let len = file.metadata().unwrap().len();
        let truth = std::fs::read(path).unwrap();
        for (script_name, kind) in scripted_readers() {
            // One byte per call re-zeros a 1 MiB window per step on both
            // sides (identical code, identical cost): restrict it to
            // small files, where it still proves convergence.
            if matches!(kind, ScriptKind::OneByte) && len > 64 * 1024 {
                continue;
            }
            let expected = read_expectation(kind, len);
            // In-tree side: the public inspect drives the private read
            // core first; read errors surface verbatim, and on success
            // the sha256 is the core's streamed digest.
            let old_trace = std::cell::RefCell::new(Vec::new());
            let covered = Cell::new(0u64);
            let old = intree::inspect_file_with_reader(&file, |file, bytes, offset| {
                traced(&old_trace, kind, file, bytes, offset, &covered)
            });
            let new_trace = std::cell::RefCell::new(Vec::new());
            let covered = Cell::new(0u64);
            let new = held::read_object_bytes_with(&file, |file, bytes, offset| {
                traced(&new_trace, kind, file, bytes, offset, &covered)
            });
            // Identical call sequences: same bounds, same chunking, same
            // stops — on every input, ELF or not.
            assert_eq!(
                *old_trace.borrow(),
                *new_trace.borrow(),
                "reader trace for {name}/{script_name}"
            );
            match (&expected, &old, &new) {
                (ReadExpectation::ReadError { kind, reason }, Err(old_reason), Err(new_error)) => {
                    assert_eq!(
                        old_reason, reason,
                        "in-tree read error for {name}/{script_name}"
                    );
                    assert_eq!(
                        new_kind(new_error),
                        *kind,
                        "new kind for {name}/{script_name}"
                    );
                    assert_eq!(
                        new_error.reason(),
                        *reason,
                        "new read error for {name}/{script_name}"
                    );
                }
                (ReadExpectation::WholeFile, old, Ok((data, digest))) => {
                    // The byte proof, on every success — ELF or not: exact
                    // bytes and their digest against ground truth.
                    assert_eq!(*data, truth, "bytes for {name}/{script_name}");
                    assert_eq!(
                        *digest,
                        <[u8; 32]>::from(sha2::Sha256::digest(&truth)),
                        "digest for {name}/{script_name}"
                    );
                    // The in-tree trace independently proves its read
                    // covered the whole file, so an in-tree Err below is
                    // mechanically the parse layer, not a missed read
                    // refusal.
                    assert_eq!(
                        trace_coverage(&old_trace.borrow()),
                        usize::try_from(len).unwrap(),
                        "in-tree coverage for {name}/{script_name}"
                    );
                    match old {
                        Ok(inspected) => {
                            elf_ok += 1;
                            assert_eq!(
                                Some(held::hex(digest).as_str()),
                                inspected.identity.sha256.as_deref(),
                                "streamed digest for {name}/{script_name}"
                            );
                        }
                        Err(parse) => {
                            // The read provably succeeded (typed scenario
                            // + exact-byte proof above + identical traces),
                            // so this is the parse layer. Fixed corpus pins
                            // the exact recorded string; host inputs agree
                            // live by elimination.
                            match IN_TREE_PARSE_RECORDS
                                .iter()
                                .find(|(n, s, _)| n == name && s == &script_name)
                            {
                                Some((_, _, record)) => assert_eq!(
                                    parse.as_str(),
                                    *record,
                                    "recorded parse outcome for {name}/{script_name}"
                                ),
                                None => assert!(
                                    matches!(name, &"bin-sh" | &"self-exe"),
                                    "unrecorded parse outcome for {name}/{script_name}: {parse}"
                                ),
                            }
                        }
                    }
                }
                (expected, old, new) => panic!(
                    "read core disagrees on {name}/{script_name}: expected {expected:?}, in-tree {} vs new {}",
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
fn differential_overreturn_panics_identically_on_both_sides() {
    // Parity of the failure mode itself: both cores index the offered
    // range directly, so an over-returning reader panics identically on
    // both sides — same call, same message.
    let dir = lane_tempdir("overreturn-differential");
    let path = write_fixture(&dir, "over.bin", &pattern(4096, 42));
    let file = held::open_object(&path).unwrap();
    let old = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        intree::inspect_file_with_reader(&file, |_, bytes, _| Ok(bytes.len() + 1))
    }));
    let new = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        held::read_object_bytes_with(&file, |_, bytes, _| Ok(bytes.len() + 1))
    }));
    let old_message = panic_message(old);
    let new_message = panic_message(new);
    assert!(
        old_message.contains("out of range for slice"),
        "in-tree: {old_message}"
    );
    assert_eq!(new_message, old_message, "identical panic");
}

fn panic_message<T>(outcome: std::thread::Result<T>) -> String {
    let panic = match outcome {
        Ok(_) => panic!("expected an over-return panic"),
        Err(panic) => panic,
    };
    if let Some(text) = panic.downcast_ref::<String>() {
        return text.clone();
    }
    if let Some(text) = panic.downcast_ref::<&str>() {
        return text.to_string();
    }
    String::new()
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
        // must converge to the same whole. The capped reader cannot fail
        // the read, so the typed expectation is always WholeFile.
        let old_trace = std::cell::RefCell::new(Vec::new());
        let outcome = intree::inspect_file_with_reader(&file, |file, bytes, offset| {
            let end = width.min(bytes.len());
            let ret = file.read_at(&mut bytes[..end], offset);
            old_trace.borrow_mut().push((
                offset,
                bytes.len(),
                ret.as_ref()
                    .map(|read| *read)
                    .map_err(|error| error.to_string()),
            ));
            ret
        });
        let new_trace = std::cell::RefCell::new(Vec::new());
        let (data, digest) = held::read_object_bytes_with(&file, |file, bytes, offset| {
            let end = width.min(bytes.len());
            let ret = file.read_at(&mut bytes[..end], offset);
            new_trace.borrow_mut().push((
                offset,
                bytes.len(),
                ret.as_ref()
                    .map(|read| *read)
                    .map_err(|error| error.to_string()),
            ));
            ret
        })
        .unwrap();
        assert_eq!(
            *old_trace.borrow(),
            *new_trace.borrow(),
            "reader trace for generated input {index}"
        );
        // The byte proof first: exact regenerated bytes, then lengths,
        // then the digest of those bytes — never hashing the output to
        // check itself.
        let expected = pattern(len, 500 + index);
        assert_eq!(data, expected, "bytes for generated input {index}");
        assert_eq!(data.len(), len, "length for generated input {index}");
        assert_eq!(
            digest,
            <[u8; 32]>::from(sha2::Sha256::digest(&expected)),
            "digest for generated input {index}"
        );
        // The in-tree trace independently proves its read covered the
        // whole file, so its outcome is the parse layer: Ok only with
        // the same digest; an Err here is a parse refusal by the same
        // mechanical proof, with nothing further to assert about it.
        assert_eq!(
            trace_coverage(&old_trace.borrow()),
            len,
            "in-tree coverage for generated input {index}"
        );
        if let Ok(inspected) = outcome {
            assert_eq!(
                Some(held::hex(&digest).as_str()),
                inspected.identity.sha256.as_deref(),
                "digest agreement for generated input {index}"
            );
        }
    }
}
