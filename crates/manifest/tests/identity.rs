//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use object::elf;
use p11scope_manifest::elf::{ElfAbi, ElfSnapshot};
use p11scope_manifest::identity::{
    IdentityKind, KernelSelfMappingProbe, MappingFileKey, SelfMappedFallback, UnboundedProbeBudget,
    identify, inspect_file, inspect_file_with_reader_bounded, inspect_file_with_reader_exporting,
    open_object, self_mapped_fallback_detailed,
};
use p11scope_manifest::maps::{Device, ObjectKey, executable_file_keys, parse_maps};
use std::os::unix::fs::FileExt as _;
use std::os::unix::io::FromRawFd as _;
use std::path::{Path, PathBuf};
use std::process::Command;

fn cc_shared(dir: &Path, out: &str, extra: &[&str]) -> PathBuf {
    let src = dir.join("stub.c");
    std::fs::write(&src, "int nothing(void) { return 42; }\n").unwrap();
    let so = dir.join(out);
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .args(extra)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    so
}

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn strict_maps_refuse_malformed_lines_and_report_executable_inodes() {
    let input = b"\
00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/with space
00500000-00552000 r--p 00000000 08:02 173522 /usr/lib/data
00600000-00652000 r-xp 00000000 08:02 173521 /usr/bin/alias
00700000-00752000 r-xp 00000000 00:00 0 /memfd:anonymous
00800000-00852000 r-xp 00000000 08:03 173523 /tmp/nonutf8-\xff.so
";
    let maps = parse_maps(input).unwrap();
    assert_eq!(
        executable_file_keys(&maps),
        [
            MappingFileKey {
                mount_id: 0,
                device_major: 8,
                device_minor: 2,
                inode: 173521,
            },
            MappingFileKey {
                mount_id: 0,
                device_major: 8,
                device_minor: 3,
                inode: 173523,
            },
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        maps[0].raw_path.as_deref(),
        Some(b"/usr/bin/with space".as_slice())
    );
    assert_eq!(
        maps[4].raw_path.as_deref(),
        Some(b"/tmp/nonutf8-\xff.so".as_slice())
    );

    for malformed in [
        b"not a maps line".as_slice(),
        b" \t".as_slice(),
        b"1000 r-xp 0 08:01 1 /x".as_slice(),
        b"-2000 r-xp 0 08:01 1 /x".as_slice(),
        b"1000- r-xp 0 08:01 1 /x".as_slice(),
        b"1000-2000-3000 r-xp 0 08:01 1 /x".as_slice(),
        b"2000-1000 r-xp 0 08:01 1 /x".as_slice(),
        b"zz-2000 r-xp 0 08:01 1 /x".as_slice(),
        b"1000-2000 rxp 0 08:01 1 /x".as_slice(),
        b"1000-2000 rwqp 0 08:01 1 /x".as_slice(),
        b"1000-2000 r-xz 0 08:01 1 /x".as_slice(),
        b"1000-2000 r-xp zz 08:01 1 /x".as_slice(),
        b"1000-2000 r-xp 0 0801 1 /x".as_slice(),
        b"1000-2000 r-xp 0 08:01:02 1 /x".as_slice(),
        b"1000-2000 r-xp 0 zz:01 1 /x".as_slice(),
        b"1000-2000 r-xp 0 08:01 x /x".as_slice(),
        b"1000-2000 r-xp 0 08:01".as_slice(),
    ] {
        let error = parse_maps(malformed).unwrap_err();
        assert!(error.contains("line 1"), "{malformed:?}: {error}");
    }
}

#[test]
fn inspection_retains_the_classified_object_abi() {
    let d = tmpdir("identity-abi");
    let so = cc_shared(&d, "native.so", &[]);
    let file = open_object(&so).unwrap();
    assert_eq!(inspect_file(&file).unwrap().abi, ElfAbi::Lp64);

    let ilp32 = cc_shared(&d, "ilp32.so", &["-m32"]);
    let file = open_object(&ilp32).unwrap();
    assert_eq!(inspect_file(&file).unwrap().abi, ElfAbi::Ilp32);
}

#[test]
fn gnu_build_id_preferred() {
    let so = cc_shared(&tmpdir("id1"), "with_id.so", &["-Wl,--build-id=sha1"]);
    let id = identify(&so);
    assert_eq!(id.kind, IdentityKind::GnuBuildId);
    assert!(id.reusable);
    assert_eq!(id.value.unwrap().len(), 40); // sha1 note = 20 bytes hex
    assert_eq!(id.sha256.unwrap().len(), 64);
}

#[test]
fn sha256_fallback_without_build_id() {
    let so = cc_shared(&tmpdir("id2"), "no_id.so", &["-Wl,--build-id=none"]);
    let id = identify(&so);
    assert_eq!(id.kind, IdentityKind::Sha256);
    assert!(id.reusable);
    assert_eq!(id.value.as_ref().unwrap().len(), 64);
    assert_eq!(id.sha256, id.value);
}

#[test]
fn non_elf_is_not_an_attachable_identity() {
    let d = tmpdir("id3");
    let f = d.join("not_elf.so");
    std::fs::write(&f, b"not an ELF at all").unwrap();
    let id = identify(&f);
    assert_eq!(id.kind, IdentityKind::Unavailable);
    assert!(!id.reusable);
    assert!(id.value.is_none());
    assert!(id.sha256.is_none());
    assert!(id.note.unwrap().contains("not parseable"));
}

#[test]
fn unreadable_is_explicitly_not_reusable() {
    let id = identify(Path::new("/nonexistent/x.so"));
    assert_eq!(id.kind, IdentityKind::Unavailable);
    assert!(!id.reusable);
    assert!(id.value.is_none());
    assert!(id.sha256.is_none());
}

const INSPECT_REGISTRY: &[&str] = &["C_GetFunctionList", "NSC_GetFunctionList"];

fn provider_source() -> &'static str {
    "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n\
     unsigned long NSC_GetFunctionList(void **p){(void)p;return 0;}\n"
}

fn cc_provider(dir: &Path, out: &str) -> PathBuf {
    let src = dir.join("provider.c");
    std::fs::write(&src, provider_source()).unwrap();
    let so = dir.join(out);
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed");
    so
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn executable_load_header(bytes: &[u8]) -> std::ops::Range<usize> {
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4], 2, "fixture must be ELF64");
    assert_eq!(bytes[5], 1, "fixture must be little-endian");
    let start: usize = le_u64(bytes, 0x20).try_into().unwrap();
    let size = usize::from(le_u16(bytes, 0x36));
    let count = usize::from(le_u16(bytes, 0x38));
    (0..count)
        .map(|index| start + index * size)
        .find(|offset| {
            u32::from_le_bytes(bytes[*offset..*offset + 4].try_into().unwrap()) == elf::PT_LOAD
                && u32::from_le_bytes(bytes[*offset + 4..*offset + 8].try_into().unwrap())
                    & elf::PF_X
                    != 0
        })
        .map(|offset| offset..offset + size)
        .unwrap()
}

#[test]
fn inspect_refuses_segment_past_eof() {
    // The inspect path must apply the snapshot's segment-range validation
    // before walking exports or collecting executable ranges: the same
    // one-field corruption as `export_facts_mmap_refuses_segment_past_eof`
    // (executable PT_LOAD p_offset moved past EOF) must refuse
    // byte-identically to the snapshot oracle, never answer with export
    // offsets and ranges past EOF.
    let d = tmpdir("inspect-segment-past-eof");
    let provider = cc_provider(&d, "provider.so");
    let original = std::fs::read(&provider).unwrap();
    let mut bytes = original.clone();
    let header = executable_load_header(&bytes);
    let offset = le_u64(&bytes, header.start + 8);
    let filesz = le_u64(&bytes, header.start + 32);
    assert!(
        offset
            .checked_add(filesz)
            .is_some_and(|end| end <= original.len() as u64),
        "fixture segment must start in range (offset {offset:#x}, filesz {filesz:#x})"
    );
    let corrupted = original.len() as u64 + 0x1000;
    bytes[header.start + 8..header.start + 16].copy_from_slice(&corrupted.to_le_bytes());
    assert_ne!(bytes, original, "the patch must change the image");
    let path = d.join("segment-past-eof.so");
    std::fs::write(&path, &bytes).unwrap();

    // The oracle pins the setup: the image still classifies, and refuses
    // only on the segment range.
    let file = open_object(&path).unwrap();
    let oracle_err = ElfSnapshot::read(&file).unwrap_err();
    assert_eq!(oracle_err, "segment file range extends past the ELF bytes");
    // The exporting inspect path refuses byte-identically (pre-fix: Ok with
    // exports and ranges past EOF).
    let file = open_object(&path).unwrap();
    match inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        INSPECT_REGISTRY,
    ) {
        Err(error) => assert_eq!(error, oracle_err),
        Ok(inspected) => panic!(
            "inspect answered for a past-EOF image: exports {:?}, ranges {:?} (len {})",
            inspected.exports,
            inspected.executable_ranges,
            bytes.len(),
        ),
    }
    // The plain inspect path shares the same refused core.
    let file = open_object(&path).unwrap();
    assert_eq!(inspect_file(&file).unwrap_err(), oracle_err);
}

#[test]
fn inspect_matches_snapshot_on_valid_image() {
    // Healthy twin of the segment-past-EOF refusal: the same seed image,
    // unpatched, yields inspect exports and executable ranges equal to the
    // snapshot path, with every offset inside the file.
    let d = tmpdir("inspect-valid-twin");
    let provider = cc_provider(&d, "provider.so");
    let file_len = std::fs::metadata(&provider).unwrap().len();
    let file = open_object(&provider).unwrap();
    let snapshot = ElfSnapshot::read(&file).unwrap();
    let file = open_object(&provider).unwrap();
    let inspected = inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        INSPECT_REGISTRY,
    )
    .unwrap();
    assert_eq!(inspected.abi, snapshot.abi());
    let oracle_exports = snapshot.exports_matching(INSPECT_REGISTRY).unwrap();
    assert!(
        !oracle_exports.is_empty(),
        "the fixture must export hooks, or the offsets are unpinned"
    );
    assert_eq!(inspected.exports, oracle_exports);
    for (name, offset) in &inspected.exports {
        assert!(
            *offset < file_len,
            "{name} offset {offset} outside {file_len} bytes"
        );
        assert!(
            snapshot.is_executable_offset(*offset),
            "{name} offset {offset} is outside every snapshot executable range"
        );
    }
    assert!(
        !inspected.executable_ranges.is_empty(),
        "the fixture must have executable ranges, or admission is unpinned"
    );
    for (start, end) in &inspected.executable_ranges {
        assert!(
            start < end && *end <= file_len,
            "range {start}..{end} outside {file_len} bytes"
        );
        assert!(snapshot.is_executable_offset(*start));
        assert!(snapshot.is_executable_offset(end - 1));
    }
    // Dense admission agreement between the inspect ranges and the snapshot
    // oracle, plus the past-EOF boundary.
    for probe in (0..file_len).step_by(16).chain([file_len, file_len + 1]) {
        assert_eq!(
            inspected.contains_executable_offset(probe),
            snapshot.is_executable_offset(probe),
            "admission differs at {probe:#x}"
        );
    }
}

/// v0.8.0: no object is refused for its own size. A sparse 2 GiB file
/// (opening stats only, so this stays instant) opens exactly like a
/// small one.
#[test]
fn open_object_accepts_files_past_the_old_size_cap() {
    let d = tmpdir("open-large");
    let path = d.join("large.bin");
    let file = std::fs::File::create(&path).unwrap();
    let len = 2 * 1024 * 1024 * 1024u64;
    file.set_len(len).unwrap();
    drop(file);
    let opened = open_object(&path).unwrap();
    assert_eq!(opened.metadata().unwrap().len(), len);
}

/// v0.8.0: inspect streams a sparse provider one chunk past the old
/// 512 MiB cap instead of refusing it: same exports/ABI as the
/// unextended image, reads in bounded chunks covering the whole file
/// (never one whole-file read), and a whole-file SHA-256 matching the
/// system `sha256sum` oracle (one debug hash pass; the oracle is instant).
#[test]
fn inspect_streams_a_large_sparse_provider() {
    use std::cell::Cell;

    let d = tmpdir("inspect-large");
    let provider = cc_provider(&d, "provider.so");
    let small = open_object(&provider).unwrap();
    let small_inspected = inspect_file_with_reader_exporting(
        &small,
        |file, bytes, offset| file.read_at(bytes, offset),
        INSPECT_REGISTRY,
    )
    .unwrap();
    let len = 512 * 1024 * 1024 + 1024 * 1024u64;
    std::fs::OpenOptions::new()
        .write(true)
        .open(&provider)
        .unwrap()
        .set_len(len)
        .unwrap();
    assert_eq!(std::fs::metadata(&provider).unwrap().len(), len);

    let file = open_object(&provider).unwrap();
    let max_chunk = Cell::new(0usize);
    let calls = Cell::new(0u64);
    let mut covered = 0u64;
    let inspected = inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| {
            calls.set(calls.get() + 1);
            max_chunk.set(max_chunk.get().max(bytes.len()));
            let read = file.read_at(bytes, offset)?;
            if read != 0 {
                assert_eq!(
                    offset, covered,
                    "hash reads must cover 0..{len} contiguously, gap at {offset}"
                );
                covered += read as u64;
            }
            Ok(read)
        },
        INSPECT_REGISTRY,
    )
    .unwrap();
    assert!(inspected.identity.reusable);
    assert_eq!(inspected.abi, small_inspected.abi);
    assert_eq!(inspected.exports, small_inspected.exports);
    assert_eq!(
        inspected.executable_ranges,
        small_inspected.executable_ranges
    );
    assert!(
        calls.get() > 1,
        "one read cannot cover {len} bytes in bounded chunks"
    );
    assert!(
        max_chunk.get() <= 1024 * 1024,
        "chunk {} exceeds the 1 MiB streaming bound",
        max_chunk.get()
    );
    assert_eq!(covered, len, "the hash must cover the whole file");

    let output = Command::new("sha256sum").arg(&provider).output().unwrap();
    assert!(output.status.success(), "sha256sum failed");
    let expected = String::from_utf8(output.stdout).unwrap();
    let expected = expected.split_whitespace().next().unwrap().to_string();
    assert_eq!(
        inspected.identity.sha256.as_deref(),
        Some(expected.as_str())
    );
}

/// Healthy twin: the same streaming shape on a small file, with the
/// digest checked against an independent in-test hash.
#[test]
fn inspect_streams_a_small_provider_in_bounded_chunks() {
    use sha2::Digest as _;
    use std::cell::Cell;

    let d = tmpdir("inspect-small-stream");
    let provider = cc_provider(&d, "provider.so");
    // Three chunks plus a tail, so chunking is observable.
    let pad = 2 * 1024 * 1024 + 3;
    let mut bytes = std::fs::read(&provider).unwrap();
    bytes.resize(bytes.len() + pad, 0xA5);
    // Padding past EOF keeps the image parseable (segments stay in range).
    std::fs::write(&provider, &bytes).unwrap();
    let len = bytes.len() as u64;

    let file = open_object(&provider).unwrap();
    let max_chunk = Cell::new(0usize);
    let calls = Cell::new(0u64);
    let mut oracle = sha2::Sha256::new();
    let mut covered = 0u64;
    let inspected = inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| {
            calls.set(calls.get() + 1);
            max_chunk.set(max_chunk.get().max(bytes.len()));
            let read = file.read_at(bytes, offset)?;
            if read != 0 {
                assert_eq!(offset, covered, "gap at {offset}");
                oracle.update(&bytes[..read]);
                covered += read as u64;
            }
            Ok(read)
        },
        INSPECT_REGISTRY,
    )
    .unwrap();
    assert!(inspected.identity.reusable);
    assert!(calls.get() > 1, "small file must still stream");
    assert!(max_chunk.get() <= 1024 * 1024);
    assert_eq!(covered, len);
    let expected: String = oracle
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        inspected.identity.sha256.as_deref(),
        Some(expected.as_str())
    );
    let oracle_hex: String = sha2::Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(expected, oracle_hex);
}

/// Healthy twin: an empty file still refuses as non-ELF (never a mapping
/// failure), before and after the streaming inspect.
#[test]
fn inspect_empty_file_reports_not_parseable() {
    let d = tmpdir("inspect-empty");
    let path = d.join("empty.so");
    std::fs::write(&path, b"").unwrap();
    let file = open_object(&path).unwrap();
    let error = inspect_file(&file).unwrap_err();
    assert!(
        error.contains("not parseable"),
        "empty file must refuse as non-ELF, got {error:?}"
    );
}

/// File offset of the NT_GNU_BUILD_ID note descriptor in an ELF64
/// image, plus the descriptor-size field offset: the first PT_NOTE
/// holding a `GNU`/type-3 note.
fn gnu_build_id_note(bytes: &[u8]) -> (usize, usize) {
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4], 2);
    let phoff = u64::from_le_bytes(bytes[0x20..0x28].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(bytes[0x36..0x38].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[0x38..0x3a].try_into().unwrap()) as usize;
    for index in 0..phnum {
        let at = phoff + index * phentsize;
        let kind = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        if kind != 4 {
            continue;
        }
        let off = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
        let size = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize;
        let mut note = off;
        while note + 12 <= off + size {
            let namesz = u32::from_le_bytes(bytes[note..note + 4].try_into().unwrap()) as usize;
            let ntype = u32::from_le_bytes(bytes[note + 8..note + 12].try_into().unwrap());
            let name_at = note + 12;
            let desc_at = name_at + namesz.div_ceil(4) * 4;
            if &bytes[name_at..name_at + namesz.min(4)] == b"GNU\0" && ntype == 3 && namesz == 4 {
                return (desc_at, note + 4);
            }
            let descsz = u32::from_le_bytes(bytes[note + 4..note + 8].try_into().unwrap()) as usize;
            note = desc_at + descsz.div_ceil(4) * 4;
        }
    }
    panic!("no NT_GNU_BUILD_ID note found");
}

#[test]
fn oversized_and_empty_build_ids_fall_back_to_sha256() {
    let d = tmpdir("identity-build-id-cap");
    let so = cc_shared(&d, "with_id.so", &["-Wl,--build-id=sha1"]);

    // Control: a real 20-byte build-id stays a reusable GNU build-id,
    // and its hex fits the manifest round-trip (1..=128 hex chars).
    let control = identify(&so);
    assert_eq!(control.kind, IdentityKind::GnuBuildId);
    assert!(control.reusable);
    let hex = control.value.as_deref().unwrap();
    assert_eq!(hex.len(), 40);
    assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));

    for (case, descsz) in [("empty", 0u32), ("overlong", 65u32), ("huge", 1 << 20)] {
        let original = std::fs::read(&so).unwrap();
        let (desc_at, descsz_at) = gnu_build_id_note(&original);
        let mut patched = original.clone();
        patched[descsz_at..descsz_at + 4].copy_from_slice(&descsz.to_le_bytes());
        // The note parser bounds its walk by the note section's size,
        // so the section must grow with the descriptor: otherwise the
        // parser errors before the length cap is ever consulted.
        let shoff = u64::from_le_bytes(patched[0x28..0x30].try_into().unwrap()) as usize;
        let shentsize = u16::from_le_bytes(patched[0x3a..0x3c].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(patched[0x3c..0x3e].try_into().unwrap()) as usize;
        let mut grown = false;
        for index in 0..shnum {
            let at = shoff + index * shentsize;
            let sh_type = u32::from_le_bytes(patched[at + 4..at + 8].try_into().unwrap());
            let sh_offset = u64::from_le_bytes(patched[at + 24..at + 32].try_into().unwrap());
            if sh_type == 7 && sh_offset <= desc_at as u64 {
                let size = desc_at as u64 + descsz as u64 - sh_offset;
                patched[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
                grown = true;
            }
        }
        assert!(grown, "{case}: the build-id note section grows");
        let path = d.join(format!("build-id-{case}.so"));
        std::fs::write(&path, &patched).unwrap();
        // The descriptor must really be present: an out-of-range
        // descriptor errors in the note parser instead of exercising
        // the length cap. Extend only, never truncate (a zero
        // descriptor must not cut the tables behind it).
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let want = (desc_at as u64 + descsz as u64).max(original.len() as u64);
        file.set_len(want).unwrap();
        drop(file);

        let id = identify(&path);
        assert_eq!(
            id.kind,
            IdentityKind::Sha256,
            "{case}: a {descsz}-byte build-id is not a GNU build-id identity"
        );
        assert!(id.reusable, "{case}: the SHA-256 fallback stays reusable");
        assert_eq!(id.value, id.sha256, "{case}: the value is the digest");
        assert_eq!(id.value.as_deref().unwrap().len(), 64);
        let note = id.note.as_deref().unwrap_or("");
        assert!(
            note.contains("expected 1..=64"),
            "{case}: the fallback names the length cap, not a parser error: {note:?}"
        );
    }
}

#[test]
fn self_mapped_fallback_reports_inconclusive_on_stat_errors() {
    // A fd whose metadata cannot be read (EBADF here): the probe's
    // `false` answers are untrustworthy, so the fallback is
    // inconclusive (disclosed) rather than agreeing. A high fd
    // number is deterministically closed (`-1` trips the
    // `OwnedFd` constructor assert); the file is forgotten, never
    // closed, and only stat-like calls touch it.
    let bad = unsafe { std::fs::File::from_raw_fd(987_654) };
    assert!(bad.metadata().is_err(), "the bad fd must fail metadata");
    let key = ObjectKey {
        device: Device { major: 0, minor: 0 },
        inode: 0,
    };
    let mut budget = UnboundedProbeBudget;
    assert_eq!(
        self_mapped_fallback_detailed(&bad, key, &mut budget, &KernelSelfMappingProbe),
        SelfMappedFallback::Inconclusive,
        "a stat failure leaves the maps rendering unproven"
    );
    std::mem::forget(bad);

    // Control: a real file on a working filesystem never reports
    // inconclusive from the live probe.
    let d = tmpdir("identity-fallback-control");
    let path = d.join("plain.so");
    std::fs::write(&path, "p11scope-fallback-control").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert_ne!(
        self_mapped_fallback_detailed(&file, key, &mut budget, &KernelSelfMappingProbe),
        SelfMappedFallback::Inconclusive,
        "a statable file decides (agree or split), never inconclusive"
    );
}

/// Fifty gibibytes, sparse: the hostile shape is a valid ELF header
/// over a file no observer could retain whole.
const FIFTY_GIB: u64 = 50 * 1024 * 1024 * 1024;

/// Retention bound mirrored from the crate: the exact-note tests pin
/// this value, so a drift fails loudly here instead of silently.
const RETENTION: u64 = 128 * 1024 * 1024;

/// A positioned reader over `file` that counts every byte it serves.
fn counting_reader<'a>(
    file: &'a std::fs::File,
    total: &'a std::cell::Cell<u64>,
) -> impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize> + 'a {
    move |_, bytes, offset| {
        let read = file.read_at(bytes, offset)?;
        total.set(total.get() + read as u64);
        Ok(read)
    }
}

/// Probe bytes the bounds probe moves for `bytes` (complete header):
/// 64 for the header, the section table when one is named, section 0
/// for extended counts.
fn probe_bytes_for(bytes: &[u8]) -> u64 {
    let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap());
    let shentsize = u16::from_le_bytes(bytes[58..60].try_into().unwrap()) as u64;
    let shnum = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as u64;
    let mut total = 64u64;
    if (phnum == 0xffff || shnum == 0) && shoff != 0 && shentsize == 64 {
        total += 64;
    }
    if shoff != 0 && shnum > 0 {
        total += shnum * shentsize;
    }
    total
}

#[test]
fn bounded_inspect_caps_retention_with_an_exact_note() {
    let d = tmpdir("identity-bounded-200m");
    let so = cc_provider(&d, "provider.so");
    let original = std::fs::read(&so).unwrap();
    let probe = probe_bytes_for(&original);
    let path = d.join("grown.so");
    std::fs::write(&path, &original).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(200 * 1024 * 1024).unwrap();

    let total = std::cell::Cell::new(0u64);
    let bounded =
        inspect_file_with_reader_bounded(&file, counting_reader(&file, &total), INSPECT_REGISTRY)
            .unwrap();
    // Retention is exact: the probe plus one capped prefix plus the
    // single over-cap witness byte (the read takes cap + 1 so growth
    // surfaces as over-cap instead of sizing from stat), and the note
    // names both numbers (a raised, lowered, or removed cap changes
    // one of them).
    assert_eq!(
        total.get(),
        RETENTION + probe + 1,
        "the bounded proof moves the probe plus exactly one retention plus its witness byte"
    );
    assert_eq!(bounded.file_len, 200 * 1024 * 1024);
    assert_eq!(
        bounded.inspected.identity.note.as_deref(),
        Some("prefix proof only: 134217728 of 209715200 bytes retained; identity unproven"),
        "the unavailable identity names the exact retention"
    );
    assert_eq!(bounded.inspected.identity.kind, IdentityKind::Unavailable);
    assert!(!bounded.inspected.identity.reusable);
    // The tables land early, so the exports answer from the prefix
    // is authoritative — and the real export is a sound positive.
    assert!(bounded.exports_authoritative);
    assert_eq!(bounded.partial_reason(), None);
    assert!(
        bounded
            .inspected
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetFunctionList"),
        "the prefix proves the real export: {:?}",
        bounded.inspected.exports
    );
}

#[test]
fn bounded_inspect_refuses_non_elf_before_any_retention() {
    let d = tmpdir("identity-bounded-magic");
    let path = d.join("magic-only.so");
    std::fs::write(&path, [0x7fu8, b'E', b'L', b'F', 0, 0, 0, 0]).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(FIFTY_GIB).unwrap();

    // ELF magic over zeros: the header probe refuses after its own
    // 64 bytes, before any prefix retention starts.
    let total = std::cell::Cell::new(0u64);
    let error =
        inspect_file_with_reader_bounded(&file, counting_reader(&file, &total), INSPECT_REGISTRY)
            .expect_err("magic over zeros is not an ELF object");
    assert!(
        error.contains("not parseable"),
        "the refusal names the format: {error}"
    );
    assert_eq!(
        total.get(),
        64,
        "a refused file moves only the header probe"
    );
}

#[test]
fn bounded_inspect_proves_a_fifty_gigabyte_prefix() {
    let d = tmpdir("identity-bounded-50g");
    let so = cc_provider(&d, "provider.so");
    let original = std::fs::read(&so).unwrap();
    let path = d.join("fifty.so");
    std::fs::write(&path, &original).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(FIFTY_GIB).unwrap();

    // The hostile shape completes on bounded memory: the tables land
    // early, so the prefix proves the export authoritatively while
    // the identity stays honestly unavailable.
    let total = std::cell::Cell::new(0u64);
    let bounded =
        inspect_file_with_reader_bounded(&file, counting_reader(&file, &total), INSPECT_REGISTRY)
            .unwrap();
    assert_eq!(bounded.file_len, FIFTY_GIB);
    assert_eq!(
        bounded.inspected.identity.note.as_deref(),
        Some("prefix proof only: 134217728 of 53687091200 bytes retained; identity unproven"),
    );
    assert!(bounded.exports_authoritative);
    assert!(
        bounded
            .inspected
            .exports
            .iter()
            .any(|(name, _)| name == "C_GetFunctionList"),
        "the fifty-gigabyte prefix proves the real export"
    );
    assert!(
        total.get() <= RETENTION + 2 * 1024 * 1024,
        "fifty gibibytes in, ~one retention out: {}",
        total.get()
    );
}

#[test]
fn bounded_inspect_marks_sectionless_dynamic_files_partial() {
    let d = tmpdir("identity-bounded-sectionless");
    let so = cc_provider(&d, "provider.so");
    let mut bytes = std::fs::read(&so).unwrap();
    // Drop the section table from the header: the parser still sees
    // the segments (notes, dynamic) but no dynamic symbol table.
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let path = d.join("sectionless.so");
    std::fs::write(&path, &bytes).unwrap();

    let file = open_object(&path).unwrap();
    let legacy = inspect_file_with_reader_exporting(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        INSPECT_REGISTRY,
    )
    .unwrap();
    let bounded = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        INSPECT_REGISTRY,
    )
    .unwrap();
    // Same bytes, same identity — but the empty exports answer is
    // partial (the section-driven walk cannot see segment-side
    // dynamic symbols), never a negative.
    assert_eq!(bounded.inspected.identity, legacy.identity);
    assert!(bounded.inspected.exports.is_empty());
    assert!(
        !bounded.exports_authoritative,
        "a section-less dynamic file proves no exports negative"
    );
    assert_eq!(
        bounded.partial_reason().as_deref(),
        Some(
            "whole bytes retained but no dynamic symbol table found in them; \
             segment-side exports are unproven"
        ),
    );
}

#[test]
fn bounded_inspect_matches_legacy_on_small_files() {
    let d = tmpdir("identity-bounded-parity");
    let so = cc_provider(&d, "provider.so");
    for path in [so, PathBuf::from("/proc/self/exe")] {
        let file = open_object(&path).unwrap();
        let legacy = inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            INSPECT_REGISTRY,
        )
        .unwrap();
        let bounded = inspect_file_with_reader_bounded(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            INSPECT_REGISTRY,
        )
        .unwrap();
        assert_eq!(bounded.inspected.identity, legacy.identity, "{path:?}");
        assert_eq!(bounded.inspected.abi, legacy.abi, "{path:?}");
        assert_eq!(
            bounded.inspected.executable_ranges, legacy.executable_ranges,
            "{path:?}"
        );
        assert_eq!(bounded.inspected.exports, legacy.exports, "{path:?}");
        assert_eq!(
            bounded.inspected.getter_present, legacy.getter_present,
            "{path:?}"
        );
        assert_eq!(
            bounded.inspected.witness_fault, legacy.witness_fault,
            "{path:?}"
        );
        assert_eq!(
            bounded.inspected.function_starts, legacy.function_starts,
            "{path:?}"
        );
        assert_eq!(
            bounded.exports_authoritative, !legacy.witness_fault,
            "{path:?}"
        );
        assert_eq!(
            bounded.partial_reason().is_none(),
            bounded.exports_authoritative,
            "{path:?}"
        );
    }
}

#[test]
fn bounded_inspect_growth_during_read_falls_back_to_prefix() {
    use std::cell::Cell;
    let d = tmpdir("identity-bounded-growth");
    let so = cc_provider(&d, "provider.so");
    // Read-write: the growing reader extends the same inode mid-read.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&so)
        .unwrap();
    let grown = Cell::new(false);
    let reader = |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
        if !grown.get() {
            grown.set(true);
            file.set_len(50 * 1024 * 1024 * 1024).unwrap();
        }
        file.read_at(bytes, offset)
    };
    // The growth lands synchronously inside the first read call, so
    // the pre-read length is small and the over-cap outcome is
    // deterministic: the held prefix proves, and the gap names the
    // growth instead of sizing from either stat.
    let bounded = inspect_file_with_reader_bounded(&file, reader, INSPECT_REGISTRY).unwrap();
    assert!(bounded.grew);
    assert_eq!(bounded.inspected.identity.kind, IdentityKind::Unavailable);
    let note = bounded.inspected.identity.note.as_deref().unwrap();
    assert!(note.contains("grew past"), "growth is named: {note}");
    assert!(bounded.exports_authoritative);
    assert!(!bounded.inspected.exports.is_empty());
    assert_eq!(
        bounded.partial_reason(),
        None,
        "an authoritative prefix proof has no partial reason"
    );
}

#[test]
fn bounded_inspect_writer_thread_racing_read_stays_named() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let d = tmpdir("identity-bounded-race");
    let so = cc_provider(&d, "provider.so");
    // The writer hammers the length for the whole read; the exact
    // interleaving is scheduling, but every outcome is a named gap
    // or a whole proof — the retention never follows the growth.
    // (The injected-reader twin above pins the exact mechanics.)
    let done = Arc::new(AtomicBool::new(false));
    let iterations = Arc::new(AtomicUsize::new(0));
    let writer = {
        let done = Arc::clone(&done);
        let iterations = Arc::clone(&iterations);
        let handle = std::fs::OpenOptions::new().write(true).open(&so).unwrap();
        std::thread::spawn(move || {
            let mut big = false;
            while !done.load(Ordering::Relaxed) {
                big = !big;
                let len = if big {
                    50 * 1024 * 1024 * 1024
                } else {
                    51 * 1024 * 1024 * 1024
                };
                if handle.set_len(len).is_err() {
                    break;
                }
                iterations.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    // Wait until the writer is hot: the read must overlap live
    // hammering (a 15 KiB read otherwise finishes before thread
    // startup and the race never happens). From here the file only
    // ever reads 50+ GiB, so the capped read deterministically hits
    // over-cap and proves the held prefix.
    while iterations.load(Ordering::Relaxed) < 50 {
        std::thread::yield_now();
    }
    let file = std::fs::OpenOptions::new().read(true).open(&so).unwrap();
    let outcome = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        INSPECT_REGISTRY,
    );
    done.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    match outcome {
        Ok(bounded) => {
            assert!(
                !bounded.inspected.exports.is_empty(),
                "the held prefix proves"
            );
            if bounded.grew {
                let note = bounded.inspected.identity.note.as_deref().unwrap();
                assert!(note.contains("grew past"), "growth is named: {note}");
            }
        }
        Err(error) => assert!(
            error.contains("changed during read"),
            "a torn read names itself: {error}"
        ),
    }
}

#[test]
fn bounded_inspect_refuses_a_fifo_without_reading() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let d = tmpdir("identity-bounded-fifo");
    let path = d.join("pipe.so");
    // The temp dir persists across runs; a stale FIFO would fail mkfifo.
    let _ = std::fs::remove_file(&path);
    let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: mkfifo on a fresh temp path writes one node.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o644) };
    assert_eq!(rc, 0, "mkfifo failed: {rc}");
    // O_NONBLOCK: opening a FIFO read-only without a writer would
    // block forever; pread on it fails without blocking either way.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .unwrap();
    let error = inspect_file_with_reader_bounded(
        &file,
        |file, bytes, offset| file.read_at(bytes, offset),
        INSPECT_REGISTRY,
    )
    .unwrap_err();
    assert!(
        error.contains("not a regular file"),
        "a FIFO refuses by type: {error}"
    );
}
