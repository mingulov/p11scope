//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Over-cap reads against a moving file: a rewrite refuses as torn,
//! growth that settles keeps its prefix proof, perpetual motion
//! refuses — the closing pin re-validates the retained head.
use p11scope_manifest::elf::MAX_BOUNDED_PROOF_BYTES;
use p11scope_manifest::identity::{ProofGapReason, inspect_file_with_reader_bounded};
use std::cell::Cell;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
use std::process::Command;

/// One open's proof under a fresh meter (the spend is tallied, unused).
fn metered<R>(proof: impl FnOnce(&mut p11scope_manifest::elf::ProofMeter) -> R) -> R {
    p11scope_manifest::elf::ProofMeter::tallied(proof).0
}

const WANTED: &[&str] = &["C_GetFunctionList"];

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An over-cap prefix rewritten mid-read refuses as torn: the first
/// chunk retains the provider tables, then the head becomes a valid
/// non-provider ELF, and the closing pin — which runs before the
/// over-cap return too — refuses the mixed proof input by name
/// instead of proving exports from dead bytes.
#[test]
fn overcap_prefix_rewritten_mid_read_refuses_as_torn() {
    let d = tmpdir("overcap-rewritten");
    let build = |name: &str, source: &str| {
        let src = d.join(format!("{name}.c"));
        std::fs::write(&src, source).unwrap();
        let so = d.join(format!("{name}.so"));
        let ok = Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success();
        assert!(ok, "gcc failed for {name}");
        std::fs::read(&so).unwrap()
    };
    let provider = build(
        "provider",
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    );
    let plain = build("plain", "unsigned long nothing_here(void){return 1;}\n");
    let path = d.join("grown.so");
    std::fs::write(&path, &provider).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(MAX_BOUNDED_PROOF_BYTES + 1024).unwrap();
    let rewritten = Cell::new(false);
    let error = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
                // The bounds probe reads small headers up front; the
                // rewrite lands once the capped read reaches the second
                // megabyte chunk, so the retained first chunk holds the
                // provider tables the file no longer contains.
                if !rewritten.get() && offset >= 1024 * 1024 {
                    rewritten.set(true);
                    file.write_at(&plain, 0).unwrap();
                }
                file.read_at(bytes, offset)
            },
            WANTED,
            m,
        )
    })
    .unwrap_err();
    assert!(rewritten.get(), "the rewrite landed mid-read");
    assert!(
        error.contains("file changed during read"),
        "torn reads refuse by name: {error}"
    );
}

/// Growth that settles keeps its prefix proof: the file extends
/// once mid-sweep, the closing pin trips, the retained head
/// re-validates byte for byte against the now-stable file, and the
/// prefix stands with `grew` set — the sectionless tables still
/// doubt, but the head itself is proven intact.
#[test]
fn overcap_growth_then_settled_keeps_prefix_proof() {
    let d = tmpdir("overcap-settled");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let mut bytes = std::fs::read(&so).unwrap();
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let path = d.join("sectionless-settling.so");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let original_len = file.metadata().unwrap().len();
    let grown = Cell::new(false);
    // The capped sweep reads offset zero with a megabyte buffer
    // once; the re-validation re-reads it once more. Two visits
    // prove the pin tripped mid-sweep and the head re-validated —
    // growth before the sweep would show one.
    let head_reads = Cell::new(0u32);
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
                // Past the bounds probe (its reads end within the
                // original file): the capped sweep's first megabyte
                // buffer trips the pin once, then the file sits still
                // for the re-validation and the scattered pass.
                if offset == 0 && bytes.len() >= 1024 * 1024 {
                    head_reads.set(head_reads.get() + 1);
                }
                if !grown.get() && offset.saturating_add(bytes.len() as u64) > original_len {
                    grown.set(true);
                    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
                }
                file.read_at(bytes, offset)
            },
            WANTED,
            m,
        )
    })
    .unwrap();
    assert!(grown.get(), "the growth landed mid-sweep");
    assert_eq!(
        head_reads.get(),
        2,
        "the sweep and its re-validation both read the head"
    );
    assert!(bounded.grew, "the settled growth keeps its marker");
    assert!(!bounded.exports_authoritative);
    let reason = bounded.partial_reason().unwrap();
    assert!(
        reason.contains("prefix proof only:"),
        "the prefix story stands: {reason}"
    );
    assert_eq!(
        bounded.gap_reason(),
        Some(ProofGapReason::ScatteredDoubt),
        "the settled scattered pass doubts the missing sections: {reason}"
    );
}

/// Growth that never settles refuses as torn: the file extends on
/// every read, so the retained head has no stable generation to
/// re-validate against — not even an intact head proves from a
/// file that will not sit still.
#[test]
fn overcap_perpetual_growth_refuses_as_torn() {
    let d = tmpdir("overcap-perpetual");
    let src = d.join("provider.c");
    std::fs::write(
        &src,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
    )
    .unwrap();
    let so = d.join("provider.so");
    assert!(
        Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let path = d.join("perpetual.so");
    std::fs::write(&path, std::fs::read(&so).unwrap()).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let next_len = Cell::new(50 * 1024 * 1024 * 1024);
    let error = metered(|m| {
        inspect_file_with_reader_bounded(
            &file,
            |file: &std::fs::File, bytes: &mut [u8], offset: u64| {
                // Every read extends: the head bytes stay intact (pure
                // extension), but no two pins ever agree.
                file.set_len(next_len.get()).unwrap();
                next_len.set(next_len.get() + 1024 * 1024 * 1024);
                file.read_at(bytes, offset)
            },
            WANTED,
            m,
        )
    })
    .unwrap_err();
    assert!(
        error.contains("file changed during read"),
        "perpetual motion refuses by name: {error}"
    );
}
