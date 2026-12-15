//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Entry-point binding and visibility decoys: a loader-invisible
//! entry point is unproven, never an authoritative positive.
use super::*;

/// A provider whose `C_GetFunctionList` entry carries `info`/`other`
/// (`None` keeps the linked byte): binding/visibility decoys for the
/// whitelist predicate. Returns the patched path.
fn binding_decoy(dir: &Path, file: &str, info: Option<u8>, other: Option<u8>) -> PathBuf {
    let provider = cc_so_with(dir, "provider", provider_source(), &[]);
    let original = std::fs::read(&provider).unwrap();
    let at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the entry point");
    let mut patched = original.clone();
    if let Some(info) = info {
        patched[at + 4] = info;
    }
    if let Some(other) = other {
        patched[at + 5] = other;
    }
    let path = dir.join(file);
    std::fs::write(&path, &patched).unwrap();
    path
}

/// Devin 2 (fix4 ruling A): a LOCAL entry point is loader-invisible,
/// so the export answer is UNPROVEN, never an authoritative
/// positive. The loader oracle anchors the shape.
#[test]
fn local_binding_entry_point_is_unproven() {
    let d = tmp("elf-hash-local-bind");
    let path = binding_decoy(&d, "local.so", Some(0x02), None);
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader does not resolve the LOCAL entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a LOCAL symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "a loader-invisible present name doubts, never a miss"
    );
}

/// Devin 2 (fix4 ruling A): a HIDDEN entry point is
/// loader-invisible: UNPROVEN, never authoritative.
#[test]
fn hidden_visibility_entry_point_is_unproven() {
    let d = tmp("elf-hash-hidden-vis");
    let path = binding_decoy(&d, "hidden.so", None, Some(2));
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader does not resolve the HIDDEN entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a HIDDEN symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "a loader-invisible present name doubts, never a miss"
    );
}

/// Devin 2 (fix4 ruling A): a zero-value entry point is
/// loader-invisible: UNPROVEN, never authoritative.
#[test]
fn zero_value_entry_point_is_unproven() {
    let d = tmp("elf-hash-zero-value");
    let provider = cc_so_with(&d, "provider", provider_source(), &[]);
    let original = std::fs::read(&provider).unwrap();
    let at = dynsym_entry_at(&original, "C_GetFunctionList").expect("the entry point");
    let mut patched = original.clone();
    patched[at + 8..at + 16].copy_from_slice(&0u64.to_le_bytes());
    let path = d.join("zero-value.so");
    std::fs::write(&path, &patched).unwrap();
    assert!(
        !loader_resolves(&path, "C_GetFunctionList"),
        "the loader does not resolve the zero-value entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
    assert!(
        bounded.inspected.exports.is_empty(),
        "a zero-value symbol is not counted as an export"
    );
    assert!(
        !bounded.exports_authoritative,
        "a loader-invisible present name doubts, never a miss"
    );
}

/// Positive control for the binding rule: WEAK resolves like
/// GLOBAL and stays an authoritative positive.
#[test]
fn weak_binding_entry_point_stays_authoritative() {
    let d = tmp("elf-hash-weak-bind");
    let path = binding_decoy(&d, "weak.so", Some(0x22), None);
    assert!(
        loader_resolves(&path, "C_GetFunctionList"),
        "the loader resolves the WEAK entry point"
    );
    let file = std::fs::File::open(&path).unwrap();
    let bounded = metered(|m| {
        inspect_file_with_reader_bounded(&file, plain_reader(), &["C_GetFunctionList"], m)
    })
    .unwrap();
    assert_eq!(
        bounded.inspected.exports.len(),
        1,
        "a WEAK symbol counts as an export"
    );
    assert!(
        bounded.exports_authoritative,
        "a resolving WEAK entry point stays authoritative"
    );
}
