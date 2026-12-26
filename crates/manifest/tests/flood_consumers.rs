//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! One killing test per duplicate-flood consumer: a name with 17
//! twins (one past the per-name bound of 16) refuses with the same
//! named gap on every export path — whole and scattered proofs,
//! both raw-scan arms, and all three inspect arms. The snapshot
//! path and the ranged raw-scan arm are pinned in `elf.rs`; the
//! DT_NEEDED caps are pinned in `ranged.rs`.
use p11scope_manifest::identity::{
    inspect_file_with_reader_bounded, inspect_file_with_reader_exporting,
    inspect_scattered_with_reader,
};
use scopekit_elf::{read_export_facts, read_raw_scan_facts_bounded_with_reader};
use scopekit_heldfile::open_object;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One open's proof under a fresh meter (the spend is tallied, unused).
fn metered<R>(proof: impl FnOnce(&mut scopekit_elf::ProofMeter) -> R) -> R {
    scopekit_elf::ProofMeter::tallied(proof).0
}

const DUPLICATE_FLOOD_REFUSAL: &str =
    "duplicate export flood past the per-name bound; exports unproven";
/// Past the 128 MiB retention, so the length dispatch routes to the
/// scattered proof while the tables stay early: the fetch reads them
/// through positioned reads, never a whole-file mapping.
const SCATTERED_LEN: u64 = 129 * 1024 * 1024;

fn cc_so(dir: &Path, name: &str, source: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("{name}.so"));
    std::fs::write(&c, source).unwrap();
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&c)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn section_table(bytes: &[u8]) -> (usize, usize, usize) {
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4], 2, "fixture must be ELF64");
    (
        le_u64(bytes, 0x28).try_into().unwrap(),
        usize::from(le_u16(bytes, 0x3A)),
        usize::from(le_u16(bytes, 0x3C)),
    )
}

fn many_exports_source(count: usize) -> String {
    (0..count)
        .map(|i| format!("void fix4_export_{i:05}(void){{}}\n"))
        .collect()
}

/// Duplicate one dynsym definition over the table tail: `copies`
/// extra twins of the first definition, so the name matches
/// `copies + 1` times. Returns the duplicated name.
fn duplicate_dynsym_tail(path: &Path, copies: usize) -> String {
    use object::elf;
    let mut bytes = std::fs::read(path).unwrap();
    let (shoff, entsize, count) = section_table(&bytes);
    let mut dynsym_at = None;
    for index in 0..count {
        let at = shoff + index * entsize;
        let kind = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
        if kind == elf::SHT_DYNSYM {
            dynsym_at = Some(at);
            break;
        }
    }
    let at = dynsym_at.expect("fixture carries .dynsym");
    let off = u64::from_le_bytes(bytes[at + 24..at + 32].try_into().unwrap()) as usize;
    let size = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize;
    let entries = size / 24;
    assert!(entries > copies + 1, "dynsym holds the flood");
    let mut donor = None;
    for index in 1..entries {
        let entry = off + index * 24;
        let shndx = u16::from_le_bytes(bytes[entry + 6..entry + 8].try_into().unwrap());
        let kind = bytes[entry + 4] & 0xf;
        let defined = shndx != elf::SHN_UNDEF
            && (shndx < elf::SHN_LORESERVE || shndx == elf::SHN_XINDEX)
            && (kind == elf::STT_FUNC || kind == elf::STT_OBJECT);
        if defined {
            donor = Some(entry);
            break;
        }
    }
    let donor = donor.expect("fixture defines a symbol");
    let name_off = u32::from_le_bytes(bytes[donor..donor + 4].try_into().unwrap()) as usize;
    let link = u32::from_le_bytes(bytes[at + 40..at + 44].try_into().unwrap()) as usize;
    let str_at = shoff + link * entsize;
    let str_off = u64::from_le_bytes(bytes[str_at + 24..str_at + 32].try_into().unwrap()) as usize;
    let name_end = bytes[str_off + name_off..]
        .iter()
        .position(|byte| *byte == 0)
        .unwrap();
    let name = String::from_utf8(bytes[str_off + name_off..str_off + name_off + name_end].to_vec())
        .unwrap();
    let donor_bytes = bytes[donor..donor + 24].to_vec();
    for index in 0..copies {
        let at = off + (entries - 1 - index) * 24;
        bytes[at..at + 24].copy_from_slice(&donor_bytes);
    }
    std::fs::write(path, &bytes).unwrap();
    name
}

/// A small provider with 17 twins of one name: every export walk
/// that reaches the wanted name floods.
fn flooded(d: &Path, name: &str) -> (PathBuf, String) {
    let donor = cc_so(d, &format!("{name}-donor"), &many_exports_source(64));
    let path = d.join(format!("{name}.so"));
    std::fs::copy(&donor, &path).unwrap();
    let twin = duplicate_dynsym_tail(&path, 16);
    (path, twin)
}

fn read_at(file: &std::fs::File, bytes: &mut [u8], offset: u64) -> std::io::Result<usize> {
    file.read_at(bytes, offset)
}

#[test]
fn export_facts_whole_arm_refuses_duplicate_flood() {
    let d = tmp("flood-export-whole");
    let (path, twin) = flooded(&d, "whole");
    let wanted = [&*twin];
    let file = open_object(&path).unwrap();
    let error = metered(|m| read_export_facts(&file, &wanted, m)).unwrap_err();
    assert_eq!(error, DUPLICATE_FLOOD_REFUSAL);
    assert!(
        scopekit_elf::is_gate_refusal_reason(&error),
        "the scan caches the flood refusal: {error}"
    );
}

#[test]
fn export_facts_scattered_arm_refuses_duplicate_flood() {
    let d = tmp("flood-export-scattered");
    let (path, twin) = flooded(&d, "scattered");
    let wanted = [&*twin];
    // Sparse: no blocks, only the length routes the dispatch.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(SCATTERED_LEN)
        .unwrap();
    let file = open_object(&path).unwrap();
    assert_eq!(
        metered(|m| read_export_facts(&file, &wanted, m)).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
}

#[test]
fn raw_scan_bytes_arm_refuses_duplicate_flood() {
    let d = tmp("flood-raw-scan-bytes");
    let (path, twin) = flooded(&d, "rawscan");
    let wanted = [&*twin];
    let file = open_object(&path).unwrap();
    // The first positioned read faults, so the ranged fetch fails
    // and the dispatch falls back to the contiguous bytes arm; the
    // capped read then serves the real flooded bytes.
    let mut first = true;
    let seen = metered(|m| {
        read_raw_scan_facts_bounded_with_reader(
            &file,
            &wanted,
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            |file, bytes, offset| {
                if first {
                    first = false;
                    return Err(std::io::Error::other("torn fetch"));
                }
                file.read_at(bytes, offset)
            },
            m,
        )
    });
    assert_eq!(seen.unwrap_err(), DUPLICATE_FLOOD_REFUSAL);
}

#[test]
fn raw_scan_bytes_arm_returns_facts_on_clean_input() {
    // Control: the same fault-then-serve routing returns facts when
    // nothing floods, so the refusal above is the flood, not the arm.
    let d = tmp("flood-raw-scan-control");
    let provider = cc_so(&d, "clean", &many_exports_source(4));
    let wanted = ["fix4_export_00002"];
    let file = open_object(&provider).unwrap();
    let mut first = true;
    let seen = metered(|m| {
        read_raw_scan_facts_bounded_with_reader(
            &file,
            &wanted,
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            |file, bytes, offset| {
                if first {
                    first = false;
                    return Err(std::io::Error::other("torn fetch"));
                }
                file.read_at(bytes, offset)
            },
            m,
        )
    })
    .unwrap();
    assert!(
        seen.exports.iter().any(|(name, _)| name == wanted[0]),
        "bytes arm walks the wanted export"
    );
}

#[test]
fn inspect_bounded_arm_refuses_duplicate_flood() {
    let d = tmp("flood-inspect-bounded");
    let (path, twin) = flooded(&d, "bounded");
    let wanted = [&*twin];
    let file = open_object(&path).unwrap();
    assert_eq!(
        metered(|m| inspect_file_with_reader_bounded(&file, read_at, &wanted, m))
            .unwrap_err()
            .detail,
        DUPLICATE_FLOOD_REFUSAL
    );
}

#[test]
fn inspect_scattered_arm_refuses_duplicate_flood() {
    let d = tmp("flood-inspect-scattered");
    let (path, twin) = flooded(&d, "inscattered");
    let wanted = [&*twin];
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(SCATTERED_LEN)
        .unwrap();
    let file = open_object(&path).unwrap();
    assert_eq!(
        metered(|m| inspect_scattered_with_reader(&file, read_at, &wanted, SCATTERED_LEN, m))
            .unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
}

#[test]
fn inspect_exporting_arm_refuses_duplicate_flood() {
    let d = tmp("flood-inspect-exporting");
    let (path, twin) = flooded(&d, "exporting");
    let wanted = [&*twin];
    let file = open_object(&path).unwrap();
    assert_eq!(
        inspect_file_with_reader_exporting(&file, read_at, &wanted).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
}
