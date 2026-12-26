//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Hash-proof twins: found-but-unresolved names doubt, and the
//! metadata-only raw-scan fast path skips the exports proof.
use super::*;

/// Test-local bucket hashes (System V `elf_hash`, GNU `dl_new_hash`):
/// they only choose which words to patch, while the crate resolves
/// independently — a wrong hash here patches dead words and the
/// assertions below fail.
fn bucket_hashes(name: &[u8]) -> (u32, u32) {
    let mut sysv = 0u32;
    for byte in name {
        sysv = sysv.wrapping_mul(16).wrapping_add(u32::from(*byte));
        let high = sysv & 0xf000_0000;
        sysv ^= high | (high >> 24);
    }
    let mut gnu = 5381u32;
    for byte in name {
        gnu = gnu.wrapping_mul(33).wrapping_add(u32::from(*byte));
    }
    (sysv, gnu)
}

#[test]
fn found_but_hash_unresolved_names_are_unproven() {
    let d = tmp("elf-found-unresolved");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    // Control: the intact fixture resolves authoritatively.
    let file = std::fs::File::open(&provider).unwrap();
    let (exports, authoritative) =
        metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m)).unwrap();
    assert_eq!(exports.len(), 1, "the control resolves");
    assert!(authoritative, "the control is authoritative");
    // Break every present hash form's lookup path while the section
    // tables stay intact and agreeing: a zeroed SysV bucket, cleared
    // GNU bloom bits. The loader cannot resolve the name either;
    // the pin is the proof's semantics, not the loader's.
    let (sysv_hash, gnu_hash) = bucket_hashes(b"C_GetFunctionList");
    let mut patched = original.clone();
    let mut broke = 0u32;
    if let Some(index) = section_index(&patched, elf::SHT_HASH) {
        let (_, off, _, _, _) = section_entry(&patched, index);
        let at = off as usize;
        let nbucket = u32::from_le_bytes(patched[at..at + 4].try_into().unwrap()) as usize;
        let bucket = at + 8 + 4 * (sysv_hash as usize % nbucket);
        patched[bucket..bucket + 4].copy_from_slice(&0u32.to_le_bytes());
        broke += 1;
    }
    if let Some(index) = section_index(&patched, elf::SHT_GNU_HASH) {
        let (_, off, _, _, _) = section_entry(&patched, index);
        let at = off as usize;
        let words = u32::from_le_bytes(patched[at + 8..at + 12].try_into().unwrap()) as usize;
        let shift = u32::from_le_bytes(patched[at + 12..at + 16].try_into().unwrap());
        let word_at = at + 16 + 8 * ((gnu_hash as usize / 64) % words);
        let mut word = u64::from_le_bytes(patched[word_at..word_at + 8].try_into().unwrap());
        word &= !(1u64 << (u64::from(gnu_hash) & 63));
        word &= !(1u64 << (u64::from(gnu_hash >> shift) & 63));
        patched[word_at..word_at + 8].copy_from_slice(&word.to_le_bytes());
        broke += 1;
    }
    assert!(broke > 0, "the fixture links a hash table");
    let path = d.join("unresolved.so");
    std::fs::write(&path, &patched).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let (exports, authoritative) =
        metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m)).unwrap();
    assert_eq!(exports.len(), 1, "the section walk still finds it");
    assert!(
        !authoritative,
        "a found name no hash form resolves is unproven"
    );
}

#[test]
fn raw_scan_metadata_only_skips_the_exports_proof_on_the_fast_path() {
    // A 20 MiB file with disagreeing views and no names wanted: the
    // metadata-only answer still moves the tables (kilobytes), never
    // the file — the exports proof is vacuous, so requiring it would
    // decline into a 20 MiB contiguous read.
    let d = tmp("elf-raw-scan-metadata-disagree");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let dynamic = section_index(&original, elf::SHT_DYNAMIC).expect("fixture has a dynamic");
    let (_, dyn_off, dyn_len, _, _) = section_entry(&original, dynamic);
    let mut patched = original.clone();
    let mut retargeted = false;
    let mut at = dyn_off as usize;
    while at + 16 <= dyn_off as usize + dyn_len as usize {
        let tag = i64::from_le_bytes(patched[at..at + 8].try_into().unwrap());
        if tag == 0 {
            break;
        }
        if tag == 6 {
            patched[at + 8..at + 16].copy_from_slice(&0u64.to_le_bytes());
            retargeted = true;
            break;
        }
        at += 16;
    }
    assert!(retargeted, "the fixture links a DT_SYMTAB");
    patched.extend_from_slice(&vec![0u8; 20 * 1024 * 1024]);
    let path = d.join("disagree-padded.so");
    std::fs::write(&path, &patched).unwrap();
    let file = scopekit_heldfile::open_object(&path).unwrap();
    let mut moved = 0u64;
    let seen = metered(|m| {
        read_raw_scan_facts_bounded_with_reader(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            |file, buf, offset| {
                let read = file.read_at(buf, offset)?;
                moved = moved.saturating_add(read as u64);
                Ok(read)
            },
            m,
        )
    })
    .unwrap();
    assert!(seen.exports.is_empty(), "no names wanted, none found");
    assert!(
        moved < 1024 * 1024,
        "moved {moved} of {}: metadata moves tables, not the file",
        patched.len()
    );
}

#[test]
fn mismatched_dynamic_symtab_doubts() {
    let d = tmp("elf-dynamic-mismatch");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    // Retarget DT_SYMTAB at file offset 0: the section walk still
    // finds the export in the intact section table, but the views
    // disagree, so any miss would be unproven.
    let dynamic = section_index(&original, elf::SHT_DYNAMIC).expect("fixture has a dynamic");
    let (_, dyn_off, dyn_len, _, _) = section_entry(&original, dynamic);
    let mut patched = original.clone();
    let mut retargeted = false;
    let mut at = dyn_off as usize;
    while at + 16 <= dyn_off as usize + dyn_len as usize {
        let tag = i64::from_le_bytes(patched[at..at + 8].try_into().unwrap());
        if tag == 0 {
            break;
        }
        if tag == 6 {
            patched[at + 8..at + 16].copy_from_slice(&0u64.to_le_bytes());
            retargeted = true;
            break;
        }
        at += 16;
    }
    assert!(retargeted, "the fixture links a DT_SYMTAB");
    let path = d.join("mismatch.so");
    std::fs::write(&path, &patched).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let (exports, authoritative) =
        metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m)).unwrap();
    assert_eq!(exports.len(), 1, "the section walk still finds it");
    assert!(
        !authoritative,
        "disagreeing section and segment views doubt"
    );
}

#[test]
fn agreement_holds_for_both_hash_styles() {
    // No-regression control: ordinary dynamic files agree through
    // either hash table and keep their authoritative negatives.
    let d = tmp("elf-hash-styles");
    let build = |name: &str, style: Option<&str>| {
        let c = d.join(format!("{name}.c"));
        let so = d.join(format!("{name}.so"));
        std::fs::write(&c, provider_source()).unwrap();
        let mut command = Command::new("gcc");
        command.args(["-shared", "-fPIC", "-o"]).arg(&so).arg(&c);
        if let Some(style) = style {
            command.arg(format!("-Wl,--hash-style={style}"));
        }
        assert!(command.status().unwrap().success(), "gcc {name}");
        so
    };
    let tags = |bytes: &[u8]| {
        let dynamic = section_index(bytes, elf::SHT_DYNAMIC).expect("a dynamic section");
        let (_, dyn_off, dyn_len, _, _) = section_entry(bytes, dynamic);
        let mut tags = Vec::new();
        let mut at = dyn_off as usize;
        while at + 16 <= dyn_off as usize + dyn_len as usize {
            let tag = i64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            if tag == 0 {
                break;
            }
            tags.push(tag);
            at += 16;
        }
        tags
    };
    for (name, style, want_hash, want_gnu) in [
        ("provider-sysv", Some("sysv"), true, false),
        ("provider-gnu", Some("gnu"), false, true),
        ("provider-both", Some("both"), true, true),
    ] {
        let path = build(name, style);
        let bytes = std::fs::read(&path).unwrap();
        let tags = tags(&bytes);
        assert_eq!(
            tags.contains(&4),
            want_hash,
            "{name} carries the SysV hash entry"
        );
        assert_eq!(
            tags.contains(&0x6ffffef5),
            want_gnu,
            "{name} carries the GNU hash entry"
        );
        let file = std::fs::File::open(&path).unwrap();
        let (exports, authoritative) =
            metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m)).unwrap();
        assert_eq!(exports.len(), 1);
        assert!(authoritative, "{name} agrees and proves");
        let (missing, authoritative) =
            metered(|m| exports_matching_bounded(&file, &["no_such_export_xyz"], m)).unwrap();
        assert!(missing.is_empty());
        assert!(authoritative, "{name} proves its negatives");
    }
    // A real system binary proves its negative too.
    let file = std::fs::File::open("/bin/true").unwrap();
    let (missing, authoritative) =
        metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m)).unwrap();
    assert!(missing.is_empty());
    assert!(authoritative, "a real dynamic file proves its negative");
}
