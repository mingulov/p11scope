//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Split-view DT_NEEDED pins: contiguous names refuse when the
//! section and dynamic-segment string views disagree.
use super::*;

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A small synthesized object with split string views: the section
/// `.dynstr` names `libsection.so` at the `DT_NEEDED` offset while
/// the `DT_STRTAB` view names `dynamic_name` there. With
/// `split=false` both views share the section strings (the agreed
/// control). Small enough for the contiguous NEEDED path.
fn write_needed_views(dir: &Path, name: &str, dynamic_name: &str, split: bool) -> PathBuf {
    const VBASE: u64 = 0x400_000;
    const CODE_OFF: u64 = 0x1000;
    const DYN_OFF: u64 = 0x2000;
    const DYN_LEN: u64 = 112;
    const SH_OFF: u64 = 0x2100;
    const SYM_OFF: u64 = 0x2300;
    const STR_OFF: u64 = 0x2400;
    const STR2_OFF: u64 = 0x2500;
    const HASH_OFF: u64 = 0x2600;
    const SHSTR_OFF: u64 = 0x2700;
    let va = |off: u64| VBASE + off;
    let mut section_str = b"\0C_GetFunctionList\0".to_vec();
    let needed_at = section_str.len() as u64;
    section_str.extend_from_slice(b"libsection.so\0");
    let mut dynamic_str = b"\0C_GetFunctionList\0".to_vec();
    assert_eq!(dynamic_str.len() as u64, needed_at);
    dynamic_str.extend_from_slice(dynamic_name.as_bytes());
    dynamic_str.push(0);
    let strtab_off = if split { STR2_OFF } else { STR_OFF };
    let strsz = if split {
        dynamic_str.len() as u64
    } else {
        section_str.len() as u64
    };
    let shstrtab = b"\0.dynsym\0.dynstr\0.hash\0.dynamic\0.shstrtab\0";
    let file_len = SHSTR_OFF + shstrtab.len() as u64;
    let mut head = vec![0u8; 64 + 4 * 56];
    head[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut head, 16, 3);
    put16(&mut head, 18, 62);
    put32(&mut head, 20, 1);
    put64(&mut head, 32, 64);
    put64(&mut head, 40, SH_OFF);
    put16(&mut head, 52, 64);
    put16(&mut head, 54, 56);
    put16(&mut head, 56, 4);
    put16(&mut head, 58, 64);
    put16(&mut head, 60, 6);
    put16(&mut head, 62, 5);
    put32(&mut head, 64, 1);
    put32(&mut head, 68, 5);
    put64(&mut head, 72, 0);
    put64(&mut head, 80, VBASE);
    put64(&mut head, 88, VBASE);
    put64(&mut head, 96, 0x2000);
    put64(&mut head, 104, 0x2000);
    put64(&mut head, 112, 0x1000);
    put32(&mut head, 120, 1);
    put32(&mut head, 124, 6);
    put64(&mut head, 128, DYN_OFF);
    put64(&mut head, 136, va(DYN_OFF));
    put64(&mut head, 144, va(DYN_OFF));
    put64(&mut head, 152, file_len - DYN_OFF);
    put64(&mut head, 160, file_len - DYN_OFF);
    put64(&mut head, 168, 0x1000);
    put32(&mut head, 176, 2);
    put32(&mut head, 180, 6);
    put64(&mut head, 184, DYN_OFF);
    put64(&mut head, 192, va(DYN_OFF));
    put64(&mut head, 200, va(DYN_OFF));
    put64(&mut head, 208, DYN_LEN);
    put64(&mut head, 216, DYN_LEN);
    put64(&mut head, 224, 8);
    put32(&mut head, 232, 0x6474_e551);
    put32(&mut head, 236, 6);
    put64(&mut head, 280, 0x10);
    let mut sections = vec![0u8; 6 * 64];
    let section = |sections: &mut [u8],
                   index: usize,
                   name: u32,
                   stype: u32,
                   off: u64,
                   size: u64,
                   link: u32| {
        let at = index * 64;
        put32(sections, at, name);
        put32(sections, at + 4, stype);
        put64(sections, at + 16, va(off));
        put64(sections, at + 24, off);
        put64(sections, at + 32, size);
        put32(sections, at + 40, link);
    };
    section(&mut sections, 1, 1, 11, SYM_OFF, 48, 2);
    put32(&mut sections, 64 + 44, 1);
    put64(&mut sections, 64 + 56, 24);
    section(&mut sections, 2, 9, 3, STR_OFF, section_str.len() as u64, 0);
    section(&mut sections, 3, 17, 5, HASH_OFF, 20, 1);
    section(&mut sections, 4, 23, 6, DYN_OFF, DYN_LEN, 2);
    put64(&mut sections, 4 * 64 + 56, 16);
    section(&mut sections, 5, 32, 3, SHSTR_OFF, shstrtab.len() as u64, 0);
    let mut dynamic_bytes = vec![0u8; DYN_LEN as usize];
    let mut entry = |at: usize, tag: i64, value: u64| {
        dynamic_bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        dynamic_bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    };
    entry(0, 6, va(SYM_OFF));
    entry(16, 5, va(strtab_off));
    entry(32, 10, strsz);
    entry(48, 11, 24);
    entry(64, 4, va(HASH_OFF));
    entry(80, 1, needed_at);
    entry(96, 0, 0);
    let mut dynsym = vec![0u8; 48];
    dynsym[24..28].copy_from_slice(&1u32.to_le_bytes());
    dynsym[28] = 0x12;
    dynsym[30..32].copy_from_slice(&1u16.to_le_bytes());
    dynsym[32..40].copy_from_slice(&va(CODE_OFF).to_le_bytes());
    dynsym[40..48].copy_from_slice(&1u64.to_le_bytes());
    let mut hash = vec![0u8; 20];
    put32(&mut hash, 0, 1);
    put32(&mut hash, 4, 2);
    put32(&mut hash, 8, 1);
    let path = dir.join(name);
    let mut bytes = vec![0u8; file_len as usize];
    bytes[..head.len()].copy_from_slice(&head);
    bytes[CODE_OFF as usize] = 0xC3;
    bytes[DYN_OFF as usize..DYN_OFF as usize + dynamic_bytes.len()].copy_from_slice(&dynamic_bytes);
    bytes[SH_OFF as usize..SH_OFF as usize + sections.len()].copy_from_slice(&sections);
    bytes[SYM_OFF as usize..SYM_OFF as usize + 48].copy_from_slice(&dynsym);
    bytes[STR_OFF as usize..STR_OFF as usize + section_str.len()].copy_from_slice(&section_str);
    bytes[STR2_OFF as usize..STR2_OFF as usize + dynamic_str.len()].copy_from_slice(&dynamic_str);
    bytes[HASH_OFF as usize..HASH_OFF as usize + 20].copy_from_slice(&hash);
    bytes[SHSTR_OFF as usize..SHSTR_OFF as usize + shstrtab.len()].copy_from_slice(shstrtab);
    std::fs::write(&path, &bytes).unwrap();
    path
}

/// Devin 5 (fix4 ruling A): contiguous `DT_NEEDED` must prove the
/// dynamic-segment and section string views agree — a split view
/// refuses with its named gap instead of naming the section-view
/// decoy the loader never reads.
#[test]
fn contiguous_needed_split_view_refuses_instead_of_naming_the_decoy() {
    let d = tmp("elf-needed-split");
    let path = write_needed_views(&d, "needed-split.so", "libdynamic.so", true);
    // The loader reads the dynamic view, not the section view.
    let ldd = Command::new("ldd").arg(&path).output().unwrap();
    let ldd = String::from_utf8_lossy(&ldd.stdout);
    assert!(
        ldd.contains("libdynamic.so"),
        "the loader wants the dynamic-view name: {ldd}"
    );
    assert!(
        !ldd.contains("libsection.so"),
        "the loader never reads the section-view name: {ldd}"
    );
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
    assert!(
        error.contains("needed libraries are unproven"),
        "split views refuse by name: {error}"
    );
}

/// The agreed control for the split-view refusal: one shared string
/// table answers the name on the contiguous path.
#[test]
fn contiguous_needed_agreed_view_names_the_library() {
    let d = tmp("elf-needed-agreed");
    let path = write_needed_views(&d, "needed-agreed.so", "libsection.so", false);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap(),
        ["libsection.so"]
    );
}

fn patch_bytes(path: &Path, patches: &[(usize, &[u8])]) -> Vec<u8> {
    let mut bytes = std::fs::read(path).unwrap();
    for &(at, data) in patches {
        bytes[at..at + data.len()].copy_from_slice(data);
    }
    std::fs::write(path, &bytes).unwrap();
    bytes
}

/// B1: contiguous `DT_NEEDED` comes from the loader's `PT_DYNAMIC`
/// view. A split dynamic array (the `SHT_DYNAMIC` section and the
/// `PT_DYNAMIC` segment carry different `DT_NEEDED` entries) must
/// refuse instead of returning the section-view name.
#[test]
fn contiguous_needed_split_dynamic_array_refuses() {
    let d = tmp("elf-needed-split-array");
    let path = write_needed_views(&d, "needed-split-array.so", "libsection.so", false);
    // A second dynamic array in the padding at 0x1700 whose
    // DT_NEEDED entry points at offset 1 ("C_GetFunctionList") in
    // the shared strings; PT_DYNAMIC moves to it, SHT_DYNAMIC stays.
    let mut array = std::fs::read(&path).unwrap()[0x2000..0x2000 + 112].to_vec();
    array[80..88].copy_from_slice(&1i64.to_le_bytes());
    array[88..96].copy_from_slice(&1u64.to_le_bytes());
    let mut patches: Vec<(usize, Vec<u8>)> = vec![(0x1700, array)];
    // PT_DYNAMIC program header (index 2 at 64 + 2*56): offset/vaddr.
    patches.push((176 + 8, 0x1700u64.to_le_bytes().to_vec()));
    patches.push((176 + 16, (0x400_000u64 + 0x1700).to_le_bytes().to_vec()));
    patches.push((176 + 24, (0x400_000u64 + 0x1700).to_le_bytes().to_vec()));
    let owned: Vec<(usize, &[u8])> = patches
        .iter()
        .map(|(at, data)| (*at, data.as_slice()))
        .collect();
    patch_bytes(&path, &owned);
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
    assert!(
        error.contains("needed libraries are unproven"),
        "a split dynamic array refuses by name: {error}"
    );
}

/// B1: with no `PT_DYNAMIC` the loader loads no dependencies, so a
/// section-only dynamic table answers empty, never the section name.
#[test]
fn contiguous_needed_without_pt_dynamic_is_empty() {
    let d = tmp("elf-needed-no-pt");
    let path = write_needed_views(&d, "needed-no-pt.so", "libsection.so", false);
    patch_bytes(&path, &[(176, &0u32.to_le_bytes())]);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap(),
        Vec::<String>::new(),
        "no PT_DYNAMIC means the loader needs nothing"
    );
}

/// B1: a `DT_NEEDED` offset past `DT_STRSZ` is outside the loader's
/// string table even when the section strings hold a name there.
#[test]
fn contiguous_needed_past_strsz_refuses() {
    let d = tmp("elf-needed-strsz");
    let path = write_needed_views(&d, "needed-strsz.so", "libsection.so", false);
    // DT_STRSZ entry (index 2 at dynamic offset 32) cut to the
    // DT_NEEDED offset itself (18).
    patch_bytes(&path, &[(0x2000 + 40, &18u64.to_le_bytes())]);
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
    assert!(
        error.contains("DT_NEEDED"),
        "an offset past DT_STRSZ refuses by name: {error}"
    );
}

/// B1 (ranged): entries after `DT_NULL` are invisible to the loader
/// and must not name libraries on the scattered arm either.
#[test]
fn ranged_needed_ignores_entries_after_dt_null() {
    let d = tmp("elf-needed-post-null");
    let path = write_needed_views(&d, "needed-post-null.so", "libsection.so", false);
    // A DT_NEEDED entry in the padding right after DT_NULL (at
    // dynamic offset 112), past the retention via a sparse tail.
    let mut tail = vec![0u8; 16];
    tail[..8].copy_from_slice(&1i64.to_le_bytes());
    tail[8..].copy_from_slice(&19u64.to_le_bytes());
    patch_bytes(&path, &[(0x2000 + 112, &tail)]);
    // The fetched PT_DYNAMIC range must include the post-NULL entry.
    patch_bytes(&path, &[(176 + 32, &128u64.to_le_bytes())]);
    patch_bytes(&path, &[(176 + 40, &128u64.to_le_bytes())]);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(129 * 1024 * 1024).unwrap();
    drop(file);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap(),
        ["libsection.so"],
        "only the pre-NULL entry names a library"
    );
}

/// B1 (ranged): a `DT_STRSZ` short of the section string span
/// refuses on the scattered arm too: agreement requires the
/// loader string range to be exactly the section span, so no
/// name can hide in slack past it.
#[test]
fn ranged_needed_past_strsz_refuses() {
    let d = tmp("elf-needed-ranged-strsz");
    let path = write_needed_views(&d, "needed-ranged-strsz.so", "libsection.so", false);
    patch_bytes(&path, &[(0x2000 + 40, &18u64.to_le_bytes())]);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(129 * 1024 * 1024).unwrap();
    drop(file);
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
    assert!(
        error.contains("disagree"),
        "a DT_STRSZ short of the section span refuses at agreement: {error}"
    );
}

/// The loader reads `PT_DYNAMIC` at `p_vaddr` through the loads,
/// never at `p_offset`: moving only `p_vaddr` (the file range
/// still holds a valid array) refuses by name on both arms.
#[test]
fn contiguous_needed_wrong_dynamic_vaddr_refuses() {
    let d = tmp("elf-needed-vaddr");
    let path = write_needed_views(&d, "needed-vaddr.so", "libsection.so", false);
    // PT_DYNAMIC program header (index 2 at 64 + 2*56): p_vaddr at +16.
    patch_bytes(&path, &[(176 + 16, &(0x400_000u64 + 0x3000).to_le_bytes())]);
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
    assert!(
        error.contains("disagree"),
        "a p_vaddr that does not land on the file range refuses: {error}"
    );
    // The export proof's prefix shape makes the same check: the
    // moved array leaves its miss unproven (the unpatched twin is
    // authoritative).
    let control = write_needed_views(&d, "needed-vaddr-control.so", "libsection.so", false);
    for (path, want) in [(&control, true), (&path, false)] {
        let file = std::fs::File::open(path).unwrap();
        let (_, authoritative) =
            metered(|m| exports_matching_bounded(&file, &["C_Missing"], m)).unwrap();
        assert_eq!(authoritative, want, "{}", path.display());
    }
}

/// The contiguous loader walk reads names only inside the loader's
/// `[DT_STRTAB, +DT_STRSZ)` through one load: a load cut inside the
/// string range refuses by the walk's own name, before the
/// agreement gate could borrow a disagreement.
#[test]
fn contiguous_needed_strings_crossing_the_load_edge_refuse() {
    let d = tmp("elf-needed-str-edge");
    let path = write_needed_views(&d, "needed-str-edge.so", "libsection.so", false);
    // Load 1 (program header 1 at 120) ends 0x10 into the strings.
    let cut = 0x2410u64 - 0x2000;
    patch_bytes(
        &path,
        &[
            (120 + 32, &cut.to_le_bytes()),
            (120 + 40, &cut.to_le_bytes()),
        ],
    );
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap_err(),
        "invalid DT_NEEDED string"
    );
}

#[test]
fn ranged_needed_wrong_dynamic_vaddr_refuses() {
    let d = tmp("elf-needed-ranged-vaddr");
    let path = write_needed_views(&d, "needed-ranged-vaddr.so", "libsection.so", false);
    patch_bytes(&path, &[(176 + 16, &(0x400_000u64 + 0x3000).to_le_bytes())]);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(129 * 1024 * 1024).unwrap();
    drop(file);
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
    assert!(
        error.contains("loader address"),
        "the ranged fetch refuses a mismatched loader address: {error}"
    );
}

/// B1 (contiguous): entries after `DT_NULL` are invisible to the
/// loader and must not name libraries on the contiguous arm.
#[test]
fn contiguous_needed_ignores_entries_after_dt_null() {
    let d = tmp("elf-needed-post-null-c");
    let path = write_needed_views(&d, "needed-post-null-c.so", "libsection.so", false);
    let mut tail = vec![0u8; 16];
    tail[..8].copy_from_slice(&1i64.to_le_bytes());
    tail[8..].copy_from_slice(&19u64.to_le_bytes());
    patch_bytes(&path, &[(0x2000 + 112, &tail)]);
    patch_bytes(&path, &[(176 + 32, &128u64.to_le_bytes())]);
    patch_bytes(&path, &[(176 + 40, &128u64.to_le_bytes())]);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| needed_libraries(&file, m)).unwrap(),
        ["libsection.so"],
        "only the pre-NULL entry names a library"
    );
}

/// Devin F2, ruling (b): a later `PT_LOAD` over the middle of the
/// dynamic array (file-backed, or zero fill) makes the loader read
/// other bytes there than the array at `p_offset`. The one loader
/// view doubts every translation under an overlap, so both arms
/// refuse by name and the export proof stays unproven, never naming
/// or certifying the decoy array. (The unpatched fixture names the
/// library on both arms: `contiguous_needed_agreed_view_names_the_library`
/// and `ranged_needed_ignores_entries_after_dt_null`.)
#[test]
fn overlapping_load_over_the_dynamic_array_refuses_on_both_arms() {
    let d = tmp("elf-needed-overlap");
    for (shape, filesz) in [("file", 0x20u64), ("zero-fill", 0)] {
        for ranged in [false, true] {
            let name = format!("needed-overlap-{shape}-{ranged}.so");
            let path = write_needed_views(&d, &name, "libsection.so", false);
            // Program header 3 (GNU_RELRO) becomes a later PT_LOAD
            // whose memory starts 0x40 into the dynamic array.
            let mut phdr = vec![0u8; 56];
            put32(&mut phdr, 0, 1);
            put32(&mut phdr, 4, 4);
            put64(&mut phdr, 8, 0x2040);
            put64(&mut phdr, 16, 0x400_000 + 0x2040);
            put64(&mut phdr, 24, 0x400_000 + 0x2040);
            put64(&mut phdr, 32, filesz);
            put64(&mut phdr, 40, 0x20);
            put64(&mut phdr, 48, 8);
            patch_bytes(&path, &[(64 + 3 * 56, &phdr)]);
            if ranged {
                let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
                file.set_len(129 * 1024 * 1024).unwrap();
            }
            let file = std::fs::File::open(&path).unwrap();
            let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
            let want = if ranged { "loader address" } else { "disagree" };
            assert!(error.contains(want), "{shape} ranged={ranged}: {error}");
            if !ranged {
                let (_, authoritative) =
                    metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m))
                        .unwrap();
                assert!(!authoritative, "{shape}: the export proof doubts");
            }
            // The raw scan's anchor ranges doubt too, even with no
            // names asked (no proof runs): never facts from an
            // ambiguous mapping.
            assert_eq!(
                metered(|m| read_raw_scan_facts_bounded(
                    &file,
                    &[],
                    &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
                    u64::MAX,
                    m
                ))
                .unwrap_err(),
                scopekit_elf::LOADER_LAYOUT_REFUSAL,
                "{shape} ranged={ranged}"
            );
        }
    }
    // Without a PT_DYNAMIC the ranged fetch has no dynamic check to
    // refuse at, so its raw scan answers on its own gate.
    let path = write_needed_views(&d, "needed-overlap-nodyn.so", "libsection.so", false);
    let mut phdr = vec![0u8; 56];
    put32(&mut phdr, 0, 1);
    put32(&mut phdr, 4, 4);
    put64(&mut phdr, 8, 0x2040);
    put64(&mut phdr, 16, 0x400_000 + 0x2040);
    put64(&mut phdr, 32, 0x20);
    put64(&mut phdr, 40, 0x20);
    patch_bytes(&path, &[(64 + 3 * 56, &phdr), (176, &0u32.to_le_bytes())]);
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .unwrap_err(),
        scopekit_elf::LOADER_LAYOUT_REFUSAL,
        "no dynamic segment"
    );
    let plain = write_needed_views(&d, "needed-overlap-control.so", "libsection.so", false);
    let file = std::fs::File::open(&plain).unwrap();
    assert!(
        metered(|m| read_raw_scan_facts_bounded(
            &file,
            &[],
            &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
            u64::MAX,
            m
        ))
        .is_ok()
    );
}

/// Devin fix10 F2: glibc keeps the LAST `PT_DYNAMIC`, every reader
/// here the first. A second one (here a copy of the first in the
/// `PT_GNU_STACK` slot) makes the one loader view
/// doubt, so both arms refuse, the export proof stays unproven and the
/// raw scan refuses; the unpatched control names the library on both
/// arms (`contiguous_needed_agreed_view_names_the_library`,
/// `ranged_needed_ignores_entries_after_dt_null`) and scans.
#[test]
fn a_second_dynamic_segment_refuses_on_both_arms() {
    let d = tmp("elf-needed-twodyn");
    for ranged in [false, true] {
        let path = write_needed_views(
            &d,
            &format!("needed-twodyn-{ranged}.so"),
            "libsection.so",
            false,
        );
        let bytes = std::fs::read(&path).unwrap();
        patch_bytes(&path, &[(64 + 3 * 56, &bytes[64 + 2 * 56..64 + 3 * 56])]);
        if ranged {
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(129 * 1024 * 1024).unwrap();
        }
        let file = std::fs::File::open(&path).unwrap();
        let error = metered(|m| needed_libraries(&file, m)).unwrap_err();
        let want = if ranged { "loader address" } else { "disagree" };
        assert!(error.contains(want), "ranged={ranged}: {error}");
        if !ranged {
            let (_, authoritative) =
                metered(|m| exports_matching_bounded(&file, &["C_GetFunctionList"], m)).unwrap();
            assert!(!authoritative, "the export proof doubts");
        }
        assert_eq!(
            metered(|m| read_raw_scan_facts_bounded(
                &file,
                &[],
                &p11scope_manifest::validate::INTERFACE_GETTER_NAMES,
                u64::MAX,
                m
            ))
            .unwrap_err(),
            scopekit_elf::LOADER_LAYOUT_REFUSAL,
            "ranged={ranged}"
        );
    }
}
