//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;

/// The file-content queries parse from bounded positional reads,
/// never a mapping: files the instance hooks already watch must
/// never be mapped by the observer, and a truncation landing
/// mid-parse must surface a catchable error, never SIGBUS. Pins
/// the entry and helper bodies, like the identity pin: the
/// overlay self-mapping probe keeps its own one-page mapping,
/// and the kernel maps key probe its own divorced page.
#[test]
fn fact_queries_parse_from_reads_never_a_mapping() {
    let source = concat!(
        include_str!("elf_exports.rs"),
        include_str!("elf_needed.rs"),
        include_str!("elf_rawscan.rs")
    );
    // Match a top-level definition (line start, possibly after
    // `pub`), never the entry names in this test's own list.
    for entry in [
        "fn read_raw_scan_facts_bounded(",
        "fn read_raw_scan_facts_bounded_with_reader(",
        "fn read_export_facts(",
        "fn read_export_facts_bounded(",
        "fn needed_libraries(",
        "fn export_facts_scattered(",
        "fn needed_libraries_scattered(",
        "fn raw_scan_facts_from_bytes_with_names(",
        "fn raw_scan_facts_from_ranged(",
        "fn raw_scan_tables_past_retention(",
    ] {
        let body = source
            .match_indices(entry)
            .find(|(at, _)| {
                let before = &source[..*at];
                before.ends_with('\n')
                    || before.ends_with("\npub ")
                    || before.ends_with("\npub(crate) ")
            })
            .map(|(at, _)| &source[at..])
            .unwrap_or_else(|| panic!("the entry keeps its name: {entry}"))
            .split_once("\n}\n")
            .expect("top-level fns close at column 0")
            .0;
        for token in ["memmap2", "Mmap", "Mmap::map"] {
            assert!(
                !body.contains(token),
                "the {entry} body must not map: found {token:?}"
            );
        }
    }
}

const FUNCTION_STARTS_REFUSAL: &str = "function starts past the bound; starts unproven";

/// Minimal ELF64 executive: one RX LOAD over the whole file plus
/// the given sections. Returns the bytes.
fn craft_exec(sections: &[(&[u8], u32, usize)], shstrtab: Option<&[u8]>) -> Vec<u8> {
    // Layout: ehdr (64) + phdr (56), section blobs from 4096,
    // shstrtab, then shdrs. shstrndx 0 unless a name table ships.
    let mut names: Vec<u8> = vec![0];
    let mut name_off = Vec::new();
    for (index, _) in sections.iter().enumerate() {
        name_off.push(names.len());
        names.extend_from_slice(format!("s{index}\0").as_bytes());
    }
    let shstrtab_bytes;
    let (shstrndx, shstrtab_len) = match shstrtab {
        Some(table) => {
            shstrtab_bytes = table.to_vec();
            (sections.len() + 1, table.len())
        }
        None => {
            shstrtab_bytes = names.clone();
            (sections.len() + 1, names.len())
        }
    };
    let mut blobs = Vec::new();
    let mut blob_off = 4096usize;
    for (data, _, _) in sections {
        blobs.push(blob_off);
        blob_off += data.len();
    }
    let str_off = blob_off;
    blob_off += shstrtab_len;
    let shoff = blob_off.div_ceil(8) * 8;
    let shnum = sections.len() + 2;
    let file_len = shoff + shnum * 64;
    let mut bytes = vec![0u8; file_len];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    bytes[62..64].copy_from_slice(&(shstrndx as u16).to_le_bytes());
    // LOAD RX over everything.
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(file_len as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(file_len as u64).to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    for (index, ((data, kind, link), off)) in sections.iter().zip(blobs.iter()).enumerate() {
        bytes[*off..*off + data.len()].copy_from_slice(data);
        let at = shoff + (index + 1) * 64;
        bytes[at..at + 4].copy_from_slice(&(name_off[index] as u32).to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&2u64.to_le_bytes());
        bytes[at + 16..at + 24].copy_from_slice(&(*off as u64).to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&(*off as u64).to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&(data.len() as u64).to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&(*link as u32).to_le_bytes());
    }
    bytes[str_off..str_off + shstrtab_bytes.len()].copy_from_slice(&shstrtab_bytes);
    let at = shoff + (sections.len() + 1) * 64;
    if shstrtab.is_some() {
        bytes[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
    }
    bytes[at + 4..at + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[at + 24..at + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
    bytes[at + 32..at + 40].copy_from_slice(&(shstrtab_bytes.len() as u64).to_le_bytes());
    bytes
}

#[test]
fn function_starts_refuse_symbol_floods_loudly() {
    // 4M + 2 text definitions (`object` skips the null symbol):
    // the starts set refuses with the named reason instead of
    // silently keeping the first 4M.
    let count = MAX_FUNCTION_STARTS + 2;
    let mut symtab = vec![0u8; count * 24];
    for index in 0..count {
        let at = index * 24;
        symtab[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
        symtab[at + 4] = 0x12;
        symtab[at + 6..at + 8].copy_from_slice(&1u16.to_le_bytes());
        symtab[at + 8..at + 16].copy_from_slice(&((index * 16) as u64).to_le_bytes());
    }
    let bytes = craft_exec(&[(&symtab, 2, 2), (b"\0x\0", 3, 0)], None);
    // Cross-observation is refused at classification: a synthetic
    // x86-64 image cannot reach the export walk on an ARM host.
    #[cfg(target_arch = "aarch64")]
    {
        assert_eq!(
            classified_validated_object(&bytes).unwrap_err(),
            "not a conventional x86 Linux ELF object (class 64, architecture X86_64); \
             x32, class/machine mismatches and foreign architectures are refused"
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let (object, _, _) = classified_validated_object(&bytes).unwrap();
        assert_eq!(
            function_starts_in_object(&object).unwrap_err(),
            FUNCTION_STARTS_REFUSAL
        );
    }
}

#[test]
fn function_starts_refuse_fde_table_floods_loudly() {
    // An FDE table past the entry bound: the starts set refuses
    // instead of silently keeping the table's prefix.
    let fde_count = MAX_EH_FRAME_HDR_FDE_ENTRIES + 1;
    let mut hdr = vec![0u8; 16 + fde_count * 8];
    hdr[0] = 1;
    hdr[1] = 0x00;
    hdr[2] = 0x03;
    hdr[3] = 0x03;
    hdr[12..16].copy_from_slice(&(fde_count as u32).to_le_bytes());
    let shstrtab = b"\0.eh_frame_hdr\0";
    let bytes = craft_exec(&[(&hdr, 1, 0)], Some(shstrtab));
    // Cross-observation is refused at classification: a synthetic
    // x86-64 image cannot reach the export walk on an ARM host.
    #[cfg(target_arch = "aarch64")]
    {
        assert_eq!(
            classified_validated_object(&bytes).unwrap_err(),
            "not a conventional x86 Linux ELF object (class 64, architecture X86_64); \
             x32, class/machine mismatches and foreign architectures are refused"
        );
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let (object, _, _) = classified_validated_object(&bytes).unwrap();
        assert_eq!(
            function_starts_in_object(&object).unwrap_err(),
            FUNCTION_STARTS_REFUSAL
        );
    }
}
