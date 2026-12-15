//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Entry-size, bounded-read and agreement twins for the ELF facts.
use super::*;

#[test]
fn wrong_entry_sizes_zero_table_counts_before_any_charge() {
    let d = tmp("elf-entry-size-zero");
    let path = d.join("attack.so");
    write_entry_size_attack_elf(&path);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 128);
    let bounds = table_bounds_from_header(&bytes[..64], Some(&bytes[64..])).unwrap();
    assert_eq!(
        bounds.program_entries, 0,
        "a zero program entry size parses no entries, so it bills none"
    );
    assert_eq!(
        bounds.table_entries(),
        1,
        "only the real section entry is billable: {bounds:?}"
    );
    assert!(
        bounds.table_bytes() < 1024,
        "no billion-scale charge from a 128-byte file: {bounds:?}"
    );

    // An oversized entry size zeroes its table the same way: the
    // parser requires the exact class size and refuses without a walk.
    let mut wide = bytes.clone();
    wide[54..56].copy_from_slice(&100u16.to_le_bytes());
    wide[56..58].copy_from_slice(&5u16.to_le_bytes());
    wide[58..60].copy_from_slice(&100u16.to_le_bytes());
    wide[60..62].copy_from_slice(&5u16.to_le_bytes());
    let wide_bounds = table_bounds_from_header(&wide[..64], Some(&wide[64..])).unwrap();
    assert_eq!(wide_bounds.program_entries, 0);
    assert_eq!(wide_bounds.section_entries, 0);
    assert_eq!(wide_bounds.table_entries(), 0);
}

/// A positioned reader over fixed bytes with scripted faults: `fail`
/// decides per call whether to fail (and how), otherwise the bytes
/// are served (short reads when `short` is set, zeros past EOF when
/// `past_eof_zeros` models a larger zero-filled file).
fn scripted_probe_reader<'a>(
    bytes: &'a [u8],
    mut fail: impl FnMut(u64, usize) -> Option<std::io::Error> + 'a,
    short: usize,
    past_eof_zeros: bool,
) -> impl FnMut(&mut [u8], u64) -> std::io::Result<usize> + 'a {
    move |buf: &mut [u8], offset: u64| {
        if let Some(error) = fail(offset, buf.len()) {
            return Err(error);
        }
        let offset_usize = usize::try_from(offset).unwrap_or(usize::MAX);
        if offset_usize >= bytes.len() {
            if !past_eof_zeros {
                return Ok(0);
            }
            let read = if short > 0 {
                short.min(buf.len())
            } else {
                buf.len()
            };
            buf[..read].fill(0);
            return Ok(read);
        }
        let mut end = (offset_usize + buf.len()).min(bytes.len());
        if short > 0 {
            end = (offset_usize + short).min(end);
        }
        let read = end - offset_usize;
        buf[..read].copy_from_slice(&bytes[offset_usize..end]);
        Ok(read)
    }
}

#[test]
fn bounds_probe_propagates_section_table_io_errors() {
    let d = tmp("elf-probe-eio");
    let provider = cc_so(&d, "provider", provider_source());
    let bytes = std::fs::read(&provider).unwrap();
    let shoff = le_u64(&bytes, 0x28);
    assert!(shoff > 0, "the fixture needs a section table to fault on");

    // An I/O error on the section table is a catchable per-object
    // refusal, never a silent admit-with-zero-spans (which would walk
    // straight into mapping the unreadable pages).
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| (offset >= shoff).then(|| std::io::Error::other("EIO")),
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("a section-table EIO must propagate");
    assert!(
        error.contains("read failed"),
        "the refusal names the read failure: {error}"
    );

    // Clean EOF short reads still admit (a truncated table fails fast
    // in the parser); only errors propagate.
    let short = bytes[..shoff as usize + 64].to_vec();
    let reader = scripted_probe_reader(&short, |_, _| None, 0, false);
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    assert!(
        result.is_ok(),
        "a cleanly truncated table admits for the parser's fast failure"
    );
}

#[test]
fn bounds_probe_loops_interrupted_and_short_reads() {
    use std::cell::Cell;
    let d = tmp("elf-probe-eintr");
    let provider = cc_so(&d, "provider", provider_source());
    let bytes = std::fs::read(&provider).unwrap();
    let shoff = le_u64(&bytes, 0x28);

    // One EINTR on the header, then bytes: the probe retries and
    // sizes the real spans instead of refusing the file.
    let header_faults = Cell::new(1);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| {
            if offset == 0 && header_faults.get() > 0 {
                header_faults.set(0);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let bounds = result.expect("an EINTR on the header must be retried");
    assert!(
        bounds.dynsym_bytes > 0,
        "the retried probe sizes the real spans: {bounds:?}"
    );

    // One EINTR on the section table, then bytes: same recovery.
    let table_faults = Cell::new(1);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| {
            if offset >= shoff && table_faults.get() > 0 {
                table_faults.set(0);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let bounds = result.expect("an EINTR on the table must be retried");
    assert!(
        bounds.dynsym_bytes > 0,
        "the retried table read sizes the real spans: {bounds:?}"
    );

    // Seven-byte short reads everywhere: the probe loops to full
    // header and table instead of misreading a short header.
    let reader = scripted_probe_reader(&bytes, |_, _| None, 7, false);
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let bounds = result.expect("short reads must be looped, not misread");
    assert!(
        bounds.dynsym_bytes > 0,
        "the looped probe sizes the real spans: {bounds:?}"
    );
}

#[test]
fn bounds_probe_pin_is_a_hundred_first_consecutive_interrupts() {
    use std::cell::Cell;
    let d = tmp("elf-probe-eintr-pin");
    let provider = cc_so(&d, "provider", provider_source());
    let bytes = std::fs::read(&provider).unwrap();
    let shoff = le_u64(&bytes, 0x28);

    // A hundred first interrupts on the header, then bytes: the
    // header loop fails instead of spinning. Without the budget the
    // probe reads through and succeeds, so a removed counter fails
    // here instead of hanging.
    let header_faults = Cell::new(101);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, _| {
            if offset == 0 && header_faults.get() > 0 {
                header_faults.set(header_faults.get() - 1);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("101 header interrupts must fail");
    assert!(error.contains("read failed"), "the pin names it: {error}");
    assert_eq!(
        header_faults.get(),
        0,
        "the whole storm went through the header loop"
    );

    // The same storm on the section-table loop, isolated by request
    // size: header and section-zero reads ask for 64 bytes, the
    // table loop asks for the whole table.
    let table_faults = Cell::new(101);
    let reader = scripted_probe_reader(
        &bytes,
        |offset, len| {
            if offset >= shoff && len > 64 && table_faults.get() > 0 {
                table_faults.set(table_faults.get() - 1);
                return Some(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            None
        },
        0,
        false,
    );
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("101 table interrupts must fail");
    assert!(error.contains("read failed"), "the pin names it: {error}");
    assert_eq!(
        table_faults.get(),
        0,
        "the whole storm went through the table loop"
    );
}

#[test]
fn bounds_probe_refuses_an_overflowing_section_table_offset() {
    let d = tmp("elf-probe-overflow");
    let path = d.join("overflow.so");
    let mut header = [0u8; 64];
    header[0..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header[16..18].copy_from_slice(&2u16.to_le_bytes());
    header[18..20].copy_from_slice(&62u16.to_le_bytes());
    header[20..24].copy_from_slice(&1u32.to_le_bytes());
    header[40..48].copy_from_slice(&(u64::MAX - 10).to_le_bytes());
    header[52..54].copy_from_slice(&64u16.to_le_bytes());
    header[54..56].copy_from_slice(&56u16.to_le_bytes());
    header[58..60].copy_from_slice(&64u16.to_le_bytes());
    header[60..62].copy_from_slice(&2u16.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.resize(1024, 0);
    std::fs::write(&path, &bytes).unwrap();

    // 64-byte short reads: the second table read starts at
    // (u64::MAX - 10) + 64, which overflows u64 and must refuse with
    // a named error instead of wrapping to a wrong file offset.
    let reader = scripted_probe_reader(&bytes, |_, _| None, 64, true);
    let (result, _) = read_table_bounds_with(reader, bytes.len() as u64);
    let error = result.expect_err("an overflowing table offset must refuse");
    assert!(
        error.contains("overflow"),
        "the refusal names the overflow: {error}"
    );
}

/// Point section `index` at `[new_off, new_off + new_size)`.
fn relocate_section(bytes: &mut [u8], index: usize, new_off: u64, new_size: u64) {
    let (at, _, _, _, _) = section_entry(bytes, index);
    bytes[at + 24..at + 32].copy_from_slice(&new_off.to_le_bytes());
    bytes[at + 32..at + 40].copy_from_slice(&new_size.to_le_bytes());
}

/// Clear the symbol type of every dynamic symbol definition to
/// `STT_NOTYPE`, so floods resolve without interference from the
/// fixture's own handful of text starts (which live in both tables
/// and would otherwise blur exact capped counts through dedup).
fn null_dynsym_text(image: &mut [u8]) {
    let index = section_index(image, elf::SHT_DYNSYM).expect("fixture has a dynsym");
    let (_, off, len, _, _) = section_entry(image, index);
    let off = off as usize;
    assert_eq!(len % 24, 0, "ELF64 symbols are 24 bytes");
    for entry in 0..len / 24 {
        image[off + entry as usize * 24 + 4] = 0;
    }
}

/// `(vaddr, file_off, filesz)` of the first executable PT_LOAD in an
/// in-memory ELF64 image, plus the program-header entry offset.
fn executable_load(bytes: &[u8]) -> (usize, u64, u64, u64) {
    let range = program_header(bytes, elf::PT_LOAD, true);
    let at = range.start;
    let flags = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
    assert_ne!(flags & elf::PF_X, 0);
    let off = le_u64(bytes, at + 8);
    let vaddr = le_u64(bytes, at + 16);
    let filesz = le_u64(bytes, at + 32);
    (at, vaddr, off, filesz)
}

/// The program-header entry offset and vaddr of the PT_LOAD with the
/// highest address in an in-memory ELF64 image.
fn last_load(bytes: &[u8]) -> (usize, u64) {
    let start = le_u64(bytes, 0x20) as usize;
    let count = usize::from(le_u16(bytes, 0x38));
    (0..count)
        .map(|index| start + index * 56)
        .filter(|at| u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap()) == elf::PT_LOAD)
        .map(|at| (at, le_u64(bytes, at + 16)))
        .max_by_key(|(_, vaddr)| *vaddr)
        .expect("a load segment")
}

#[test]
fn unwind_table_fde_flood_refuses_loudly() {
    use p11scope_manifest::identity::inspect_file;
    let d = tmp("elf-fde-flood");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();

    // The hostile shape needs a real `.eh_frame_hdr` (linker default)
    // and an executable segment to resolve through.
    let eh_index = {
        let strtab = {
            let shstrndx = usize::from(le_u16(&original, 0x3E));
            let (_, off, len, _, _) = section_entry(&original, shstrndx);
            (off as usize, len as usize)
        };
        let (start, size, count) = section_table(&original);
        (0..count)
            .find(|index| {
                let at = start + index * size;
                let name = u32::from_le_bytes(original[at..at + 4].try_into().unwrap()) as usize;
                if name + 14 > strtab.1 {
                    return false;
                }
                original[strtab.0 + name..strtab.0 + name + 14].starts_with(b".eh_frame_hdr\0")
            })
            .expect("the fixture links a .eh_frame_hdr section")
    };
    let (_, _, _, _, eh_addr) = section_entry(&original, eh_index);
    let (load_at, load_vaddr, _, _) = executable_load(&original);

    // Widen the executable LOAD to 16 MiB (sparse) so millions of
    // distinct unwind locations resolve to distinct file offsets.
    // The widened range stays inside the extended file: segment
    // validation still rules corrupt headers, only honest truncation
    // past the retained prefix is admitted elsewhere.
    const LOAD_SPAN: u64 = 16 * 1024 * 1024;
    let mut hostile = original.clone();
    hostile[load_at + 32..load_at + 40].copy_from_slice(&LOAD_SPAN.to_le_bytes());
    hostile[load_at + 40..load_at + 48].copy_from_slice(&LOAD_SPAN.to_le_bytes());

    // Three million distinct FDE pairs after the old end of file; the
    // section header is repointed at them. Locations are
    // data-relative signed words resolving inside the widened LOAD.
    const PAIRS: u64 = 3_000_000;
    let eh_off = hostile.len() as u64;
    let mut table = vec![0u8; 16 + PAIRS as usize * 8];
    table[0] = 1;
    table[1] = 0x00;
    table[2] = 0x03;
    table[3] = 0x3b;
    table[12..16].copy_from_slice(&(PAIRS as u32).to_le_bytes());
    // Locations run from the RX base upward, so every pair resolves
    // (locations below the RX base would skip, like the 4096 that did
    // before this bias dropped its file-offset term).
    let bias = load_vaddr as i64 - eh_addr as i64;
    for i in 0..PAIRS {
        let word = (bias + i as i64) as i32;
        let at = 16 + i as usize * 8;
        table[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    relocate_section(&mut hostile, eh_index, eh_off, table.len() as u64);
    // The symbol tables contribute nothing: this flood is unwind-only
    // (the nulled dynamic types keep the exact count independent of
    // the fixture's own starts).
    let symtab = section_index(&hostile, elf::SHT_SYMTAB).expect("fixture has a symtab");
    let (sym_at, _, _, _, _) = section_entry(&hostile, symtab);
    hostile[sym_at + 4..sym_at + 8].copy_from_slice(&0u32.to_le_bytes());
    hostile[sym_at + 32..sym_at + 40].copy_from_slice(&0u64.to_le_bytes());
    null_dynsym_text(&mut hostile);
    let path = d.join("fde-flood.so");
    std::fs::write(&path, &hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(eh_off + table.len() as u64).unwrap();
    file.write_at(&table, eh_off).unwrap();
    drop(file);

    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        inspect_file(&file).unwrap_err(),
        FUNCTION_STARTS_FLOOD_REFUSAL,
        "an FDE table past the entry bound refuses instead of keeping a silent prefix"
    );
}

#[test]
fn symbol_table_flood_refuses_loudly() {
    use p11scope_manifest::identity::inspect_file;
    let d = tmp("elf-symtab-flood");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    // The last LOAD (highest address) widens without overlapping any
    // other load — an overlap would leave the layout outside the one
    // loader view's plain case and resolve nothing — and turns
    // executable so the flood resolves as function starts.
    let (load_at, load_vaddr) = last_load(&original);
    let mut hostile = original.clone();
    hostile[load_at + 4] |= elf::PF_X as u8;

    // Five million defined STT_FUNC symbols after the old end of
    // file; the symbol-table header is repointed at them. Values are
    // distinct addresses inside the widened LOAD, 8 MiB above its
    // base so the flood resolves disjointly from the real text (the
    // capped count is then exact, not hostage to dedup overlap).
    const SYMBOLS: u64 = 5_000_000;
    const FLOOD_BASE: u64 = 8 * 1024 * 1024;
    let symtab = section_index(&hostile, elf::SHT_SYMTAB).expect("fixture has a symtab");
    let (_, sym_off, sym_len, _, _) = section_entry(&hostile, symtab);
    let new_off = hostile.len() as u64;
    let mut table = original[sym_off as usize..sym_off as usize + sym_len as usize].to_vec();
    // The copied original entries contribute nothing: only the flood
    // counts, so the capped total is exact.
    assert_eq!(table.len() % 24, 0, "ELF64 symbols are 24 bytes");
    for entry in 0..table.len() / 24 {
        table[entry * 24 + 4] = 0;
    }
    null_dynsym_text(&mut hostile);
    table.reserve(SYMBOLS as usize * 24);
    for i in 0..SYMBOLS {
        let mut entry = [0u8; 24];
        entry[4] = 0x12;
        entry[6..8].copy_from_slice(&1u16.to_le_bytes());
        entry[8..16].copy_from_slice(&(load_vaddr + FLOOD_BASE + i).to_le_bytes());
        entry[16..24].copy_from_slice(&1u64.to_le_bytes());
        table.extend_from_slice(&entry);
    }
    relocate_section(&mut hostile, symtab, new_off, table.len() as u64);
    // Widen the executable LOAD over the flood (sparse past the old
    // end): the span stays inside the extended file, so segment
    // validation still rules corrupt headers.
    let span = table.len() as u64;
    hostile[load_at + 32..load_at + 40].copy_from_slice(&span.to_le_bytes());
    hostile[load_at + 40..load_at + 48].copy_from_slice(&span.to_le_bytes());
    // The unwind table stays small: this flood is symbols-only.
    let path = d.join("symtab-flood.so");
    std::fs::write(&path, &hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(new_off + table.len() as u64).unwrap();
    file.write_at(&table, new_off).unwrap();
    drop(file);

    let file = std::fs::File::open(&path).unwrap();
    let error = inspect_file(&file).unwrap_err();
    assert_eq!(
        error, FUNCTION_STARTS_FLOOD_REFUSAL,
        "a symbol table past the total starts bound refuses instead of keeping a silent prefix"
    );
    assert!(
        p11scope_manifest::elf::is_gate_refusal_reason(&error),
        "the scan caches the starts refusal: {error}"
    );
}

#[test]
fn export_match_flood_refuses_loudly() {
    use p11scope_manifest::identity::inspect_file_with_reader_exporting;
    let d = tmp("elf-export-flood");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let (_, load_vaddr, _, _) = executable_load(&original);
    let mut hostile = original.clone();

    // Five thousand defined STT_FUNC symbols all named `C_Sign`: the
    // linked string table gains the name, the dynamic symbol table
    // gains the entries (both relocated past the old end of file).
    const DUPES: u64 = 5000;
    let dynsym = section_index(&hostile, elf::SHT_DYNSYM).expect("fixture has a dynsym");
    let (_, sym_off, sym_len, str_idx, _) = section_entry(&hostile, dynsym);
    let (_, str_off, str_len, _, _) = section_entry(&hostile, str_idx as usize);
    let name_off = str_len;
    let new_str_off = hostile.len() as u64;
    let mut strtab = original[str_off as usize..str_off as usize + str_len as usize].to_vec();
    strtab.extend_from_slice(b"C_Sign\0");
    relocate_section(
        &mut hostile,
        str_idx as usize,
        new_str_off,
        strtab.len() as u64,
    );
    let new_sym_off = new_str_off + strtab.len() as u64;
    let mut table = original[sym_off as usize..sym_off as usize + sym_len as usize].to_vec();
    for _ in 0..DUPES {
        let mut entry = [0u8; 24];
        entry[0..4].copy_from_slice(&(name_off as u32).to_le_bytes());
        entry[4] = 0x12;
        entry[6..8].copy_from_slice(&1u16.to_le_bytes());
        entry[8..16].copy_from_slice(&load_vaddr.to_le_bytes());
        entry[16..24].copy_from_slice(&1u64.to_le_bytes());
        table.extend_from_slice(&entry);
    }
    relocate_section(&mut hostile, dynsym, new_sym_off, table.len() as u64);
    let path = d.join("export-flood.so");
    std::fs::write(&path, &hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(new_sym_off + table.len() as u64).unwrap();
    file.write_at(&strtab, new_str_off).unwrap();
    file.write_at(&table, new_sym_off).unwrap();
    drop(file);

    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &["C_Sign"],
        )
        .unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL,
        "a duplicate flood refuses instead of keeping a silent capped prefix"
    );
    // The bounded query API refuses the same flood: corruption is
    // loud there too, never an authority-cleared partial.
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(
        metered(|m| exports_matching_bounded(&file, &["C_Sign"], m)).unwrap_err(),
        DUPLICATE_FLOOD_REFUSAL
    );
}

/// Entries of the first SHT_DYNAMIC before its terminating null, plus
/// the section index and its linked string-table index.
fn dynamic_prefix(bytes: &[u8]) -> (Vec<u8>, usize, usize) {
    let index = section_index(bytes, elf::SHT_DYNAMIC).expect("fixture has a dynamic section");
    let (_, off, len, link, _) = section_entry(bytes, index);
    let table = &bytes[off as usize..off as usize + len as usize];
    let mut end = 0;
    while end + 16 <= table.len() {
        let tag = i64::from_le_bytes(table[end..end + 8].try_into().unwrap());
        if tag == 0 {
            break;
        }
        end += 16;
    }
    (table[..end].to_vec(), index, link as usize)
}

/// Value of the first DT_NEEDED entry (an offset into the linked
/// string table), or None when the fixture needs nothing.
fn first_needed_value(bytes: &[u8]) -> Option<u64> {
    let (prefix, _, _) = dynamic_prefix(bytes);
    let mut at = 0;
    while at + 16 <= prefix.len() {
        let tag = i64::from_le_bytes(prefix[at..at + 8].try_into().unwrap());
        let val = u64::from_le_bytes(prefix[at + 8..at + 16].try_into().unwrap());
        if tag == 1 {
            return Some(val);
        }
        at += 16;
    }
    None
}

/// Rewrite the first SHT_DYNAMIC in `hostile` (an in-memory image) to
/// `prefix + extra + null`, relocated to file offset `at`. Returns
/// the new table bytes; the caller extends the file and writes them
/// at `at`.
fn relocate_dynamic(hostile: &mut [u8], extra: &[u8], at: u64) -> Vec<u8> {
    let (prefix, index, _) = dynamic_prefix(hostile);
    assert_eq!(extra.len() % 16, 0, "dynamic entries come in 16-byte pairs");
    let mut table = prefix;
    table.extend_from_slice(extra);
    table.extend_from_slice(&[0u8; 16]);
    relocate_section(hostile, index, at, table.len() as u64);
    table
}

/// Shared library that really needs libc: `--no-as-needed` keeps
/// the DT_NEEDED even though the code calls nothing from it, so the
/// dynamic-table crafts have a genuine string to reuse.
fn cc_so_needing_libc(dir: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("{name}.so"));
    std::fs::write(&c, provider_source()).unwrap();
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-Wl,--no-as-needed", "-o"])
        .arg(&so)
        .arg(&c)
        .arg("-lc")
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    so
}

fn write_relocated(path: &Path, hostile: &[u8], parts: &[(u64, &[u8])]) {
    std::fs::write(path, hostile).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let end = parts
        .iter()
        .map(|(off, bytes)| off + bytes.len() as u64)
        .max()
        .unwrap_or(hostile.len() as u64);
    file.set_len(end).unwrap();
    for (off, bytes) in parts {
        file.write_at(bytes, *off).unwrap();
    }
}

#[test]
fn dynamic_table_floods_refuse_with_named_bounds() {
    let d = tmp("elf-dynamic-flood");
    let provider = cc_so_needing_libc(&d, "provider");
    let original = std::fs::read(&provider).unwrap();
    let needed_val = first_needed_value(&original).expect("the fixture needs a library");

    // Control: the unmodified fixture keeps its exact library list.
    let file = std::fs::File::open(&provider).unwrap();
    let control = metered(|m| needed_libraries(&file, m)).unwrap();
    assert!(
        control.iter().any(|name| name.contains("libc")),
        "the control lists its libc: {control:?}"
    );

    // Five thousand DT_NEEDED entries: the entry cap refuses.
    let mut hostile = original.clone();
    let mut extra = Vec::with_capacity(5000 * 16);
    for _ in 0..5000 {
        extra.extend_from_slice(&1i64.to_le_bytes());
        extra.extend_from_slice(&needed_val.to_le_bytes());
    }
    let dyn_off = hostile.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("needed-flood.so");
    write_relocated(&path, &hostile, &[(dyn_off, &table)]);
    let file = std::fs::File::open(&path).unwrap();
    let error =
        metered(|m| needed_libraries(&file, m)).expect_err("five thousand DT_NEEDED must refuse");
    assert!(
        error.contains("4096"),
        "the refusal names the entry bound: {error}"
    );

    // One 5000-byte name: the per-name length cap refuses.
    let mut hostile = original.clone();
    let (_, _, _, link, _) = section_entry(
        &hostile,
        section_index(&hostile, elf::SHT_DYNAMIC).expect("fixture has a dynamic section"),
    );
    let (_, str_off, str_len, _, _) = section_entry(&hostile, link as usize);
    let name_off = str_len;
    let new_str_off = hostile.len() as u64;
    let mut strtab = original[str_off as usize..str_off as usize + str_len as usize].to_vec();
    strtab.extend(std::iter::repeat_n(b'A', 5000));
    strtab.push(0);
    relocate_section(
        &mut hostile,
        link as usize,
        new_str_off,
        strtab.len() as u64,
    );
    let mut extra = Vec::new();
    extra.extend_from_slice(&1i64.to_le_bytes());
    extra.extend_from_slice(&name_off.to_le_bytes());
    let dyn_off = new_str_off + strtab.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("needed-long.so");
    write_relocated(
        &path,
        &hostile,
        &[(new_str_off, &strtab), (dyn_off, &table)],
    );
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m))
        .expect_err("a 5000-byte DT_NEEDED name must refuse");
    assert!(
        error.contains("4096"),
        "the refusal names the length bound: {error}"
    );

    // Seventy thousand skipped entries: the scan cap refuses before
    // the walk spends unbounded time in a giant table.
    let mut hostile = original.clone();
    let mut extra = Vec::with_capacity(70_000 * 16);
    for _ in 0..70_000 {
        extra.extend_from_slice(&0x6fff_fff0i64.to_le_bytes());
        extra.extend_from_slice(&0u64.to_le_bytes());
    }
    let dyn_off = hostile.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("dynamic-scan.so");
    write_relocated(&path, &hostile, &[(dyn_off, &table)]);
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m))
        .expect_err("seventy thousand dynamic entries must refuse");
    assert!(
        error.contains("65536"),
        "the refusal names the scan bound: {error}"
    );
}

#[test]
fn dynamic_name_total_stays_bounded() {
    let d = tmp("elf-dynamic-total");
    let provider = cc_so_needing_libc(&d, "provider");
    let original = std::fs::read(&provider).unwrap();
    let mut hostile = original.clone();

    // Three hundred names of exactly the per-name cap each: every
    // name is admitted alone, but their 1.2 MiB total refuses.
    let (_, _, _, link, _) = section_entry(
        &hostile,
        section_index(&hostile, elf::SHT_DYNAMIC).expect("fixture has a dynamic section"),
    );
    let (_, str_off, str_len, _, _) = section_entry(&hostile, link as usize);
    let new_str_off = hostile.len() as u64;
    let mut strtab = original[str_off as usize..str_off as usize + str_len as usize].to_vec();
    let mut extra = Vec::new();
    for i in 0..300u32 {
        let name_off = strtab.len() as u64;
        strtab.extend(std::iter::repeat_n(b'B' + (i % 26) as u8, 4096));
        strtab.push(0);
        extra.extend_from_slice(&1i64.to_le_bytes());
        extra.extend_from_slice(&name_off.to_le_bytes());
    }
    relocate_section(
        &mut hostile,
        link as usize,
        new_str_off,
        strtab.len() as u64,
    );
    let dyn_off = new_str_off + strtab.len() as u64;
    let table = relocate_dynamic(&mut hostile, &extra, dyn_off);
    let path = d.join("needed-total.so");
    write_relocated(
        &path,
        &hostile,
        &[(new_str_off, &strtab), (dyn_off, &table)],
    );
    let file = std::fs::File::open(&path).unwrap();
    let error = metered(|m| needed_libraries(&file, m))
        .expect_err("1.2 MiB of DT_NEEDED names must refuse");
    assert!(
        error.contains("1048576"),
        "the refusal names the total bound: {error}"
    );
}

#[test]
fn bounded_snapshot_variants_agree_with_legacy_on_small_files() {
    let d = tmp("elf-bounded-parity");
    let provider = cc_so(&d, "provider", provider_source());
    for path in [provider, PathBuf::from("/proc/self/exe")] {
        let file = std::fs::File::open(&path).unwrap();
        let legacy = ElfSnapshot::read(&file).unwrap();
        let (bounded, authoritative) = metered(|m| ElfSnapshot::read_bounded(&file, m)).unwrap();
        assert!(authoritative, "{path:?}: whole bytes stay authoritative");
        assert_eq!(bounded.abi(), legacy.abi(), "{path:?}");
        assert_eq!(bounded.interpreter(), legacy.interpreter(), "{path:?}");
        assert_eq!(
            format!("{:?}", bounded.table_bounds()),
            format!("{:?}", legacy.table_bounds()),
            "{path:?}"
        );
        for probe in [0u64, 1, 0x1000, 0x10000] {
            assert_eq!(
                bounded.is_executable_offset(probe),
                legacy.is_executable_offset(probe),
                "{path:?} at {probe:#x}"
            );
        }
        let wanted = ["C_GetFunctionList", "C_Sign"];
        assert_eq!(
            metered(|m| exports_matching_bounded(&file, &wanted, m)).unwrap(),
            (exports_matching(&file, &wanted).unwrap(), true),
            "{path:?}"
        );
        assert_eq!(
            metered(|m| symbol_file_offset_bounded(&file, "C_GetFunctionList", m)).unwrap(),
            (
                symbol_file_offset(&file, "C_GetFunctionList").unwrap(),
                true
            ),
            "{path:?}"
        );
        assert_eq!(
            metered(|m| symbol_file_offset_bounded(&file, "C_NotThere", m))
                .unwrap()
                .0,
            None,
            "{path:?}: a miss stays a miss"
        );
    }
}

#[test]
fn bounded_snapshot_proves_a_fifty_gigabyte_prefix() {
    let d = tmp("elf-bounded-50g");
    let provider = cc_so(&d, "provider", provider_source());
    let original = std::fs::read(&provider).unwrap();
    let path = d.join("fifty.so");
    std::fs::write(&path, &original).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(50 * 1024 * 1024 * 1024).unwrap();
    drop(file);

    // Fifty gibibytes complete on bounded memory: the tables land
    // early, so every bounded query answers authoritatively from the
    // prefix — and the legacy entry query (migrated inside) too.
    let file = std::fs::File::open(&path).unwrap();
    let wanted = ["C_GetFunctionList"];
    let (exports, authoritative) =
        metered(|m| exports_matching_bounded(&file, &wanted, m)).unwrap();
    assert!(authoritative);
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].0, "C_GetFunctionList");
    let (symbol, authoritative) =
        metered(|m| symbol_file_offset_bounded(&file, "C_GetFunctionList", m)).unwrap();
    assert!(authoritative);
    assert_eq!(symbol, Some(exports[0].1));
    let (missing, authoritative) =
        metered(|m| symbol_file_offset_bounded(&file, "C_NotThere", m)).unwrap();
    assert!(authoritative);
    assert_eq!(missing, None);
    let legacy = std::fs::File::open(&provider).unwrap();
    assert_eq!(
        entry_file_offset(&file).unwrap(),
        entry_file_offset(&legacy).unwrap(),
        "the entry translation is pure arithmetic over validated segments"
    );
}

#[test]
fn bounded_snapshot_marks_a_sectionless_prefix_partial() {
    let d = tmp("elf-bounded-sectionless-prefix");
    let provider = cc_so(&d, "provider", provider_source());
    let mut bytes = std::fs::read(&provider).unwrap();
    // Drop the section table: no symbol table is in view, so no miss
    // proves a negative — over a prefix exactly as over whole bytes.
    bytes[40..48].copy_from_slice(&0u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&0u16.to_le_bytes());
    bytes[62..64].copy_from_slice(&0u16.to_le_bytes());
    let path = d.join("sectionless-big.so");
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    file.set_len(200 * 1024 * 1024).unwrap();
    drop(file);

    // Past the retention every bounded query parses the prefix — and
    // every miss stays unproven, never a negative.
    let file = std::fs::File::open(&path).unwrap();
    let wanted = ["C_GetFunctionList"];
    let (exports, authoritative) =
        metered(|m| exports_matching_bounded(&file, &wanted, m)).unwrap();
    assert!(exports.is_empty());
    assert!(
        !authoritative,
        "a section-less prefix proves no exports negative"
    );
    let (missing, authoritative) =
        metered(|m| symbol_file_offset_bounded(&file, "C_GetFunctionList", m)).unwrap();
    assert_eq!(missing, None);
    assert!(
        !authoritative,
        "a section-less prefix proves no symbol negative"
    );
    let (snapshot, authoritative) = metered(|m| ElfSnapshot::read_bounded(&file, m)).unwrap();
    assert!(
        !authoritative,
        "a section-less prefix snapshot stays partial"
    );
    assert_eq!(snapshot.defined_symbol("C_GetFunctionList").unwrap(), None);
}
