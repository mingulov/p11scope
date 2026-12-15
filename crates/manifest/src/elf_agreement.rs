//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Section/dynamic agreement: the section view of the dynamic
//! symbols must match the loader's `PT_DYNAMIC` view (same starts,
//! ranges inside section spans, hash-established runtime extent
//! covered), or an exports miss stays unproven. [`crate::elf`]
//! re-exports the verdicts so callers keep their paths.
use crate::elf::MAX_DYNAMIC_ENTRIES_SCANNED;
use crate::elf_hash::{
    HashWorkBudget, gnu_count_from_parsed, gnu_resolve_from_parsed, parse_gnu_table,
    parse_sysv_table, sysv_count_from_parsed, sysv_resolve_from_parsed,
};
use crate::elf_tables::elf_header_layout;
use object::elf;

/// Whether the section view and the dynamic-segment view of the
/// dynamic symbols are the same table: the section-driven walk sees
/// every symbol the loader could resolve, so its miss is a certain
/// negative. `loads` are the `PT_LOAD` `(vaddr, file_off, filesz)`
/// triples for address translation, `spans` the section file ranges
/// (`dynamic` is the `PT_DYNAMIC` array bytes; each hash table must
/// start its section exactly, and the count stays inside the
/// section's end), and `read_at` fetches hash bytes by file offset
/// (a slice for retained bytes, positioned reads for scattered ones
/// — the agreement logic is identical either way).
///
/// Every check fail-doubts: the dynamic array must terminate in
/// `DT_NULL` inside the scan cap with `DT_SYMTAB`/`DT_STRTAB`/
/// `DT_STRSZ` present, both addresses must translate inside a load,
/// both starts must equal the section starts exactly, the loader's
/// string range must fit the section strings, the symbol stride must
/// match the class, and the ONE hash table the loader reads (GNU
/// when its tag is present, else SysV) must validate with a count
/// equal to the section's symbol count — the unchosen table is
/// never consulted, valid or not.
/// An empty or truncated section table over a live runtime table —
/// the decoy shape — therefore doubts instead of clearing. No
/// allocation scales with file content: the entry scan and the chain
/// walk are capped counts over fetched bytes.
/// The section spans the symbol-view agreement compares: the
/// dynamic symbols and their strings plus the hash sections that
/// bound the runtime extent. Original file offsets in all four.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SymbolViewSpans {
    pub dynsym: (u64, u64),
    pub strtab: (u64, u64),
    pub hash: Option<(u64, u64)>,
    pub gnu_hash: Option<(u64, u64)>,
}

/// The loader-view tags the agreement and resolution proofs share:
/// symbol/string table addresses, the string size, the present hash
/// forms, and the symbol stride. One parser, so the extent proof and
/// the name-resolution proof can never read different tables.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DynamicTags {
    pub symtab: u64,
    pub strtab: u64,
    pub strsz: u64,
    pub hash: Option<u64>,
    pub gnu_hash: Option<u64>,
    pub syment: Option<u64>,
}

/// The dynamic array's loader-view tags: the array must terminate in
/// `DT_NULL` inside the scan cap with `DT_SYMTAB`/`DT_STRTAB`/
/// `DT_STRSZ` present, else the loader has no symbol view to agree
/// with. No allocation scales with file content: the entry scan is a
/// capped count over the fetched bytes.
pub(crate) fn parse_dynamic_tags(dynamic: &[u8], class64: bool) -> Option<DynamicTags> {
    let entry_size = if class64 { 16usize } else { 8usize };
    let mut symtab = None;
    let mut strtab = None;
    let mut strsz = None;
    let mut hash = None;
    let mut gnu_hash = None;
    let mut syment = None;
    let mut saw_null = false;
    for index in 0..MAX_DYNAMIC_ENTRIES_SCANNED {
        let Some(entry) = dynamic.get(index * entry_size..(index + 1) * entry_size) else {
            break;
        };
        let (tag, value) = if class64 {
            (
                i64::from_le_bytes(entry[0..8].try_into().unwrap()),
                u64::from_le_bytes(entry[8..16].try_into().unwrap()),
            )
        } else {
            (
                i32::from_le_bytes(entry[0..4].try_into().unwrap()) as i64,
                u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64,
            )
        };
        if tag == 0 {
            saw_null = true;
            break;
        }
        match tag {
            t if t == elf::DT_SYMTAB => symtab = Some(value),
            t if t == elf::DT_STRTAB => strtab = Some(value),
            t if t == elf::DT_STRSZ => strsz = Some(value),
            t if t == elf::DT_HASH => hash = Some(value),
            t if t == elf::DT_GNU_HASH => gnu_hash = Some(value),
            t if t == elf::DT_SYMENT => syment = Some(value),
            _ => {}
        }
    }
    if !saw_null {
        return None;
    }
    let (Some(symtab), Some(strtab), Some(strsz)) = (symtab, strtab, strsz) else {
        return None;
    };
    Some(DynamicTags {
        symtab,
        strtab,
        strsz,
        hash,
        gnu_hash,
        syment,
    })
}

/// Whether `[addr, addr + len)` lies inside one load's file-backed
/// memory (`vaddr..vaddr + filesz`): the loader reads file bytes
/// only there — past `filesz` it reads loader zeros, never the
/// file's words, so a structure crossing the edge is outside the
/// plain case however valid its section bytes are.
fn load_contains(loads: &[(u64, u64, u64)], addr: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    loads.iter().any(|(vaddr, _, filesz)| {
        addr >= *vaddr && vaddr.checked_add(*filesz).is_some_and(|limit| end <= limit)
    })
}

/// A loader virtual address to its file offset through the `PT_LOAD`
/// `(vaddr, file_off, filesz)` triples: inside a segment's file
/// range, else the address names no proven byte. The loader maps
/// segments in program order over one reservation, so where
/// ranges overlap the last segment's bytes are the ones resident:
/// the last containing segment wins, matching the mapping.
pub(crate) fn translate_load_addr(loads: &[(u64, u64, u64)], addr: u64) -> Option<u64> {
    loads.iter().rev().find_map(|(vaddr, off, filesz)| {
        addr.checked_sub(*vaddr)
            .filter(|relative| *relative < *filesz)
            .and_then(|relative| off.checked_add(relative))
    })
}

/// The one loader-view check for a `PT_DYNAMIC` segment: the
/// loader reads the dynamic array at `p_vaddr` mapped through the
/// `PT_LOAD`s, never at `p_offset` directly. The segment's address
/// must land exactly on its file range and the whole
/// `[p_vaddr, p_vaddr + p_filesz)` extent must lie inside one
/// load's file-backed memory — otherwise the bytes at `p_offset`
/// are not the array the loader reads.
pub(crate) fn loader_dynamic_segment_agrees(
    loads: &[(u64, u64, u64)],
    vaddr: u64,
    offset: u64,
    filesz: u64,
) -> bool {
    translate_load_addr(loads, vaddr) == Some(offset) && load_contains(loads, vaddr, filesz)
}

/// Whether the section view agrees with the loader view on the
/// symbol tables: symbol/string starts and string size match, the
/// stride matches, and the ONE hash table the loader reads (GNU
/// when its tag is present, else SysV) validates with a count that
/// equals the section's symbol count. Any other shape — no hash
/// tag, a disagreeing or invalid chosen table, a count that merely
/// fits — doubts. This deliberately stops modelling the loader:
/// the unchosen table is never consulted, valid or not. The table
/// parses once and the count walk spends from the proof's shared
/// [`HashWorkBudget`]; exhaustion doubts.
pub(crate) fn dynamic_symbol_views_agree(
    loads: &[(u64, u64, u64)],
    spans: SymbolViewSpans,
    dynamic: &[u8],
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    budget: &mut HashWorkBudget,
) -> bool {
    let SymbolViewSpans {
        dynsym: dynsym_span,
        strtab: strtab_span,
        hash: hash_span,
        gnu_hash: gnu_span,
    } = spans;
    let stride = if class64 { 24u64 } else { 16u64 };
    let Some(tags) = parse_dynamic_tags(dynamic, class64) else {
        return false;
    };
    let DynamicTags {
        symtab,
        strtab,
        strsz,
        hash,
        gnu_hash,
        syment,
    } = tags;
    let translate = |addr: u64| translate_load_addr(loads, addr);
    let (Some(symtab_off), Some(strtab_off)) = (translate(symtab), translate(strtab)) else {
        return false;
    };
    if symtab_off != dynsym_span.0 || strtab_off != strtab_span.0 {
        return false;
    }
    let Some(strtab_end) = strtab_off.checked_add(strsz) else {
        return false;
    };
    let Some(section_strtab_end) = strtab_span.0.checked_add(strtab_span.1) else {
        return false;
    };
    // The loader's string range is exactly the section span: a
    // smaller `DT_STRSZ` leaves slack the walks could read names
    // from outside loader memory, a larger one reads past it.
    if strtab_end != section_strtab_end {
        return false;
    }
    if syment.is_some_and(|syment| syment != stride) {
        return false;
    }
    // Every loader-visible extent the proof reads must lie inside
    // one load's file-backed memory, not just start there: the
    // symbol table, the loader's string range, and (below) the
    // chosen hash span.
    if !load_contains(loads, symtab, dynsym_span.1) || !load_contains(loads, strtab, strsz) {
        return false;
    }
    // The loader reads GNU when its tag is present, else SysV:
    // exactly that table must agree and validate. The unchosen
    // table is never consulted, however valid or broken.
    let count: u64 = match (gnu_hash, hash) {
        (Some(tag), _) => {
            let (Some(span), Some(hash_off)) = (gnu_span, translate(tag)) else {
                return false;
            };
            if hash_off != span.0 || !load_contains(loads, tag, span.1) {
                return false;
            }
            let Some(hash_end) = span.0.checked_add(span.1) else {
                return false;
            };
            let Some(mut parsed) = parse_gnu_table(hash_off, hash_end, class64, read_at, budget)
            else {
                return false;
            };
            let Some(count) = gnu_count_from_parsed(&mut parsed, read_at, budget) else {
                return false;
            };
            count
        }
        (None, Some(tag)) => {
            let (Some(span), Some(hash_off)) = (hash_span, translate(tag)) else {
                return false;
            };
            if hash_off != span.0 || !load_contains(loads, tag, span.1) {
                return false;
            }
            let Some(hash_end) = span.0.checked_add(span.1) else {
                return false;
            };
            let Some(parsed) = parse_sysv_table(hash_off, hash_end, read_at, budget) else {
                return false;
            };
            let Some(count) = sysv_count_from_parsed(&parsed, budget) else {
                return false;
            };
            count
        }
        (None, None) => return false,
    };
    // The section count must AGREE with the table count, not merely
    // cover it: trailing entries the table never reaches are
    // outside the plain case.
    if dynsym_span.1 % stride != 0 {
        return false;
    }
    count.saturating_mul(stride) == dynsym_span.1
}

/// The shared inputs both hash-agreement proofs read: the
/// loader's triples, the section spans, the dynamic array, and the
/// proven symbol bytes (a retained slice or the fetched ranges).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SymbolViews<'a> {
    pub loads: &'a [(u64, u64, u64)],
    pub spans: SymbolViewSpans,
    pub dynamic: &'a [u8],
    pub class64: bool,
    pub dynsym: &'a [u8],
    pub dynstr: &'a [u8],
}

/// Whether every found export name resolves through the loader's
/// hash table (GNU when its tag is present, else SysV): the
/// positive half of [`dynamic_symbol_views_agree`]. Agreement proves the section
/// covers the runtime extent (a miss is a certain negative); this
/// proves each found name is loader-resolvable (a positive is a
/// certain positive). A structurally valid but blind hash — zeroed
/// buckets over a live section table — fits any extent yet resolves
/// nothing, so extent agreement alone would clear a false positive.
/// `hash_at` fetches hash bytes by file offset, like the extent
/// counters. Names resolve through the ONE table the loader reads
/// (GNU when its tag is present, else SysV): a name the chosen
/// table resolves counts, and a name it misses fails the whole
/// proof — the unchosen table is never consulted, however
/// resolving. Every check fail-doubts, mirroring the extent
/// proof's loader-view checks, so resolution can never validate
/// against a decoy table the extent proof rejected. Duplicate names
/// resolve once: the table parses once per proof and every unique
/// name walks the same parse, spending from the proof's shared
/// [`HashWorkBudget`]; exhaustion doubts.
pub(crate) fn found_names_resolve(
    views: &SymbolViews<'_>,
    hash_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
    names: &[&str],
    budget: &mut HashWorkBudget,
) -> bool {
    if names.is_empty() {
        return true;
    }
    let SymbolViews {
        loads,
        spans,
        dynamic,
        class64,
        dynsym,
        dynstr,
    } = *views;
    let SymbolViewSpans {
        dynsym: dynsym_span,
        strtab: strtab_span,
        hash: hash_span,
        gnu_hash: gnu_span,
    } = spans;
    let stride = if class64 { 24u64 } else { 16u64 };
    let Some(tags) = parse_dynamic_tags(dynamic, class64) else {
        return false;
    };
    let translate = |addr: u64| translate_load_addr(loads, addr);
    let (Some(symtab_off), Some(strtab_off)) = (translate(tags.symtab), translate(tags.strtab))
    else {
        return false;
    };
    if symtab_off != dynsym_span.0 || strtab_off != strtab_span.0 {
        return false;
    }
    let Some(strtab_end) = strtab_off.checked_add(tags.strsz) else {
        return false;
    };
    let Some(section_strtab_end) = strtab_span.0.checked_add(strtab_span.1) else {
        return false;
    };
    if strtab_end != section_strtab_end {
        return false;
    }
    if tags.syment.is_some_and(|syment| syment != stride) {
        return false;
    }
    if !load_contains(loads, tags.symtab, dynsym_span.1)
        || !load_contains(loads, tags.strtab, tags.strsz)
    {
        return false;
    }
    let form_span = |tag: Option<u64>, span: Option<(u64, u64)>| {
        let (Some(addr), Some(span)) = (tag, span) else {
            return None;
        };
        let off = translate(addr)?;
        if off != span.0 || !load_contains(loads, addr, span.1) {
            return None;
        }
        let end = span.0.checked_add(span.1)?;
        Some((span.0, end))
    };
    // GNU when its tag is present, else SysV — the loader's choice;
    // a missing or disagreeing chosen span doubts outright. One
    // parse serves every unique name; twins never re-walk.
    let mut unique: Vec<&str> = names.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if tags.gnu_hash.is_some() {
        let Some((off, end)) = form_span(tags.gnu_hash, gnu_span) else {
            return false;
        };
        let Some(mut parsed) = parse_gnu_table(off, end, class64, hash_at, budget) else {
            return false;
        };
        unique
            .iter()
            .all(|name| gnu_resolve_from_parsed(&mut parsed, hash_at, dynsym, dynstr, name, budget))
    } else if tags.hash.is_some() {
        let Some((off, end)) = form_span(tags.hash, hash_span) else {
            return false;
        };
        let Some(parsed) = parse_sysv_table(off, end, hash_at, budget) else {
            return false;
        };
        unique
            .iter()
            .all(|name| sysv_resolve_from_parsed(&parsed, dynsym, dynstr, class64, name, budget))
    } else {
        false
    }
}

/// The symbol views a retained prefix (or whole bytes) holds: the
/// loader's `PT_LOAD` triples, the section spans, the dynamic
/// array, and the symbol bytes both agreement proofs read. One
/// parse feeds the extent proof ([`dynamic_symbol_views_agree`])
/// and the resolution proof ([`found_names_resolve`]), so the two
/// verdicts can never read different tables.
#[derive(Debug)]
pub(crate) enum PrefixSymbolShape<'a> {
    /// No section table, no dynamic symbol table, or no dynamic
    /// segment: only the dynamic-segment presence decides (a file
    /// without one has no dynamic exports by construction).
    NoSectionView { has_dynamic_segment: bool },
    /// A full section view over a live dynamic segment.
    SectionView {
        loads: Vec<(u64, u64, u64)>,
        spans: SymbolViewSpans,
        dynamic: &'a [u8],
        class64: bool,
        dynsym: &'a [u8],
        dynstr: &'a [u8],
    },
}

/// The symbol views inside retained `data`, or `None` when the
/// headers are corrupt: program headers, the section table, the
/// first dynamic symbol table and its linked strings, and the first
/// hash table of each kind — every span admitted only inside
/// `data`. Extended counts come from section 0, mirroring the
/// bounds gate's rules. No I/O.
pub(crate) fn prefix_symbol_shape(data: &[u8]) -> Option<PrefixSymbolShape<'_>> {
    fn word<const N: usize>(bytes: &[u8], at: usize) -> Option<u64> {
        let slice = bytes.get(at..at + N)?;
        let mut padded = [0u8; 8];
        padded[..N].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    }
    let class = data.get(4).copied().unwrap_or(0);
    let layout = elf_header_layout(class)?;
    if data.len() < layout.ehdr {
        return None;
    }
    // File offsets are class-width (8 bytes on 64-bit, 4 on 32-bit).
    let wide = layout.w_size == 8;
    let phoff = (if wide {
        word::<8>(data, layout.o_phoff)
    } else {
        word::<4>(data, layout.o_phoff)
    })?;
    let phentsize = word::<2>(data, layout.o_phentsize)?;
    let e_phnum = word::<2>(data, layout.o_phnum)?;
    let shoff = (if wide {
        word::<8>(data, layout.o_shoff)
    } else {
        word::<4>(data, layout.o_shoff)
    })?;
    let shentsize = word::<2>(data, layout.o_shentsize)?;
    let e_shnum = word::<2>(data, layout.o_shnum)?;
    let phentsize = phentsize as usize;
    let mut phnum = e_phnum as usize;
    let shentsize = shentsize as usize;
    let mut shnum = e_shnum as usize;
    // Extended counts live in section 0; read the real ones (a
    // prefix that cannot even name its tables proves nothing).
    if (phnum == 0xffff || shnum == 0) && shoff != 0 {
        if shentsize != layout.shdr {
            return None;
        }
        let end = shoff.checked_add(layout.shdr as u64)?;
        if end > data.len() as u64 {
            return None;
        }
        let first_at = shoff as usize;
        let first = data.get(first_at..first_at + layout.shdr)?;
        // Extended counts: the real program count rides section 0's
        // info, the real section count its size (mirrors the bounds
        // gate's extended-count rules).
        if phnum == 0xffff {
            let real = word::<4>(first, layout.o_info)?;
            phnum = real as usize;
        }
        if shnum == 0 {
            let size = if layout.w_size == 8 {
                word::<8>(first, layout.o_size)
            } else {
                word::<4>(first, layout.o_size)
            };
            let size = size?;
            let size = usize::try_from(size).ok()?;
            shnum = size;
        }
    }
    // Program headers: present and inside the data (the parse
    // requires them, so this only fires on corrupt headers).
    let phdr = layout.phdr;
    if phentsize != 0 && phentsize != phdr {
        return None;
    }
    let table_len = (phnum as u64).saturating_mul(phdr as u64);
    let ph_end = phoff.checked_add(table_len)?;
    if ph_end > data.len() as u64 {
        return None;
    }
    // Program field offsets are class-shaped (the 32-bit header
    // orders offset before flags, the 64-bit one after).
    let (o_p_offset, o_p_vaddr, o_p_filesz) = if wide {
        (8usize, 16usize, 32usize)
    } else {
        (4usize, 8usize, 16usize)
    };
    let phdr_field = |at: usize, field: usize| -> Option<u64> {
        let bytes = data.get(at + field..at + field + layout.w_size)?;
        let mut padded = [0u8; 8];
        padded[..layout.w_size].copy_from_slice(bytes);
        Some(u64::from_le_bytes(padded))
    };
    let mut loads = Vec::new();
    let mut dynamic_range = None;
    let mut dynamic_vaddr = None;
    let mut has_dynamic_segment = false;
    for index in 0..phnum {
        let at = phoff as usize + index * phdr;
        let tag = data
            .get(at..at + 4)
            .map(|tag| u32::from_le_bytes(tag.try_into().unwrap()))?;
        if tag == elf::PT_LOAD {
            let (Some(offset), Some(vaddr), Some(filesz)) = (
                phdr_field(at, o_p_offset),
                phdr_field(at, o_p_vaddr),
                phdr_field(at, o_p_filesz),
            ) else {
                return None;
            };
            loads.push((vaddr, offset, filesz));
        } else if tag == elf::PT_DYNAMIC {
            has_dynamic_segment = true;
            if dynamic_range.is_none() {
                let (Some(offset), Some(vaddr), Some(filesz)) = (
                    phdr_field(at, o_p_offset),
                    phdr_field(at, o_p_vaddr),
                    phdr_field(at, o_p_filesz),
                ) else {
                    return None;
                };
                dynamic_range = Some((offset, filesz));
                dynamic_vaddr = Some(vaddr);
            }
        }
    }
    // The loader reads the dynamic array at `p_vaddr`, mapped
    // through the loads — never at `p_offset` directly. A segment
    // whose address does not land exactly on its file range inside
    // one load names a different array than the bytes sliced here:
    // doubt as a sectionless dynamic file (miss unproven).
    if let (Some((offset, filesz)), Some(vaddr)) = (dynamic_range, dynamic_vaddr)
        && !loader_dynamic_segment_agrees(&loads, vaddr, offset, filesz)
    {
        return Some(PrefixSymbolShape::NoSectionView {
            has_dynamic_segment: true,
        });
    }
    // No section table: a dynamic segment may carry exports the
    // section-driven walk never sees, so the miss is unproven. A
    // file without a dynamic segment has no dynamic exports by
    // construction, so the empty walk is a certain negative. (The
    // defined-symbol walk keeps its own doubt — see
    // `symbol_file_offset_bounded`.)
    if shoff == 0 || shnum == 0 {
        return Some(PrefixSymbolShape::NoSectionView {
            has_dynamic_segment,
        });
    }
    if shentsize != layout.shdr {
        return None;
    }
    let table_len = (shnum as u64).saturating_mul(layout.shdr as u64);
    let sh_end = shoff.checked_add(table_len)?;
    if sh_end > data.len() as u64 {
        return None;
    }
    let shoff = shoff as usize;
    // Section field offsets follow the class layout (offset just
    // before size, link just before info).
    let o_off = layout.o_size.saturating_sub(layout.w_size);
    let o_link = layout.o_info.saturating_sub(4);
    let section_span = |entry: &[u8]| -> Option<(u64, u64)> {
        let off = {
            let mut padded = [0u8; 8];
            padded[..layout.w_size].copy_from_slice(&entry[o_off..o_off + layout.w_size]);
            u64::from_le_bytes(padded)
        };
        let len = {
            let mut padded = [0u8; 8];
            padded[..layout.w_size]
                .copy_from_slice(&entry[layout.o_size..layout.o_size + layout.w_size]);
            u64::from_le_bytes(padded)
        };
        let end = off.checked_add(len)?;
        (end <= data.len() as u64).then_some((off, len))
    };
    let mut found_dynsym = None;
    let mut hash_span = None;
    let mut gnu_span = None;
    for index in 0..shnum {
        let at = shoff + index.saturating_mul(layout.shdr);
        let entry = data.get(at..at + layout.shdr)?;
        let section_type = u32::from_le_bytes(entry[4..8].try_into().unwrap());
        // The hash tables bound the runtime extent check: the first
        // of each kind wins, like the symbol table below.
        if section_type == elf::SHT_HASH && hash_span.is_none() {
            let span = section_span(entry)?;
            hash_span = Some(span);
            continue;
        }
        if section_type == elf::SHT_GNU_HASH && gnu_span.is_none() {
            let span = section_span(entry)?;
            gnu_span = Some(span);
            continue;
        }
        if section_type != elf::SHT_DYNSYM || found_dynsym.is_some() {
            continue;
        }
        let dynsym_span = section_span(entry)?;
        let link = u32::from_le_bytes(entry[o_link..o_link + 4].try_into().unwrap()) as usize;
        if link >= shnum {
            return None;
        }
        let linked = shoff + link.saturating_mul(layout.shdr);
        let linked = data.get(linked..linked + layout.shdr)?;
        let strtab_span = section_span(linked)?;
        found_dynsym = Some((dynsym_span, strtab_span));
    }
    // The first dynamic symbol table and its strings are inside the
    // data exactly when the walk's bytes are; without one, a dynamic
    // segment may still carry exports the section-driven walk misses.
    // With one, the section view must agree with the dynamic segment
    // view (same starts, loader ranges inside the section spans, the
    // hash-established runtime extent covered): an empty or
    // truncated section table over a live runtime table doubts.
    let Some((dynsym_span, strtab_span)) = found_dynsym else {
        return Some(PrefixSymbolShape::NoSectionView {
            has_dynamic_segment,
        });
    };
    if !has_dynamic_segment {
        return Some(PrefixSymbolShape::NoSectionView {
            has_dynamic_segment,
        });
    }
    let (dyn_off, dyn_filesz) = dynamic_range?;
    let dyn_off = usize::try_from(dyn_off).ok()?;
    let dyn_filesz = usize::try_from(dyn_filesz).ok()?;
    let dyn_end = dyn_off.checked_add(dyn_filesz)?;
    let dynamic = data.get(dyn_off..dyn_end)?;
    // The spans above were admitted only inside the data, so these
    // slices cannot fail; the checks keep the shape total anyway.
    let slice = |span: (u64, u64)| {
        let off = usize::try_from(span.0).ok()?;
        let len = usize::try_from(span.1).ok()?;
        data.get(off..off.checked_add(len)?)
    };
    let (Some(dynsym), Some(dynstr)) = (slice(dynsym_span), slice(strtab_span)) else {
        return None;
    };
    Some(PrefixSymbolShape::SectionView {
        loads,
        spans: SymbolViewSpans {
            dynsym: dynsym_span,
            strtab: strtab_span,
            hash: hash_span,
            gnu_hash: gnu_span,
        },
        dynamic,
        class64: wide,
        dynsym,
        dynstr,
    })
}

/// Whether an exports answer parsed from `data` (a retained prefix,
/// or whole bytes) is authoritative: every byte the symbol walks
/// could touch is inside `data`, and no symbols hide where the
/// parser cannot see them.
///
/// The parse itself proves the first half: `object` reads program
/// headers, the section table, the symbol tables, and their linked
/// string tables eagerly, so a successful parse over a prefix means
/// every exports-relevant byte landed inside it (tables past the
/// prefix fail the parse instead). The second half is proven by
/// agreement (see [`dynamic_symbol_views_agree`]): `object` finds
/// symbols through section headers only, so when a `PT_DYNAMIC`
/// segment is present the section starts must equal the translated
/// dynamic addresses exactly and the hash-established runtime extent
/// must fit the section spans — an empty or truncated section table
/// over a live runtime table doubts. A file without `SHT_DYNSYM`
/// that still carries a `PT_DYNAMIC` segment, and corrupt headers,
/// report false. Found exports are positives only with
/// [`found_exports_resolve_within_prefix`]: real bytes never
/// fabricate a name, but only a hash-resolved name is a loader
/// export. A sectionless file without a dynamic segment reports
/// true: no dynamic segment means no dynamic exports by
/// construction, so the empty walk is a certain negative (the
/// defined-symbol walk answers separately — see
/// [`symbol_file_offset_bounded`]). The caller shares one
/// [`HashWorkBudget`] across this and the resolution half. No I/O.
pub(crate) fn exports_proof_within_prefix(data: &[u8], budget: &mut HashWorkBudget) -> bool {
    match prefix_symbol_shape(data) {
        None => false,
        Some(PrefixSymbolShape::NoSectionView {
            has_dynamic_segment,
        }) => !has_dynamic_segment,
        Some(PrefixSymbolShape::SectionView {
            loads,
            spans,
            dynamic,
            class64,
            ..
        }) => dynamic_symbol_views_agree(
            &loads,
            spans,
            dynamic,
            class64,
            &|off, len| {
                let at = usize::try_from(off).ok()?;
                let end = at.checked_add(len)?;
                data.get(at..end).map(<[u8]>::to_vec)
            },
            budget,
        ),
    }
}

/// Whether every found export in `names` resolves through the hash
/// tables retained in `data`: the positive half of
/// [`exports_proof_within_prefix`]. An empty list holds vacuously;
/// without a section view over a live dynamic segment (or on
/// corrupt headers) a found name is never loader-resolvable. See
/// [`found_names_resolve`]. Shares the proof's [`HashWorkBudget`]
/// with the extent half. No I/O.
pub(crate) fn found_exports_resolve_within_prefix(
    data: &[u8],
    names: &[&str],
    budget: &mut HashWorkBudget,
) -> bool {
    if names.is_empty() {
        return true;
    }
    match prefix_symbol_shape(data) {
        Some(PrefixSymbolShape::SectionView {
            loads,
            spans,
            dynamic,
            class64,
            dynsym,
            dynstr,
        }) => {
            let views = SymbolViews {
                loads: &loads,
                spans,
                dynamic,
                class64,
                dynsym,
                dynstr,
            };
            found_names_resolve(
                &views,
                &|off, len| {
                    let at = usize::try_from(off).ok()?;
                    let end = at.checked_add(len)?;
                    data.get(at..end).map(<[u8]>::to_vec)
                },
                names,
                budget,
            )
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "elf_agreement_tests.rs"]
mod agreement_tests;
