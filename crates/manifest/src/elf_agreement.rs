//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Section/dynamic agreement: the section view of the dynamic
//! symbols must match the loader's `PT_DYNAMIC` view (same starts,
//! ranges inside section spans, hash-established runtime extent
//! covered), or an exports miss stays unproven. [`crate::elf`]
//! re-exports the verdicts so callers keep their paths.
use crate::elf::MAX_DYNAMIC_ENTRIES_SCANNED;
use crate::elf_hash::{gnu_hash_symbol_count, sysv_hash_symbol_count};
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
/// match the class, and every present hash table must validate with
/// its runtime extent (SysV reachable-maximum, GNU highest-bucket
/// chain end) fitting the section symbols — loaders may resolve
/// through either table, so one form never bounds the other.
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

pub(crate) fn dynamic_symbol_views_agree(
    loads: &[(u64, u64, u64)],
    spans: SymbolViewSpans,
    dynamic: &[u8],
    class64: bool,
    read_at: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> bool {
    let SymbolViewSpans {
        dynsym: dynsym_span,
        strtab: strtab_span,
        hash: hash_span,
        gnu_hash: gnu_span,
    } = spans;
    let entry_size = if class64 { 16usize } else { 8usize };
    let stride = if class64 { 24u64 } else { 16u64 };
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
        return false;
    }
    let (Some(symtab), Some(strtab), Some(strsz)) = (symtab, strtab, strsz) else {
        return false;
    };
    let translate = |addr: u64| {
        loads.iter().find_map(|(vaddr, off, filesz)| {
            addr.checked_sub(*vaddr)
                .filter(|relative| *relative < *filesz)
                .and_then(|relative| off.checked_add(relative))
        })
    };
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
    if strtab_end > section_strtab_end {
        return false;
    }
    if syment.is_some_and(|syment| syment != stride) {
        return false;
    }
    // Every present hash form must validate and fit: loaders may
    // resolve through either table, so one small-but-valid form never
    // bounds the other — the runtime extent is the largest proven one.
    let mut extent: Option<u64> = None;
    if let Some(hash) = hash {
        let (Some(span), Some(hash_off)) = (hash_span, translate(hash)) else {
            return false;
        };
        if hash_off != span.0 {
            return false;
        }
        let Some(hash_end) = span.0.checked_add(span.1) else {
            return false;
        };
        let Some(sysv_count) = sysv_hash_symbol_count(hash_off, hash_end, read_at) else {
            return false;
        };
        extent = Some(sysv_count);
    }
    if let Some(gnu_hash) = gnu_hash {
        let (Some(span), Some(hash_off)) = (gnu_span, translate(gnu_hash)) else {
            return false;
        };
        if hash_off != span.0 {
            return false;
        }
        let Some(hash_end) = span.0.checked_add(span.1) else {
            return false;
        };
        let Some(gnu_count) = gnu_hash_symbol_count(hash_off, hash_end, class64, read_at) else {
            return false;
        };
        extent = Some(extent.map_or(gnu_count, |proven| proven.max(gnu_count)));
    }
    let Some(count) = extent else {
        return false;
    };
    let Some(runtime_end) = symtab_off.checked_add(count.saturating_mul(stride)) else {
        return false;
    };
    let Some(section_end) = dynsym_span.0.checked_add(dynsym_span.1) else {
        return false;
    };
    runtime_end <= section_end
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
/// report false: found exports stay sound positives (real bytes
/// never fabricate a name), but a miss is unproven, never a
/// negative. A sectionless file without a dynamic segment reports
/// true: no dynamic segment means no dynamic exports by
/// construction, so the empty walk is a certain negative (the
/// defined-symbol walk answers separately — see
/// [`symbol_file_offset_bounded`]). No I/O.
pub(crate) fn exports_proof_within_prefix(data: &[u8]) -> bool {
    fn word<const N: usize>(bytes: &[u8], at: usize) -> Option<u64> {
        let slice = bytes.get(at..at + N)?;
        let mut padded = [0u8; 8];
        padded[..N].copy_from_slice(slice);
        Some(u64::from_le_bytes(padded))
    }
    let class = data.get(4).copied().unwrap_or(0);
    let Some(layout) = elf_header_layout(class) else {
        return false;
    };
    if data.len() < layout.ehdr {
        return false;
    }
    // File offsets are class-width (8 bytes on 64-bit, 4 on 32-bit).
    let wide = layout.w_size == 8;
    let Some(phoff) = (if wide {
        word::<8>(data, layout.o_phoff)
    } else {
        word::<4>(data, layout.o_phoff)
    }) else {
        return false;
    };
    let Some(phentsize) = word::<2>(data, layout.o_phentsize) else {
        return false;
    };
    let Some(e_phnum) = word::<2>(data, layout.o_phnum) else {
        return false;
    };
    let Some(shoff) = (if wide {
        word::<8>(data, layout.o_shoff)
    } else {
        word::<4>(data, layout.o_shoff)
    }) else {
        return false;
    };
    let Some(shentsize) = word::<2>(data, layout.o_shentsize) else {
        return false;
    };
    let Some(e_shnum) = word::<2>(data, layout.o_shnum) else {
        return false;
    };
    let phentsize = phentsize as usize;
    let mut phnum = e_phnum as usize;
    let shentsize = shentsize as usize;
    let mut shnum = e_shnum as usize;
    // Extended counts live in section 0; read the real ones (a
    // prefix that cannot even name its tables proves nothing).
    if (phnum == 0xffff || shnum == 0) && shoff != 0 {
        if shentsize != layout.shdr {
            return false;
        }
        let Some(end) = shoff.checked_add(layout.shdr as u64) else {
            return false;
        };
        if end > data.len() as u64 {
            return false;
        }
        let first_at = shoff as usize;
        let Some(first) = data.get(first_at..first_at + layout.shdr) else {
            return false;
        };
        // Extended counts: the real program count rides section 0's
        // info, the real section count its size (mirrors the bounds
        // gate's extended-count rules).
        if phnum == 0xffff {
            let Some(real) = word::<4>(first, layout.o_info) else {
                return false;
            };
            phnum = real as usize;
        }
        if shnum == 0 {
            let size = if layout.w_size == 8 {
                word::<8>(first, layout.o_size)
            } else {
                word::<4>(first, layout.o_size)
            };
            let Some(size) = size else {
                return false;
            };
            let Ok(size) = usize::try_from(size) else {
                return false;
            };
            shnum = size;
        }
    }
    // Program headers: present and inside the data (the parse
    // requires them, so this only fires on corrupt headers).
    let phdr = layout.phdr;
    if phentsize != 0 && phentsize != phdr {
        return false;
    }
    let table_len = (phnum as u64).saturating_mul(phdr as u64);
    let Some(ph_end) = phoff.checked_add(table_len) else {
        return false;
    };
    if ph_end > data.len() as u64 {
        return false;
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
    let mut has_dynamic_segment = false;
    for index in 0..phnum {
        let at = phoff as usize + index * phdr;
        let Some(tag) = data
            .get(at..at + 4)
            .map(|tag| u32::from_le_bytes(tag.try_into().unwrap()))
        else {
            return false;
        };
        if tag == elf::PT_LOAD {
            let (Some(offset), Some(vaddr), Some(filesz)) = (
                phdr_field(at, o_p_offset),
                phdr_field(at, o_p_vaddr),
                phdr_field(at, o_p_filesz),
            ) else {
                return false;
            };
            loads.push((vaddr, offset, filesz));
        } else if tag == elf::PT_DYNAMIC {
            has_dynamic_segment = true;
            if dynamic_range.is_none() {
                let (Some(offset), Some(filesz)) =
                    (phdr_field(at, o_p_offset), phdr_field(at, o_p_filesz))
                else {
                    return false;
                };
                dynamic_range = Some((offset, filesz));
            }
        }
    }
    // No section table: a dynamic segment may carry exports the
    // section-driven walk never sees, so the miss is unproven. A
    // file without a dynamic segment has no dynamic exports by
    // construction, so the empty walk is a certain negative. (The
    // defined-symbol walk keeps its own doubt — see
    // `symbol_file_offset_bounded`.)
    if shoff == 0 || shnum == 0 {
        return !has_dynamic_segment;
    }
    if shentsize != layout.shdr {
        return false;
    }
    let table_len = (shnum as u64).saturating_mul(layout.shdr as u64);
    let Some(sh_end) = shoff.checked_add(table_len) else {
        return false;
    };
    if sh_end > data.len() as u64 {
        return false;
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
        let Some(entry) = data.get(at..at + layout.shdr) else {
            return false;
        };
        let section_type = u32::from_le_bytes(entry[4..8].try_into().unwrap());
        // The hash tables bound the runtime extent check: the first
        // of each kind wins, like the symbol table below.
        if section_type == elf::SHT_HASH && hash_span.is_none() {
            let Some(span) = section_span(entry) else {
                return false;
            };
            hash_span = Some(span);
            continue;
        }
        if section_type == elf::SHT_GNU_HASH && gnu_span.is_none() {
            let Some(span) = section_span(entry) else {
                return false;
            };
            gnu_span = Some(span);
            continue;
        }
        if section_type != elf::SHT_DYNSYM || found_dynsym.is_some() {
            continue;
        }
        let Some(dynsym_span) = section_span(entry) else {
            return false;
        };
        let link = u32::from_le_bytes(entry[o_link..o_link + 4].try_into().unwrap()) as usize;
        if link >= shnum {
            return false;
        }
        let linked = shoff + link.saturating_mul(layout.shdr);
        let Some(linked) = data.get(linked..linked + layout.shdr) else {
            return false;
        };
        let Some(strtab_span) = section_span(linked) else {
            return false;
        };
        found_dynsym = Some((dynsym_span, strtab_span));
    }
    // The first dynamic symbol table and its strings are inside the
    // data exactly when the walk's bytes are; without one, a dynamic
    // segment may still carry exports the section-driven walk misses.
    // With one, the section view must agree with the dynamic segment
    // view (same starts, loader ranges inside the section spans, the
    // hash-established runtime extent covered): an empty or
    // truncated section table over a live runtime table doubts.
    if let Some((dynsym_span, strtab_span)) = found_dynsym {
        if !has_dynamic_segment {
            return true;
        }
        let Some((dyn_off, dyn_filesz)) = dynamic_range else {
            return false;
        };
        let Ok(dyn_off) = usize::try_from(dyn_off) else {
            return false;
        };
        let Ok(dyn_filesz) = usize::try_from(dyn_filesz) else {
            return false;
        };
        let Some(dyn_end) = dyn_off.checked_add(dyn_filesz) else {
            return false;
        };
        let Some(dynamic) = data.get(dyn_off..dyn_end) else {
            return false;
        };
        dynamic_symbol_views_agree(
            &loads,
            SymbolViewSpans {
                dynsym: dynsym_span,
                strtab: strtab_span,
                hash: hash_span,
                gnu_hash: gnu_span,
            },
            dynamic,
            wide,
            &|off, len| {
                let at = usize::try_from(off).ok()?;
                let end = at.checked_add(len)?;
                data.get(at..end).map(<[u8]>::to_vec)
            },
        )
    } else {
        !has_dynamic_segment
    }
}

#[cfg(test)]
#[path = "elf_agreement_tests.rs"]
mod agreement_tests;
