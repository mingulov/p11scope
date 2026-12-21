//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/elf_needed.rs
//!
//! Bounded reads of the needed entries of an ELF file.

use super::*;

/// Row B: the `DT_NEEDED` names and optional `DT_SONAME` of one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElfNeeded {
    pub needed: Vec<Vec<u8>>,
    pub soname: Option<Vec<u8>>,
}

/// Why one object's bounded read failed. Every variant voids the
/// analysis to `unknown`; none is ever presented as a partial result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ElfReadFailure {
    Malformed,
    OverBudget,
    NameTooLong,
}

/// One bounded span read: bytes are charged before the read, so failed
/// parses still account for the spans they attempted, and no span can
/// over-allocate past the per-analysis budget. The remaining per-capture
/// allowance is checked before touching the file, so a starved analysis
/// refuses the span instead of over-reading past the capture cap.
pub(super) struct BoundedReader<'a> {
    pub(super) file: &'a File,
    pub(super) charge: &'a mut u64,
    pub(super) capture_base: u64,
}

impl BoundedReader<'_> {
    pub(super) fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, ElfReadFailure> {
        *self.charge = self.charge.saturating_add(len as u64);
        if *self.charge > HINT_MAX_BYTES_PER_ANALYSIS {
            return Err(ElfReadFailure::OverBudget);
        }
        if self.capture_base.saturating_add(*self.charge) > HINT_MAX_BYTES_PER_CAPTURE {
            return Err(ElfReadFailure::OverBudget);
        }
        let mut buf = vec![0u8; len];
        self.file
            .read_exact_at(&mut buf, offset)
            .map_err(|_| ElfReadFailure::Malformed)?;
        Ok(buf)
    }
}

pub(super) fn le_u16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

pub(super) fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

pub(super) fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

/// Row B: read one object's `DT_NEEDED` names and optional `DT_SONAME`
/// through bounded spans (header, program headers, dynamic array,
/// string table). Every span is charged to the per-analysis budget,
/// including spans of failed parses, and refused before reading when it
/// would exceed the remaining per-capture allowance. Both 32- and 64-bit
/// little-endian objects parse; anything else — bad magic, big-endian,
/// truncated spans, an untranslatable string-table address, an
/// unterminated name — is `Malformed`. A name longer than 255 bytes is
/// `NameTooLong`. An object with no program headers or no `PT_DYNAMIC`
/// is honestly empty (statically linked as far as `DT_NEEDED` shows),
/// not malformed.
pub(crate) fn read_elf_needed(
    file: &File,
    charge: &mut u64,
    capture_base: u64,
) -> Result<ElfNeeded, ElfReadFailure> {
    let mut reader = BoundedReader {
        file,
        charge,
        capture_base,
    };
    let ehdr = reader.read_at(0, 64)?;
    if ehdr[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err(ElfReadFailure::Malformed);
    }
    let bits32 = match ehdr[4] {
        1 => true,
        2 => false,
        _ => return Err(ElfReadFailure::Malformed),
    };
    if ehdr[5] != 1 {
        return Err(ElfReadFailure::Malformed);
    }
    let (phoff, phentsize, phnum) = if bits32 {
        (
            u64::from(le_u32(&ehdr[0x1c..0x20])),
            usize::from(le_u16(&ehdr[0x2a..0x2c])),
            le_u16(&ehdr[0x2c..0x2e]),
        )
    } else {
        (
            le_u64(&ehdr[0x20..0x28]),
            usize::from(le_u16(&ehdr[0x36..0x38])),
            le_u16(&ehdr[0x38..0x3a]),
        )
    };
    if phnum == 0 {
        return Ok(ElfNeeded {
            needed: Vec::new(),
            soname: None,
        });
    }
    if phnum == 0xffff {
        return Err(ElfReadFailure::Malformed);
    }
    let min_entsize = if bits32 { 32 } else { 56 };
    if phentsize < min_entsize {
        return Err(ElfReadFailure::Malformed);
    }
    let phdrs = reader.read_at(phoff, usize::from(phnum) * phentsize)?;
    let mut loads = Vec::new();
    let mut dynamic: Option<(u64, u64, u64)> = None;
    let mut dynamics = 0;
    for index in 0..usize::from(phnum) {
        let base = index * phentsize;
        let p_type = le_u32(&phdrs[base..base + 4]);
        let word = |at32: usize, at64: usize| match bits32 {
            true => u64::from(le_u32(&phdrs[base + at32..base + at32 + 4])),
            false => le_u64(&phdrs[base + at64..base + at64 + 8]),
        };
        let (p_offset, p_vaddr, p_filesz) = (word(4, 8), word(8, 16), word(16, 32));
        if p_type == 1 {
            loads.push(p11scope_manifest::elf::LoadSegment {
                vaddr: p_vaddr,
                offset: p_offset,
                filesz: p_filesz,
                memsz: word(20, 40),
                executable: false,
            });
        } else if p_type == 2 {
            dynamics += 1;
            dynamic.get_or_insert((p_offset, p_vaddr, p_filesz));
        }
    }
    let Some((dyn_off, dyn_vaddr, dyn_filesz)) = dynamic else {
        return Ok(ElfNeeded {
            needed: Vec::new(),
            soname: None,
        });
    };
    let entsize = if bits32 { 8u64 } else { 16u64 };
    if dyn_filesz % entsize != 0 {
        return Err(ElfReadFailure::Malformed);
    }
    let dyn_bytes = reader.read_at(dyn_off, dyn_filesz as usize)?;
    // Loader memory translates through the one loader view: a dynamic
    // array the loader does not read at `p_offset`, or an overlapping or
    // wrapping layout, is malformed here (never a wrong answer).
    let loader = p11scope_manifest::elf::LoaderView::new(loads).dynamic_segments(dynamics);
    if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_off, dyn_filesz) {
        return Err(ElfReadFailure::Malformed);
    }
    let mut needed_offs: Vec<u64> = Vec::new();
    let mut soname_off: Option<u64> = None;
    let mut strtab_vaddr: Option<u64> = None;
    let mut strsz: Option<u64> = None;
    for chunk in dyn_bytes.chunks_exact(entsize as usize) {
        let (tag, val) = if bits32 {
            (
                u64::from(le_u32(&chunk[0..4])),
                u64::from(le_u32(&chunk[4..8])),
            )
        } else {
            (le_u64(&chunk[0..8]), le_u64(&chunk[8..16]))
        };
        match tag {
            0 => break,
            1 => needed_offs.push(val),
            5 => strtab_vaddr = Some(val),
            10 => strsz = Some(val),
            14 => soname_off = soname_off.or(Some(val)),
            _ => {}
        }
    }
    if needed_offs.is_empty() && soname_off.is_none() {
        return Ok(ElfNeeded {
            needed: Vec::new(),
            soname: None,
        });
    }
    let (Some(strtab_vaddr), Some(strsz)) = (strtab_vaddr, strsz) else {
        return Err(ElfReadFailure::Malformed);
    };
    // The whole `[DT_STRTAB, + DT_STRSZ)` inside one load's file bytes,
    // refused before any strtab read or charge when it is not.
    let Some(strtab_off) = loader.file_offset(strtab_vaddr, strsz) else {
        return Err(ElfReadFailure::Malformed);
    };
    let strtab = reader.read_at(strtab_off, strsz as usize)?;
    let mut needed = Vec::with_capacity(needed_offs.len());
    for off in needed_offs {
        needed.push(extract_name(&strtab, off)?);
    }
    let soname = match soname_off {
        Some(off) => Some(extract_name(&strtab, off)?),
        None => None,
    };
    Ok(ElfNeeded { needed, soname })
}

/// Extract one NUL-terminated name at a string-table offset. Offsets past
/// the table and unterminated tails are malformed; names over 255 bytes
/// void the analysis on their own.
pub(super) fn extract_name(strtab: &[u8], off: u64) -> Result<Vec<u8>, ElfReadFailure> {
    let off = off as usize;
    if off >= strtab.len() {
        return Err(ElfReadFailure::Malformed);
    }
    let tail = &strtab[off..];
    let end = tail.iter().position(|byte| *byte == 0);
    let Some(end) = end else {
        return Err(ElfReadFailure::Malformed);
    };
    if end > HINT_MAX_NEEDED_NAME_BYTES {
        return Err(ElfReadFailure::NameTooLong);
    }
    Ok(tail[..end].to_vec())
}
