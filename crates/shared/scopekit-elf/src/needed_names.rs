//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A file's `DT_NEEDED` names and `DT_SONAME`, read in small spans that the
//! caller pays for. Unlike [`crate::needed_libraries`] it asks for no
//! agreement with the sections: it serves hints, never a decision to hook.

use object::elf;

use crate::loader_filled::{Reader, word};
use crate::loader_view::LoaderView;

/// The names of one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfNeeded {
    pub needed: Vec<Vec<u8>>,
    pub soname: Option<Vec<u8>>,
}

/// Why one object's read failed: never a partial answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfReadFailure {
    Malformed,
    OverBudget,
    NameTooLong,
}

/// Reads the names of 32- and 64-bit little-endian files. `charge` is told
/// every span before it is read and refuses it by answering `false`; spans of
/// a failed read stay charged. An object without program headers or without
/// `PT_DYNAMIC` has no names. A name longer than `name_limit` bytes is
/// [`ElfReadFailure::NameTooLong`].
pub fn read_needed_names(
    file: &std::fs::File,
    name_limit: usize,
    charge: &mut dyn FnMut(u64) -> bool,
) -> Result<ElfNeeded, ElfReadFailure> {
    let mut over = false;
    let mut pay = |bytes: u64| {
        if charge(bytes) {
            return Ok(());
        }
        over = true;
        Err(String::new())
    };
    let read = read_names(
        &mut Reader {
            file,
            charge: &mut pay,
        },
        name_limit,
    );
    match read {
        _ if over => Err(ElfReadFailure::OverBudget),
        Ok(names) => names,
        Err(_) => Err(ElfReadFailure::Malformed),
    }
}

/// The outer error is a read or a header that did not work out.
fn read_names(
    reader: &mut Reader<'_>,
    name_limit: usize,
) -> Result<Result<ElfNeeded, ElfReadFailure>, String> {
    const MALFORMED: Result<Result<ElfNeeded, ElfReadFailure>, String> =
        Ok(Err(ElfReadFailure::Malformed));
    let none = ElfNeeded {
        needed: Vec::new(),
        soname: None,
    };
    let header = reader.header()?;
    let Some(&(dyn_off, dyn_filesz)) = header.dynamics.first() else {
        return Ok(Ok(none));
    };
    let width = header.width;
    if dyn_filesz % (2 * width as u64) != 0 {
        return MALFORMED;
    }
    let dynamic = reader.bytes(dyn_off, dyn_filesz as usize)?;
    // A dynamic array that the loader does not read at `p_offset`, or an
    // overlapping or wrapping layout, is malformed, never a wrong answer.
    let loader = LoaderView::new(header.loads).dynamic_segments(header.dynamics.len());
    let Some(dyn_vaddr) = header.dynamic_vaddr else {
        return MALFORMED;
    };
    if !loader.dynamic_segment_agrees(dyn_vaddr, dyn_off, dyn_filesz) {
        return MALFORMED;
    }
    let mut needed_offsets = Vec::new();
    let (mut soname_offset, mut strtab, mut strsz) = (None, None, None);
    for entry in dynamic.chunks_exact(2 * width) {
        let (tag, value) = (word(&entry[..width]), word(&entry[width..]));
        if tag == elf::DT_NULL as u64 {
            break;
        } else if tag == elf::DT_NEEDED as u64 {
            needed_offsets.push(value);
        } else if tag == elf::DT_STRTAB as u64 {
            strtab = Some(value);
        } else if tag == elf::DT_STRSZ as u64 {
            strsz = Some(value);
        } else if tag == elf::DT_SONAME as u64 {
            soname_offset = soname_offset.or(Some(value));
        }
    }
    if needed_offsets.is_empty() && soname_offset.is_none() {
        return Ok(Ok(none));
    }
    let (Some(strtab), Some(strsz)) = (strtab, strsz) else {
        return MALFORMED;
    };
    // The whole table inside one load's file bytes, refused before any read
    // or charge when it is not.
    let Some(strtab_offset) = loader.file_offset(strtab, strsz) else {
        return MALFORMED;
    };
    let strings = reader.bytes(strtab_offset, strsz as usize)?;
    let name = |offset: u64| name_at(&strings, offset, name_limit);
    Ok(needed_offsets
        .into_iter()
        .map(name)
        .collect::<Result<Vec<_>, _>>()
        .and_then(|needed| {
            let soname = soname_offset.map(name).transpose()?;
            Ok(ElfNeeded { needed, soname })
        }))
}

/// One NUL-terminated name at an offset of the string table.
fn name_at(strings: &[u8], offset: u64, limit: usize) -> Result<Vec<u8>, ElfReadFailure> {
    let tail = usize::try_from(offset)
        .ok()
        .filter(|at| *at < strings.len())
        .map(|at| &strings[at..])
        .ok_or(ElfReadFailure::Malformed)?;
    let end = tail.iter().position(|byte| *byte == 0);
    let end = end.ok_or(ElfReadFailure::Malformed)?;
    if end > limit {
        return Err(ElfReadFailure::NameTooLong);
    }
    Ok(tail[..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_one_byte_over_the_limit_is_too_long() {
        assert_eq!(name_at(b"abc\0", 0, 3).unwrap(), b"abc");
        assert!(matches!(
            name_at(b"abcd\0", 0, 3),
            Err(ElfReadFailure::NameTooLong)
        ));
    }
}
