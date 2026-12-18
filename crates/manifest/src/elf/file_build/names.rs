//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Only the name windows needed by the anchor exclusion walk.
//! A clear answer requires enough bytes to distinguish both GOT names.

use super::{Fault, Header, RangedSection};
use crate::elf_rawscan::got_name;
use crate::ranged::requests::name_section;
use object::elf;

#[derive(Debug)]
struct Window {
    at: u64,
    size: usize,
    bytes: [u8; 9],
    filled: usize,
}

#[derive(Default, Debug)]
pub(super) struct Names {
    base: u64,
    windows: Vec<Window>,
    next: usize,
}

impl Names {
    pub(super) fn collect(
        header: Header,
        sections: &[RangedSection],
        len: u64,
    ) -> Result<Self, Fault> {
        let table = name_section(header.shstrndx, sections);
        let mut names = Self::default();
        for section in sections {
            if section.section_type != elf::SHT_PROGBITS
                || section.flags & u64::from(elf::SHF_ALLOC) == 0
            {
                continue;
            }
            let table = table.ok_or(Fault::Name)?;
            let index = u64::from(section.name);
            if table.section_type != elf::SHT_STRTAB
                || index >= table.size
                || table
                    .offset
                    .checked_add(table.size)
                    .is_none_or(|end| end > len)
            {
                return Err(Fault::Name);
            }
            names.base = table.offset;
            names.windows.push(Window {
                at: table.offset + index,
                size: (table.size - index).min(9) as usize,
                bytes: [0; 9],
                filled: 0,
            });
        }
        Ok(names)
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.windows.capacity() * size_of::<Window>()
    }

    /// Both contiguous and ranged claims require actual bytes.
    pub(super) fn validate(&self, data: &[u8], ranged: bool) -> Result<(), Fault> {
        let base = if ranged { self.base } else { 0 };
        for window in &self.windows {
            let at = usize::try_from(window.at - base).map_err(|_| Fault::Name)?;
            let bytes = data
                .get(at..)
                .and_then(|tail| tail.get(..window.size))
                .ok_or(Fault::Name)?;
            got_name(bytes).ok_or(Fault::Name)?;
        }
        Ok(())
    }

    /// Keep a supplied prefix even when its end falls inside a name.
    pub(super) fn next(&mut self, data: &[u8]) -> Result<Option<(u64, u64)>, Fault> {
        while let Some(window) = self.windows.get_mut(self.next) {
            if window.filled == 0
                && let Some(prefix) = data.get(window.at as usize..)
            {
                let n = prefix.len().min(window.size);
                window.bytes[..n].copy_from_slice(&prefix[..n]);
                window.filled = n;
            }
            if window.filled < window.size {
                return Ok(Some((
                    window.at + window.filled as u64,
                    (window.size - window.filled) as u64,
                )));
            }
            got_name(&window.bytes[..window.size]).ok_or(Fault::Name)?;
            self.next += 1;
        }
        Ok(None)
    }

    pub(super) fn supply(&mut self, suffix: &[u8]) -> Result<(), Fault> {
        let window = self.windows.get_mut(self.next).ok_or(Fault::Name)?;
        if suffix.len() != window.size - window.filled {
            return Err(Fault::Name);
        }
        window.bytes[window.filled..window.size].copy_from_slice(suffix);
        window.filled = window.size;
        Ok(())
    }

    /// The parser must request the checked windows in section order.
    /// A disagreement with its own view invalidates the entire result.
    pub(super) fn with_reader<T>(
        &self,
        parse: impl FnOnce(&mut dyn FnMut(u64, usize) -> Option<Vec<u8>>) -> Result<T, String>,
    ) -> Result<T, Fault> {
        let mut remaining = self.windows.iter();
        let mut unknown = false;
        let result = parse(&mut |offset, size| {
            if let Some(window) = remaining.next()
                && offset == window.at
                && size == 9
                && window.filled == window.size
            {
                Some(window.bytes[..window.size].to_vec())
            } else {
                unknown = true;
                None
            }
        });
        let value = result?;
        if unknown || remaining.next().is_some() {
            return Err(Fault::Name);
        }
        Ok(value)
    }
}
