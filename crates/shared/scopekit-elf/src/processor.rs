//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which processor an ELF file may be for, and what the readers know of each.

use object::elf;

use crate::ElfAbi;

pub(crate) struct Processor {
    machine: u16,
    /// The class of the files the readers admit for it; `None`: they admit
    /// none and know only its relocations.
    admitted: Option<ElfAbi>,
    /// Relocation kinds that put a symbol's address in a word.
    pub(crate) symbol: &'static [u32],
    /// Relocation kinds relative to where the file is loaded.
    pub(crate) relative: &'static [u32],
    /// Relocation kinds that never touch a word of a function table.
    pub(crate) ignored: &'static [u32],
}

const PROCESSORS: [Processor; 3] = [
    Processor {
        machine: elf::EM_X86_64,
        admitted: Some(ElfAbi::Lp64),
        symbol: &[elf::R_X86_64_64],
        relative: &[elf::R_X86_64_RELATIVE, elf::R_X86_64_RELATIVE64],
        ignored: &[
            elf::R_X86_64_JUMP_SLOT,
            elf::R_X86_64_COPY,
            elf::R_X86_64_DTPMOD64,
            elf::R_X86_64_DTPOFF64,
            elf::R_X86_64_TPOFF64,
            elf::R_X86_64_TLSDESC,
        ],
    },
    Processor {
        machine: elf::EM_386,
        admitted: Some(ElfAbi::Ilp32),
        symbol: &[elf::R_386_32],
        relative: &[elf::R_386_RELATIVE],
        ignored: &[
            elf::R_386_JMP_SLOT,
            elf::R_386_COPY,
            elf::R_386_TLS_TPOFF,
            elf::R_386_TLS_DTPMOD32,
            elf::R_386_TLS_DTPOFF32,
            elf::R_386_TLS_TPOFF32,
            elf::R_386_TLS_DESC,
        ],
    },
    Processor {
        machine: elf::EM_AARCH64,
        admitted: None,
        symbol: &[elf::R_AARCH64_ABS64],
        relative: &[elf::R_AARCH64_RELATIVE],
        ignored: &[
            elf::R_AARCH64_JUMP_SLOT,
            elf::R_AARCH64_COPY,
            elf::R_AARCH64_TLS_DTPMOD,
            elf::R_AARCH64_TLS_DTPREL,
            elf::R_AARCH64_TLS_TPREL,
            elf::R_AARCH64_TLSDESC,
        ],
    },
];

pub(crate) fn processor(machine: u16) -> Option<&'static Processor> {
    PROCESSORS.iter().find(|known| known.machine == machine)
}

/// The ABI of a file with this class and `e_machine`, or `None` when the
/// readers refuse it.
pub(crate) fn admitted_abi(class64: bool, machine: u16) -> Option<ElfAbi> {
    processor(machine)?
        .admitted
        .filter(|abi| (*abi == ElfAbi::Lp64) == class64)
}

/// The ABI that the start of a file promises: the one test for a caller that
/// reads only the header, past a size at which the whole file is read.
pub fn header_abi(header: &[u8]) -> Option<ElfAbi> {
    let start = header.get(..20)?;
    if &start[..4] != b"\x7fELF" || start[5] != 1 || !matches!(start[4], 1 | 2) {
        return None;
    }
    admitted_abi(start[4] == 2, u16::from_le_bytes([start[18], start[19]]))
}

/// The `e_machine` of a parsed object; `None` when it is not ELF.
pub(crate) fn machine_of(object: &object::File<'_>) -> Option<u16> {
    use object::read::elf::FileHeader as _;
    match object {
        object::File::Elf32(elf) => Some(elf.elf_header().e_machine(elf.endian())),
        object::File::Elf64(elf) => Some(elf.elf_header().e_machine(elf.endian())),
        _ => None,
    }
}
