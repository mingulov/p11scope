//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/elf_needed.rs

//! Hand-built minimal ELF fixtures with exact `DT_NEEDED`/`DT_SONAME`
//! control. No toolchain dependency; every byte is asserted.
//!
//! (`MetadataExt` arrives via `super::*`; a second explicit import
//! would be redundant.)

use super::*;

pub(crate) struct ElfSpec {
    pub needed: Vec<Vec<u8>>,
    pub soname: Option<Vec<u8>>,
    pub bits32: bool,
    pub is_lib: bool,
    pub vaddr_bias: u64,
    pub strtab_pad: usize,
}

impl ElfSpec {
    pub(crate) fn exe(needed: &[&[u8]]) -> Self {
        Self {
            needed: needed.iter().map(|name| name.to_vec()).collect(),
            soname: None,
            bits32: false,
            is_lib: false,
            vaddr_bias: 0,
            strtab_pad: 0,
        }
    }

    pub(crate) fn lib(soname: &[u8], needed: &[&[u8]]) -> Self {
        Self {
            needed: needed.iter().map(|name| name.to_vec()).collect(),
            soname: Some(soname.to_vec()),
            bits32: false,
            is_lib: true,
            vaddr_bias: 0,
            strtab_pad: 0,
        }
    }
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// One minimal ELF: header, one `PT_LOAD` covering the file, one
/// `PT_DYNAMIC`, the dynamic array, and the string table.
pub(crate) fn build_elf(spec: &ElfSpec) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut str_offs: Vec<u64> = Vec::new();
    for name in spec.needed.iter().chain(spec.soname.iter()) {
        str_offs.push(strtab.len() as u64);
        strtab.extend_from_slice(name);
        strtab.push(0);
    }
    strtab.extend(std::iter::repeat_n(0, spec.strtab_pad));
    let dyn_count = spec.needed.len() + usize::from(spec.soname.is_some()) + 3;
    let (ehdr_size, phent_size, dyn_size, dyn_off) = if spec.bits32 {
        (52u64, 32u64, 8u64, 52 + 2 * 32)
    } else {
        (64u64, 56u64, 16u64, 64 + 2 * 56)
    };
    let strtab_off = dyn_off + dyn_count as u64 * dyn_size;
    let total = strtab_off + strtab.len() as u64;
    let bias = spec.vaddr_bias;

    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
    out.push(if spec.bits32 { 1 } else { 2 });
    out.push(1);
    out.push(1);
    out.push(0);
    out.extend_from_slice(&[0u8; 8]);
    put_u16(&mut out, if spec.is_lib { 3 } else { 2 });
    put_u16(&mut out, if spec.bits32 { 3 } else { 62 });
    put_u32(&mut out, 1);
    if spec.bits32 {
        put_u32(&mut out, 0);
        put_u32(&mut out, 52);
        put_u32(&mut out, 0);
    } else {
        put_u64(&mut out, 0);
        put_u64(&mut out, 64);
        put_u64(&mut out, 0);
    }
    put_u32(&mut out, 0);
    put_u16(&mut out, ehdr_size as u16);
    put_u16(&mut out, phent_size as u16);
    put_u16(&mut out, 2);
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    if spec.bits32 {
        for (kind, offset) in [(1u32, 0u64), (2u32, dyn_off)] {
            put_u32(&mut out, kind);
            put_u32(&mut out, offset as u32);
            put_u32(&mut out, (bias + offset) as u32);
            put_u32(&mut out, bias as u32);
            put_u32(
                &mut out,
                if kind == 1 {
                    total as u32
                } else {
                    (dyn_count * 8) as u32
                },
            );
            put_u32(
                &mut out,
                if kind == 1 {
                    total as u32
                } else {
                    (dyn_count * 8) as u32
                },
            );
            put_u32(&mut out, if kind == 1 { 5 } else { 6 });
            put_u32(&mut out, 0x1000);
        }
        for (index, _) in spec.needed.iter().enumerate() {
            put_u32(&mut out, 1);
            put_u32(&mut out, str_offs[index] as u32);
        }
        if spec.soname.is_some() {
            put_u32(&mut out, 14);
            put_u32(&mut out, str_offs[spec.needed.len()] as u32);
        }
        put_u32(&mut out, 5);
        put_u32(&mut out, (bias + strtab_off) as u32);
        put_u32(&mut out, 10);
        put_u32(&mut out, strtab.len() as u32);
        put_u32(&mut out, 0);
        put_u32(&mut out, 0);
    } else {
        for (kind, offset, filesz) in [(1u32, 0u64, total), (2u32, dyn_off, dyn_count as u64 * 16)]
        {
            put_u32(&mut out, kind);
            put_u32(&mut out, if kind == 1 { 5 } else { 6 });
            put_u64(&mut out, offset);
            put_u64(&mut out, bias + offset);
            put_u64(&mut out, bias);
            put_u64(&mut out, filesz);
            put_u64(&mut out, filesz);
            put_u64(&mut out, 0x1000);
        }
        for (index, _) in spec.needed.iter().enumerate() {
            put_u64(&mut out, 1);
            put_u64(&mut out, str_offs[index]);
        }
        if spec.soname.is_some() {
            put_u64(&mut out, 14);
            put_u64(&mut out, str_offs[spec.needed.len()]);
        }
        put_u64(&mut out, 5);
        put_u64(&mut out, bias + strtab_off);
        put_u64(&mut out, 10);
        put_u64(&mut out, strtab.len() as u64);
        put_u64(&mut out, 0);
        put_u64(&mut out, 0);
    }
    out.extend_from_slice(&strtab);
    assert_eq!(out.len() as u64, total, "fixture layout miscomputed");
    out
}

pub(crate) fn write_elf(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write ELF fixture");
    path
}

/// The raw `(s_dev, ino)` pair the kernel would record for an
/// executable at `path`: `fstat` major/minor recombined into the
/// kernel kdev_t layout.
pub(crate) fn record_identity_of(path: &Path) -> (u64, u64) {
    let file = std::fs::File::open(path).expect("open ELF fixture");
    super::identity_of(&file).expect("stat ELF fixture")
}

/// The scan-learned cache key for the file at `path`.
pub(crate) fn cache_key_of(path: &Path) -> ObjectKey {
    let meta = std::fs::metadata(path).expect("stat ELF fixture");
    super::cache_key_of_metadata(&meta)
}
