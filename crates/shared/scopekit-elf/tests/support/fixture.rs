//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared ELF fixture builders for the scopekit-elf suites and the
//! scratch oracle capture. Deliberately dependency-free (`std` only) so
//! this file compiles unchanged both here (`#[path]` include) and in
//! the scratch tree it is copied to for oracle capture (see
//! `oracle/README.md`). Case lists live with their callers; this file
//! holds only building blocks.
//!
//! Hand-built fixtures need no section headers: the bounded parsers
//! below read headers, program headers, the dynamic array and string
//! tables only. Cases that need `object`-parsed tables (dynamic
//! symbols, unwind data) build on `gcc` fixtures plus byte patches,
//! mirroring `crates/manifest/tests/elf.rs`.

//! Shared across unit tests, integration suites and the scratch oracle
//! capture; each consumer uses a different subset.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// Lowercase hex of `bytes` (corpus encoding for byte inputs).
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode [`hex`] output; panics on malformed input (corpus bug).
pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    let digits = text.as_bytes();
    for pair in digits.as_chunks::<2>().0 {
        let hi = hex_val(pair[0]);
        let lo = hex_val(pair[1]);
        out.push(hi << 4 | lo);
    }
    out
}

fn hex_val(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("bad hex digit"),
    }
}

/// Write `bytes` to `dir/name`, creating `dir`. Returns the path.
pub fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

static UNIQUE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A fresh scratch directory per call (process id + counter): parallel
/// tests in one binary must never share a fixture path.
pub fn unique_dir(prefix: &str) -> PathBuf {
    let id = UNIQUE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("scopekit-elf-{prefix}-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Compile `source` with `gcc` and `args`, writing the output next to
/// the source as `dir/name.out`. Returns the output path. Panics when
/// the toolchain fails (the suites that need `gcc` require it, like
/// `crates/manifest/tests/elf.rs` does).
pub fn gcc(dir: &Path, name: &str, source: &str, args: &[&str]) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let out = dir.join(format!("{name}.out"));
    std::fs::write(&c, source).unwrap();
    let ok = std::process::Command::new("gcc")
        .args(args)
        .arg("-o")
        .arg(&out)
        .arg(&c)
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for {name}");
    out
}

/// Shared library exporting `C_GetFunctionList` and
/// `NSC_GetFunctionList` (mirrors the manifest provider shape).
pub fn gcc_provider(dir: &Path, name: &str) -> PathBuf {
    gcc(
        dir,
        name,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n\
         unsigned long NSC_GetFunctionList(void **p){(void)p;return 0;}\n",
        &["-shared", "-fPIC", "-Wl,--build-id"],
    )
}

/// Shared library exporting the two interface getters plus a data
/// object, for presence-bit cases.
pub fn gcc_getter_provider(dir: &Path, name: &str) -> PathBuf {
    gcc(
        dir,
        name,
        "unsigned long C_GetInterface(void){return 0;}\n\
         unsigned long C_GetInterfaceList(void){return 0;}\n\
         unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
        &["-shared", "-fPIC", "-Wl,--build-id"],
    )
}

/// Dynamic executable with an interpreter and one exported symbol.
pub fn gcc_exe(dir: &Path, name: &str) -> PathBuf {
    gcc(
        dir,
        name,
        "int main(void){return 0;}\nunsigned long probe_symbol(void){return 1;}\n",
        &["-m64", "-rdynamic", "-Wl,--build-id"],
    )
}

/// Shared library defining a loader-state-shaped `_r_debug` object of
/// `bytes` length, for loader-state cases.
pub fn gcc_rdebug_provider(dir: &Path, name: &str, bytes: usize) -> PathBuf {
    gcc(
        dir,
        name,
        &format!("char _r_debug[{bytes}] = {{1}};\nunsigned long anchor(void){{return 0;}}\n"),
        &["-shared", "-fPIC", "-Wl,--build-id"],
    )
}

/// Shared library calling `printf`: the undefined reference keeps a
/// `DT_NEEDED libc.so.6` even under `--as-needed` (a call-free
/// provider links no NEEDED at all on modern toolchains).
pub fn gcc_libc_provider(dir: &Path, name: &str) -> PathBuf {
    gcc(
        dir,
        name,
        "extern int printf(const char *, ...);\nunsigned long f(void){return (unsigned long)printf(\"x\");}\n",
        &["-shared", "-fPIC", "-Wl,--build-id"],
    )
}

/// 32-bit shared library exporting `C_GetFunctionList`.
pub fn gcc32_provider(dir: &Path, name: &str) -> PathBuf {
    gcc(
        dir,
        name,
        "unsigned long C_GetFunctionList(void **p){(void)p;return 0;}\n",
        &["-m32", "-shared", "-fPIC"],
    )
}

/// 32-bit dynamic executable.
pub fn gcc32_exe(dir: &Path, name: &str) -> PathBuf {
    gcc(
        dir,
        name,
        "int main(void){return 0;}\n",
        &["-m32", "-rdynamic"],
    )
}

/// One ELF64 section header, for test patching: `(type, offset, size,
/// link)`. Panics unless the bytes are ELF64 with a readable table.
pub fn section_headers(bytes: &[u8]) -> Vec<(u32, usize, usize, u32)> {
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(bytes[4], 2, "fixture must be ELF64");
    let at = |off: usize| u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()) as usize;
    let half = |off: usize| u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) as usize;
    let word = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
    let (start, size, count) = (at(0x28), half(0x3a), half(0x3c));
    (0..count)
        .map(|index| {
            let off = start + index * size;
            (word(off + 4), at(off + 24), at(off + 32), word(off + 40))
        })
        .collect()
}

/// File offset of dynamic-symbol `index` (ELF64 `.dynsym`, 24-byte
/// entries). Panics without a dynamic symbol table.
pub fn dynsym_at(bytes: &[u8], index: usize) -> usize {
    let (_, off, _, _) = section_headers(bytes)
        .into_iter()
        .find(|(kind, _, _, _)| *kind == 11)
        .expect("fixture has .dynsym");
    off + index * 24
}

/// File offset and size of the `.dynsym`-linked string table.
pub fn dynstr(bytes: &[u8]) -> (usize, usize) {
    let sections = section_headers(bytes);
    let (_, _, _, link) = sections
        .iter()
        .find(|(kind, _, _, _)| *kind == 11)
        .expect("fixture has .dynsym");
    let (_, off, size, _) = sections[*link as usize];
    (off, size)
}

/// Index of the dynamic symbol named `name` (exact match), or `None`.
pub fn dynsym_index_of(bytes: &[u8], name: &str) -> Option<usize> {
    let (_, dynsym_off, dynsym_size, _) = section_headers(bytes)
        .into_iter()
        .find(|(kind, _, _, _)| *kind == 11)?;
    let (str_off, str_size) = dynstr(bytes);
    let count = dynsym_size / 24;
    (0..count).find(|index| {
        let at = dynsym_off + index * 24;
        let name_at = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let end = bytes[str_off + name_at..str_off + str_size]
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(0);
        &bytes[str_off + name_at..str_off + name_at + end] == name.as_bytes()
    })
}

/// File offset of static-symbol `index` (ELF64 `.symtab`, 24-byte
/// entries). Panics without a static symbol table.
pub fn symtab_at(bytes: &[u8], index: usize) -> usize {
    let (_, off, _, _) = section_headers(bytes)
        .into_iter()
        .find(|(kind, _, _, _)| *kind == 2)
        .expect("fixture has .symtab");
    off + index * 24
}

/// Index of the static symbol named `name` (exact match), or `None`.
pub fn symtab_index_of(bytes: &[u8], name: &str) -> Option<usize> {
    let sections = section_headers(bytes);
    let (_, sym_off, sym_size, link) = sections
        .iter()
        .find(|(kind, _, _, _)| *kind == 2)
        .copied()?;
    let (_, str_off, str_size, _) = sections[link as usize];
    let count = sym_size / 24;
    (0..count).find(|index| {
        let at = sym_off + index * 24;
        let name_at = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        if str_off + name_at >= str_off + str_size {
            return false;
        }
        let end = bytes[str_off + name_at..str_off + str_size]
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(0);
        &bytes[str_off + name_at..str_off + name_at + end] == name.as_bytes()
    })
}

pub fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

pub fn get_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

pub fn get_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Minimal valid ELF64 for the bounded `DT_NEEDED` reader: header, two
/// `PT_LOAD`s and one `PT_DYNAMIC` (`DT_NEEDED` × 2, `DT_SONAME`,
/// `DT_STRTAB`, `DT_STRSZ`, `DT_NULL`), plus the string table. Layout:
/// ehdr @0, phdrs @64, dynamic @0x200, strtab @0x300 (vaddr 0x400300
/// inside the first load). Returns the whole file (~1 KiB).
pub fn needed_fixture() -> Vec<u8> {
    let mut file = vec![0u8; 0x400];
    // ELF header.
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    put_u16(&mut file, 16, 3); // ET_DYN
    put_u16(&mut file, 18, 62); // EM_X86_64
    put_u32(&mut file, 20, 1);
    put_u64(&mut file, 0x20, 64); // e_phoff
    put_u16(&mut file, 0x34, 64); // e_ehsize
    put_u16(&mut file, 0x36, 56); // e_phentsize
    put_u16(&mut file, 0x38, 3); // e_phnum
    // LOAD R: offset 0, vaddr 0x400000, filesz 0x1000.
    put_u32(&mut file, 64, 1);
    put_u32(&mut file, 68, 4);
    put_u64(&mut file, 72, 0);
    put_u64(&mut file, 80, 0x400000);
    put_u64(&mut file, 96, 0x1000);
    put_u64(&mut file, 104, 0x1000);
    // LOAD RX: offset 0x1000 (past EOF is fine: the reader only spans
    // what the dynamic array names), vaddr 0x401000.
    put_u32(&mut file, 120, 1);
    put_u32(&mut file, 124, 5);
    put_u64(&mut file, 128, 0x1000);
    put_u64(&mut file, 136, 0x401000);
    put_u64(&mut file, 152, 0x200);
    put_u64(&mut file, 160, 0x200);
    // DYNAMIC: offset 0x200, vaddr 0x400200, 6 entries.
    put_u32(&mut file, 176, 2);
    put_u32(&mut file, 180, 6);
    put_u64(&mut file, 184, 0x200);
    put_u64(&mut file, 192, 0x400200);
    put_u64(&mut file, 208, 96);
    put_u64(&mut file, 216, 96);
    // Dynamic array @0x200.
    let strtab: &[u8] = b"\0libfoo.so.1\0libbar.so.2\0libself.so.0\0";
    let libfoo = 1u64;
    let bar = 1 + "libfoo.so.1".len() as u64 + 1;
    let soname = bar + "libbar.so.2".len() as u64 + 1;
    let entries: [(u64, u64); 6] = [
        (1, libfoo),
        (1, bar),
        (14, soname),
        (5, 0x400300),
        (10, strtab.len() as u64),
        (0, 0),
    ];
    for (index, (tag, val)) in entries.iter().enumerate() {
        put_u64(&mut file, 0x200 + index * 16, *tag);
        put_u64(&mut file, 0x200 + index * 16 + 8, *val);
    }
    file[0x300..0x300 + strtab.len()].copy_from_slice(strtab);
    file
}

/// 32-bit twin of [`needed_fixture`]: same dynamic vocabulary, one
/// `PT_LOAD` (offset 0, vaddr 0x400000) and one `PT_DYNAMIC`.
pub fn needed32_fixture() -> Vec<u8> {
    let mut file = vec![0u8; 0x400];
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 1;
    file[5] = 1;
    file[6] = 1;
    put_u16(&mut file, 16, 3);
    put_u16(&mut file, 18, 3); // EM_386
    put_u32(&mut file, 20, 1);
    put_u32(&mut file, 0x1c, 52); // e_phoff
    put_u16(&mut file, 0x28, 52); // e_ehsize
    put_u16(&mut file, 0x2a, 32); // e_phentsize
    put_u16(&mut file, 0x2c, 2); // e_phnum
    // LOAD R: offset 0, vaddr 0x400000, filesz 0x1000.
    put_u32(&mut file, 52, 1);
    put_u32(&mut file, 56, 0);
    put_u32(&mut file, 60, 0x400000);
    put_u32(&mut file, 68, 0x1000);
    put_u32(&mut file, 72, 0x1000);
    // DYNAMIC @0x200, 6 entries of 8 bytes.
    put_u32(&mut file, 84, 2);
    put_u32(&mut file, 88, 0x200);
    put_u32(&mut file, 92, 0x400200);
    put_u32(&mut file, 100, 48);
    put_u32(&mut file, 104, 48);
    let strtab: &[u8] = b"\0libfoo.so.1\0libself.so.0\0";
    let libfoo = 1u64;
    let soname = 1 + "libfoo.so.1".len() as u64 + 1;
    let entries: [(u32, u32); 6] = [
        (1, libfoo as u32),
        (14, soname as u32),
        (5, 0x400300),
        (10, strtab.len() as u32),
        (0, 0),
        (0, 0),
    ];
    for (index, (tag, val)) in entries.iter().enumerate() {
        put_u32(&mut file, 0x200 + index * 8, *tag);
        put_u32(&mut file, 0x200 + index * 8 + 4, *val);
    }
    file[0x300..0x300 + strtab.len()].copy_from_slice(strtab);
    file
}

/// Minimal valid ELF64 executable for the retained-interpreter reader:
/// header, one `PT_LOAD` and one `PT_INTERP` naming `interp` (with
/// NUL) at 0x200.
pub fn interp_fixture(interp: &[u8]) -> Vec<u8> {
    let mut file = vec![0u8; 0x400.max(0x200 + interp.len())];
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    put_u16(&mut file, 16, 2); // ET_EXEC
    put_u16(&mut file, 18, 62);
    put_u32(&mut file, 20, 1);
    put_u64(&mut file, 0x20, 64);
    put_u16(&mut file, 52, 64);
    put_u16(&mut file, 54, 56);
    put_u16(&mut file, 56, 2);
    // LOAD RX.
    put_u32(&mut file, 64, 1);
    put_u32(&mut file, 68, 5);
    put_u64(&mut file, 72, 0);
    put_u64(&mut file, 80, 0x400000);
    put_u64(&mut file, 96, 0x1000);
    put_u64(&mut file, 104, 0x1000);
    // INTERP @0x200.
    put_u32(&mut file, 120, 3);
    put_u32(&mut file, 124, 4);
    put_u64(&mut file, 128, 0x200);
    put_u64(&mut file, 136, 0x400200);
    put_u64(&mut file, 152, interp.len() as u64);
    put_u64(&mut file, 160, interp.len() as u64);
    file[0x200..0x200 + interp.len()].copy_from_slice(interp);
    file
}

/// 32-bit twin of [`interp_fixture`].
pub fn interp32_fixture(interp: &[u8]) -> Vec<u8> {
    let mut file = vec![0u8; 0x400.max(0x200 + interp.len())];
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 1;
    file[5] = 1;
    file[6] = 1;
    put_u16(&mut file, 16, 2);
    put_u16(&mut file, 18, 3);
    put_u32(&mut file, 20, 1);
    put_u32(&mut file, 0x1c, 52);
    put_u16(&mut file, 40, 52);
    put_u16(&mut file, 42, 32);
    put_u16(&mut file, 44, 2);
    // LOAD RX.
    put_u32(&mut file, 52, 1);
    put_u32(&mut file, 56, 0);
    put_u32(&mut file, 60, 0x400000);
    put_u32(&mut file, 68, 0x1000);
    put_u32(&mut file, 72, 0x1000);
    // INTERP @0x200.
    put_u32(&mut file, 84, 3);
    put_u32(&mut file, 88, 0x200);
    put_u32(&mut file, 92, 0x400200);
    put_u32(&mut file, 100, interp.len() as u32);
    put_u32(&mut file, 104, interp.len() as u32);
    file[0x200..0x200 + interp.len()].copy_from_slice(interp);
    file
}

/// Minimal ELF64 for the string-table prefilter: header, one `PT_LOAD`
/// (offset 0, vaddr 0x400000, file-backed over the whole file and at
/// least 8 KiB, so the v0.8.1 prefilter's whole-table translation holds
/// for any table length) and one `PT_DYNAMIC`
/// (`DT_STRTAB` → 0x400400, `DT_STRSZ` → `table.len()`, `DT_SYMTAB` →
/// 0x400340, `DT_HASH` → 0x400300, `DT_NULL`), with `table` at 0x400.
/// The SysV hash (one bucket, one chain, both 0) reaches the one null
/// symbol (`st_name` 0), so every name the loader can compare starts
/// at the table's first byte: the v0.8.1 prefilter's confinement proof
/// holds whenever the table holds a NUL.
pub fn strtab_fixture(table: &[u8]) -> Vec<u8> {
    let mut file = vec![0u8; 0x400 + table.len().max(64)];
    file[0..4].copy_from_slice(b"\x7fELF");
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    put_u16(&mut file, 16, 3); // ET_DYN
    put_u16(&mut file, 18, 62);
    put_u32(&mut file, 20, 1);
    put_u64(&mut file, 0x20, 64);
    put_u16(&mut file, 52, 64);
    put_u16(&mut file, 54, 56);
    put_u16(&mut file, 56, 2);
    // LOAD R covering the table.
    put_u32(&mut file, 64, 1);
    put_u32(&mut file, 68, 4);
    put_u64(&mut file, 72, 0);
    put_u64(&mut file, 80, 0x400000);
    let load = (0x400 + table.len() as u64).max(0x2000);
    put_u64(&mut file, 96, load);
    put_u64(&mut file, 104, load);
    // DYNAMIC @0x200: STRTAB, STRSZ, SYMTAB, HASH, NULL.
    put_u32(&mut file, 120, 2);
    put_u32(&mut file, 124, 6);
    put_u64(&mut file, 128, 0x200);
    put_u64(&mut file, 136, 0x400200);
    put_u64(&mut file, 152, 80);
    put_u64(&mut file, 160, 80);
    put_u64(&mut file, 0x200, 5);
    put_u64(&mut file, 0x208, 0x400400);
    put_u64(&mut file, 0x210, 10);
    put_u64(&mut file, 0x218, table.len() as u64);
    put_u64(&mut file, 0x220, 6);
    put_u64(&mut file, 0x228, 0x400340);
    put_u64(&mut file, 0x230, 4);
    put_u64(&mut file, 0x238, 0x400300);
    put_u64(&mut file, 0x240, 0);
    put_u64(&mut file, 0x248, 0);
    // SysV hash @0x300: nbucket 1, nchain 1, bucket[0] 0, chain[0] 0;
    // the null symbol @0x340 is all zero.
    put_u32(&mut file, 0x300, 1);
    put_u32(&mut file, 0x304, 1);
    file[0x400..0x400 + table.len()].copy_from_slice(table);
    file.truncate(0x400 + table.len());
    file
}
