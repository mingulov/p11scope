//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scratch-only oracle for `elf_may_export_entry_points` (see
//! `oracle/README.md`). Prints `ORACLE|strtab|...` lines; never
//! committed to product source. The searched names are the in-tree
//! hardcoded entry points; the port takes them as a parameter and the
//! replay passes the same three.

use super::elf_may_export_entry_points;
use crate::oracle_fixture as fx;

fn emit(case: &str, bytes: &[u8]) {
    let dir = fx::unique_dir("oracle-strtab");
    let path = fx::write_file(&dir, "case.so", bytes);
    let file = std::fs::File::open(&path).unwrap();
    let outcome = match elf_may_export_entry_points(&file) {
        Ok(hit) => format!("OK|{hit}"),
        Err(reason) => format!("ERR|{reason}"),
    };
    println!("ORACLE|strtab|{case}||{}|{outcome}", fx::hex(bytes));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oracle_elf_strtab_cases() {
    let dir = fx::unique_dir("oracle-strtab-gcc");
    let provider = std::fs::read(fx::gcc_provider(&dir, "provider")).unwrap();
    let plain = std::fs::read(fx::gcc_rdebug_provider(&dir, "plain", 64)).unwrap();

    emit("hit-nul", &fx::strtab_fixture(b"\0C_GetFunctionList\0other\0"));
    emit("hit-at", &fx::strtab_fixture(b"\0C_GetInterface@VER_1\0"));
    emit("hit-end", &fx::strtab_fixture(b"\0C_GetInterfaceList"));
    emit("miss", &fx::strtab_fixture(b"\0delta\0"));
    emit(
        "mid-word-hit",
        &fx::strtab_fixture(b"\0PrefixC_GetFunctionList\0"),
    );
    emit(
        "mid-word-nodelim",
        &fx::strtab_fixture(b"\0PrefixC_GetFunctionListX\0"),
    );
    emit(
        "second-name-only",
        &fx::strtab_fixture(b"\0C_GetInterfaceList\0"),
    );
    emit("third-name-only", &fx::strtab_fixture(b"\0C_GetInterface\0"));
    // Certain negatives.
    let mut bytes = fx::strtab_fixture(b"\0C_GetFunctionList\0");
    fx::put_u16(&mut bytes, 0x10, 1);
    emit("rel", &bytes);
    let mut bytes = fx::strtab_fixture(b"\0C_GetFunctionList\0");
    fx::put_u16(&mut bytes, 0x10, 4);
    emit("core", &bytes);
    let mut bytes = fx::strtab_fixture(b"\0C_GetFunctionList\0");
    fx::put_u16(&mut bytes, 0x10, 2);
    emit("exec-hit", &bytes);
    let mut bytes = fx::strtab_fixture(b"\0C_GetFunctionList\0");
    fx::put_u32(&mut bytes, 120, 1);
    emit("no-dynamic", &bytes);
    let mut bytes = fx::strtab_fixture(b"\0C_GetFunctionList\0");
    fx::put_u64(&mut bytes, 0x200, 99);
    emit("no-strtab", &bytes);
    let mut bytes = fx::strtab_fixture(b"\0C_GetFunctionList\0");
    fx::put_u64(&mut bytes, 0x210, 99);
    emit("no-strsz", &bytes);
    // Fall-throughs.
    let good = fx::strtab_fixture(b"\0delta\0");
    let mut bytes = good.clone();
    bytes[4] = 1;
    emit("bit32", &bytes);
    let mut bytes = good.clone();
    bytes[5] = 2;
    emit("big-endian", &bytes);
    let mut bytes = good.clone();
    bytes[0] = 0;
    emit("bad-magic", &bytes);
    emit("short-ehdr", &good[..32],);
    let mut bytes = good.clone();
    fx::put_u16(&mut bytes, 0x36, 55);
    emit("small-entsize", &bytes);
    let mut bytes = good.clone();
    fx::put_u16(&mut bytes, 0x38, 0);
    emit("phnum-0", &bytes);
    let mut bytes = good.clone();
    fx::put_u16(&mut bytes, 0x38, 65);
    emit("phnum-65", &bytes);
    let mut bytes = good.clone();
    fx::put_u16(&mut bytes, 0x38, 64);
    emit("phnum-64-short", &bytes);
    emit("short-phdrs", &good[..100]);
    let mut bytes = good.clone();
    fx::put_u64(&mut bytes, 152, 65 * 16);
    emit("dyn-huge", &bytes);
    let mut bytes = good.clone();
    fx::put_u64(&mut bytes, 0x218, 0);
    emit("strsz-0", &bytes);
    let mut bytes = good.clone();
    fx::put_u64(&mut bytes, 0x218, 1024 * 1024 + 1);
    emit("strsz-huge", &bytes);
    let mut bytes = good.clone();
    fx::put_u64(&mut bytes, 0x208, 0x900000);
    emit("untranslatable", &bytes);
    // A strtab read that ends early.
    let mut bytes = good.clone();
    let short = bytes.len() - 2;
    bytes.truncate(short);
    emit("short-strtab", &bytes);
    // Real objects.
    emit("gcc-provider", &provider);
    emit("gcc-plain", &plain);
    let _ = std::fs::remove_dir_all(&dir);
}
