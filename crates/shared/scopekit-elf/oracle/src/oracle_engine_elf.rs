//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scratch-only oracle for `read_bounded_interpreter` and
//! `loader_state_address` (see `oracle/README.md`). Prints
//! `ORACLE|interp|...` and `ORACLE|loader_state|...` lines; never
//! committed to product source.

use super::loader::read_bounded_interpreter;
use super::loader_arm::loader_state_address;
use crate::oracle_fixture as fx;
use std::os::unix::ffi::OsStrExt as _;

fn emit_interp(case: &str, bytes: &[u8], size: Option<u64>) {
    let dir = fx::unique_dir("oracle-interp");
    let path = fx::write_file(&dir, "case", bytes);
    let file = std::fs::File::open(&path).unwrap();
    let size = size.unwrap_or(bytes.len() as u64);
    let outcome = match read_bounded_interpreter(&file, size) {
        Ok((interp, abi)) => {
            let path = interp
                .as_ref()
                .map(|path| fx::hex(path.as_os_str().as_bytes()))
                .unwrap_or_default();
            let abi = match abi {
                p11scope_manifest::elf::ElfAbi::Lp64 => "Lp64",
                p11scope_manifest::elf::ElfAbi::Ilp32 => "Ilp32",
            };
            if interp.is_some() {
                format!("OK|some|{path}|{abi}")
            } else {
                format!("OK|none|{abi}")
            }
        }
        Err(reason) => format!("ERR|{reason}"),
    };
    println!("ORACLE|interp|{case}|size={size}|{}|{outcome}", fx::hex(bytes));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oracle_elf_interp_cases() {
    const INTERP: &[u8] = b"/lib64/ld-linux-x86-64.so.2\0";
    const INTERP32: &[u8] = b"/lib/ld-linux.so.2\0";
    let dir = fx::unique_dir("oracle-interp-gcc");
    let gcc_exe = std::fs::read(fx::gcc_exe(&dir, "exe")).unwrap();
    let gcc_exe32 = std::fs::read(fx::gcc32_exe(&dir, "exe32")).unwrap();

    emit_interp("valid64", &fx::interp_fixture(INTERP), None);
    emit_interp("valid32", &fx::interp32_fixture(INTERP32), None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u32(&mut bytes, 120, 1); // retag INTERP as LOAD
    emit_interp("static-none", &bytes, None);
    // Structural gates.
    let mut bytes = fx::interp_fixture(INTERP);
    bytes[4] = 3;
    emit_interp("bad-class", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    bytes[0] = 0;
    emit_interp("bad-magic", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    bytes[5] = 2;
    emit_interp("big-endian", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    bytes[6] = 2;
    emit_interp("bad-version-ident", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 16, 1);
    emit_interp("bad-type-rel", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 16, 4);
    emit_interp("bad-type-core", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 16, 3);
    emit_interp("type-dyn-ok", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 18, 3);
    emit_interp("machine-mismatch", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u32(&mut bytes, 20, 2);
    emit_interp("version-field", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 52, 65);
    emit_interp("ehsize-mismatch", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 54, 57);
    emit_interp("phentsize-mismatch", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 56, 0);
    emit_interp("count-0", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 56, 0xffff);
    emit_interp("count-xffff", &bytes, None);
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 56, 2000);
    emit_interp("table-too-big", &bytes, None);
    emit_interp("table-past-size", &fx::interp_fixture(INTERP), Some(100));
    // Second INTERP.
    let mut bytes = fx::interp_fixture(INTERP);
    fx::put_u16(&mut bytes, 56, 3);
    let interp = bytes[120..176].to_vec();
    bytes[176..232].copy_from_slice(&interp);
    emit_interp("two-interps", &bytes, None);
    // Length window.
    emit_interp("len-1", &fx::interp_fixture(b"\0"), None);
    emit_interp("len-2-min", &fx::interp_fixture(b"/\0"), None);
    let mut path4096 = vec![b'/'; 4095];
    path4096.push(0);
    emit_interp("len-4096-max", &fx::interp_fixture(&path4096), None);
    let mut path4097 = vec![b'a'; 4096];
    path4097[0] = b'/';
    path4097.push(0);
    emit_interp("len-4097", &fx::interp_fixture(&path4097), None);
    emit_interp("interp-past-size", &fx::interp_fixture(INTERP), Some(0x200));
    // Path rules.
    emit_interp(
        "unterminated",
        &fx::interp_fixture(b"/lib64/ld-linux-x86-64.so.2"),
        None,
    );
    emit_interp("relative", &fx::interp_fixture(b"lib/ld.so\0"), None);
    emit_interp("embedded-nul", &fx::interp_fixture(b"/lib\0/ld.so\0"), None);
    // Truncations (size admits the read, the file ends early).
    let full = fx::interp_fixture(INTERP);
    emit_interp("short-ident", &full[..10], Some(0x400));
    emit_interp("short-header", &full[..40], Some(0x400));
    emit_interp("short-table", &full[..100], Some(0x400));
    emit_interp("short-interp", &full[..0x210], Some(0x400));
    emit_interp("empty-size-0", &[], Some(0));
    // Real objects.
    emit_interp("gcc-exe", &gcc_exe, None);
    emit_interp("gcc-exe32", &gcc_exe32, None);
    let _ = std::fs::remove_dir_all(&dir);
}

fn emit_loader_state(case: &str, bytes: &[u8]) {
    let dir = fx::unique_dir("oracle-loader-state");
    let path = fx::write_file(&dir, "case.so", bytes);
    let file = std::fs::File::open(&path).unwrap();
    let snapshot = p11scope_manifest::elf::ElfSnapshot::read(&file).unwrap();
    let outcome = match loader_state_address(&snapshot) {
        Ok(None) => "OK|none".to_string(),
        Ok(Some(addr)) => format!("OK|some|{addr}"),
        Err(reason) => format!("ERR|{reason}"),
    };
    println!("ORACLE|loader_state|{case}||{}|{outcome}", fx::hex(bytes));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oracle_elf_loader_state_cases() {
    let dir = fx::unique_dir("oracle-loader-gcc");
    let plain = std::fs::read(fx::gcc_provider(&dir, "provider")).unwrap();
    let rdebug = std::fs::read(fx::gcc_rdebug_provider(&dir, "rdebug", 64)).unwrap();
    emit_loader_state("rdebug-absent", &plain);
    emit_loader_state("rdebug-data", &rdebug);
    // BSS _r_debug (uninitialized object).
    let bss = std::fs::read(fx::gcc(
        &dir,
        "bss",
        "char _r_debug[64];\nunsigned long anchor(void){return 0;}\n",
        &["-shared", "-fPIC", "-Wl,--build-id"],
    ))
    .unwrap();
    emit_loader_state("rdebug-bss", &bss);
    // Near-u64::MAX definition: the span addition overflows.
    let mut bytes = rdebug.clone();
    let index = fx::dynsym_index_of(&bytes, "_r_debug").unwrap();
    let at = fx::dynsym_at(&bytes, index);
    fx::put_u64(&mut bytes, at + 8, u64::MAX - 10);
    emit_loader_state("rdebug-overflow", &bytes);
    // Definition outside every load: unproven.
    let mut bytes = rdebug.clone();
    let index = fx::dynsym_index_of(&bytes, "_r_debug").unwrap();
    let at = fx::dynsym_at(&bytes, index);
    fx::put_u64(&mut bytes, at + 8, 0x0bad_f00d_0000);
    emit_loader_state("rdebug-outside-load", &bytes);
    // Duplicate _r_debug: identical is one fact, divergent refuses.
    let anchor = fx::dynsym_index_of(&rdebug, "anchor").unwrap();
    let rdebug_index = fx::dynsym_index_of(&rdebug, "_r_debug").unwrap();
    let at = fx::dynsym_at(&rdebug, rdebug_index);
    let name = u32::from_le_bytes(rdebug[at..at + 4].try_into().unwrap());
    let addr = fx::get_u64(&rdebug, at + 8);
    let mut bytes = rdebug.clone();
    let anchor_at = fx::dynsym_at(&bytes, anchor);
    fx::put_u32(&mut bytes, anchor_at, name);
    fx::put_u64(&mut bytes, anchor_at + 8, addr);
    emit_loader_state("rdebug-dup-same", &bytes);
    let mut bytes = rdebug.clone();
    let anchor_at = fx::dynsym_at(&bytes, anchor);
    fx::put_u32(&mut bytes, anchor_at, name);
    fx::put_u64(&mut bytes, anchor_at + 8, addr + 16);
    emit_loader_state("rdebug-dup-diff", &bytes);
    // 32-bit loader shape: the 12/16 layout.
    let rdebug32 = std::fs::read(fx::gcc(
        &dir,
        "rdebug32",
        "char _r_debug[64] = {1};\nunsigned long anchor(void){return 0;}\n",
        &["-m32", "-shared", "-fPIC", "-Wl,--build-id"],
    ))
    .unwrap();
    emit_loader_state("rdebug32-data", &rdebug32);
    let _ = std::fs::remove_dir_all(&dir);
}
