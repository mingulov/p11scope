// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
// The provider file whose tables lie apart, for `scattered.rs`.

/// One open's proof under a fresh meter (the spend is tallied, unused).
fn metered<R>(proof: impl FnOnce(&mut scopekit_elf::ProofMeter) -> R) -> R {
    scopekit_elf::ProofMeter::tallied(proof).0
}

const WANTED: &[&str] = &["C_GetFunctionList"];
const VBASE: u64 = 0x400_000;
const CODE_OFF: u64 = 0x1000;
const DYN_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x1000;
const DYN_LEN: u64 = 128;
const SH_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x2000;
const SYM_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x3000;
const STR_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x3100;
const HASH_OFF: u64 = MAX_BOUNDED_PROOF_BYTES + 0x3200;
const FILE_LEN: u64 = MAX_BOUNDED_PROOF_BYTES + 0x4000;

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A real linker-built provider exporting the wanted getter, with
/// both hash tables: the raw-scan fast path proves it from ranged
/// reads.
fn gcc_provider(dir: &Path) -> PathBuf {
    let c = dir.join("provider.c");
    let so = dir.join("provider.so");
    std::fs::write(
        &c,
        "void *C_GetFunctionList(void) { return 0; }\nint other_symbol = 1;\n",
    )
    .unwrap();
    let ok = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&c)
        .args(["-Wl,--hash-style=both"])
        .status()
        .unwrap()
        .success();
    assert!(ok, "gcc failed for the rawscan provider");
    so
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// A sparse shared object in the libLLVM shape: headers up front, the
/// dynamic segment, section table, symbol/string tables and hash all
/// past the prefix retention. `dynamic` drops the `PT_DYNAMIC`
/// segment (and its section) for the static twin; `dynsym_size`
/// empties the section view for the decoy twin; `with_needed` adds a
/// `DT_NEEDED` entry for `libdep.so`.
fn write_scattered(
    dir: &Path,
    name: &str,
    dynamic: bool,
    dynsym_size: u64,
    with_needed: bool,
) -> PathBuf {
    let va = |off: u64| VBASE + off;
    let mut head = vec![0u8; 64 + 4 * 56];
    head[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut head, 16, 3); // ET_DYN
    put16(&mut head, 18, 62); // x86-64
    put32(&mut head, 20, 1);
    put64(&mut head, 32, 64); // phoff
    put64(&mut head, 40, SH_OFF);
    put16(&mut head, 52, 64); // ehsize
    put16(&mut head, 54, 56); // phentsize
    put16(&mut head, 56, if dynamic { 4 } else { 3 });
    put16(&mut head, 58, 64); // shentsize
    put16(&mut head, 60, if dynamic { 5 } else { 4 });
    // Two loads: headers and code execute, the far tables are
    // writable data (the loader refuses a dynamic segment that is
    // not writable, and an object without a stack note).
    put32(&mut head, 64, 1);
    put32(&mut head, 68, 5);
    put64(&mut head, 72, 0);
    put64(&mut head, 80, VBASE);
    put64(&mut head, 88, VBASE);
    put64(&mut head, 96, 0x2000);
    put64(&mut head, 104, 0x2000);
    put64(&mut head, 112, 0x1000);
    put32(&mut head, 120, 1);
    put32(&mut head, 124, 6);
    put64(&mut head, 128, MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 136, va(MAX_BOUNDED_PROOF_BYTES));
    put64(&mut head, 144, va(MAX_BOUNDED_PROOF_BYTES));
    put64(&mut head, 152, FILE_LEN - MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 160, FILE_LEN - MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 168, 0x1000);
    let gnu_stack = if dynamic {
        put32(&mut head, 176, 2); // PT_DYNAMIC
        put32(&mut head, 180, 6);
        put64(&mut head, 184, DYN_OFF);
        put64(&mut head, 192, va(DYN_OFF));
        put64(&mut head, 200, va(DYN_OFF));
        put64(&mut head, 208, DYN_LEN);
        put64(&mut head, 216, DYN_LEN);
        put64(&mut head, 224, 8);
        232
    } else {
        176
    };
    put32(&mut head, gnu_stack, 0x6474_e551); // PT_GNU_STACK
    put32(&mut head, gnu_stack + 4, 6);
    put64(&mut head, gnu_stack + 48, 0x10);
    let mut strtab = b"\0C_GetFunctionList\0printf\0".to_vec();
    assert_eq!(strtab.len(), 26);
    let needed_at = strtab.len() as u64;
    if with_needed {
        assert!(dynamic, "DT_NEEDED needs the dynamic segment");
        strtab.extend_from_slice(b"libdep.so\0");
    }
    let mut sections = vec![0u8; 5 * 64];
    let section =
        |sections: &mut [u8], index: usize, stype: u32, off: u64, size: u64, link: u32| {
            let at = index * 64;
            put32(sections, at + 4, stype);
            put64(sections, at + 16, va(off));
            put64(sections, at + 24, off);
            put64(sections, at + 32, size);
            put32(sections, at + 40, link);
        };
    section(&mut sections, 1, 11, SYM_OFF, dynsym_size, 2); // DYNSYM
    put32(&mut sections, 64 + 44, 1); // one local (the null symbol)
    put64(&mut sections, 64 + 56, 24); // entsize
    section(&mut sections, 2, 3, STR_OFF, strtab.len() as u64, 0); // STRTAB
    section(&mut sections, 3, 5, HASH_OFF, 24, 1); // HASH
    if dynamic {
        section(&mut sections, 4, 6, DYN_OFF, DYN_LEN, 2); // DYNAMIC
        put64(&mut sections, 4 * 64 + 56, 16);
    }
    let shnum = if dynamic { 5 } else { 4 };
    let mut dynamic_bytes = vec![0u8; DYN_LEN as usize];
    if dynamic {
        let mut entry = |at: usize, tag: i64, value: u64| {
            dynamic_bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            dynamic_bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        };
        entry(0, 6, va(SYM_OFF)); // DT_SYMTAB
        entry(16, 5, va(STR_OFF)); // DT_STRTAB
        entry(32, 10, strtab.len() as u64); // DT_STRSZ
        entry(48, 4, va(HASH_OFF)); // DT_HASH
        entry(64, 11, 24); // DT_SYMENT
        let mut null_at = 80;
        if with_needed {
            entry(80, 1, needed_at); // DT_NEEDED
            null_at = 96;
        }
        entry(null_at, 0, 0); // DT_NULL
    }
    let mut dynsym = vec![0u8; 72];
    // Null, one defined function, one undefined reference.
    dynsym[24..28].copy_from_slice(&1u32.to_le_bytes());
    dynsym[28] = 0x12;
    dynsym[30..32].copy_from_slice(&1u16.to_le_bytes());
    dynsym[32..40].copy_from_slice(&va(CODE_OFF).to_le_bytes());
    dynsym[40..48].copy_from_slice(&1u64.to_le_bytes());
    dynsym[48..52].copy_from_slice(&19u32.to_le_bytes());
    dynsym[52] = 0x10;
    // SysV hash: one bucket, three chains.
    let mut hash = vec![0u8; 24];
    put32(&mut hash, 0, 1);
    put32(&mut hash, 4, 3);
    put32(&mut hash, 8, 1);
    put32(&mut hash, 16, 2);
    let path = dir.join(name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.set_len(FILE_LEN).unwrap();
    file.write_at(&head, 0).unwrap();
    file.write_at(&[0xC3], CODE_OFF).unwrap();
    if dynamic {
        file.write_at(&dynamic_bytes, DYN_OFF).unwrap();
    }
    file.write_at(&sections[..shnum * 64], SH_OFF).unwrap();
    file.write_at(&dynsym, SYM_OFF).unwrap();
    file.write_at(&strtab, STR_OFF).unwrap();
    file.write_at(&hash, HASH_OFF).unwrap();
    path
}

/// Whether the loader resolves `C_GetFunctionList` in the fixture.
fn still_exports(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = std::ffi::CString::new("C_GetFunctionList").unwrap();
    // SAFETY: a private fixture path, `RTLD_NOW` resolution, closed
    // before return; only the symbol's presence is read.
    unsafe {
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        assert!(!handle.is_null(), "the fixture loads");
        let symbol = libc::dlsym(handle, name.as_ptr());
        let found = !symbol.is_null();
        libc::dlclose(handle);
        found
    }
}

/// Whether the loader maps the fixture at all.
fn loads(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: a private fixture path, closed before return.
    unsafe {
        let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            return false;
        }
        libc::dlclose(handle);
        true
    }
}
