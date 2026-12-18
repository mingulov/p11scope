//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scratch-only oracle for `read_elf_needed` (see `oracle/README.md`).
//! Prints `ORACLE|needed|...` lines; never committed to product source.

use crate::discovery::elf_needed::read_elf_needed;
use crate::oracle_fixture as fx;

fn emit(case: &str, charge0: u64, capture_base: u64, bytes: &[u8]) {
    let dir = fx::unique_dir("oracle-needed");
    let path = fx::write_file(&dir, "case.so", bytes);
    let file = std::fs::File::open(&path).unwrap();
    let mut charge = charge0;
    let outcome = match read_elf_needed(&file, &mut charge, capture_base) {
        Ok(facts) => {
            let needed = facts
                .needed
                .iter()
                .map(|name| fx::hex(name))
                .collect::<Vec<_>>()
                .join(",");
            let soname = facts.soname.as_deref().map(fx::hex).unwrap_or_default();
            format!("OK|charge={charge}|needed={needed}|soname={soname}")
        }
        Err(error) => format!("ERR|{error:?}|charge={charge}"),
    };
    println!(
        "ORACLE|needed|{case}|charge0={charge0} capture_base={capture_base}|{}|{outcome}",
        fx::hex(bytes)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oracle_elf_needed_cases() {
    let dir = fx::unique_dir("oracle-needed-gcc");
    let gcc_so = std::fs::read(fx::gcc_provider(&dir, "provider")).unwrap();
    let gcc_exe = std::fs::read(fx::gcc_exe(&dir, "exe")).unwrap();

    emit("valid64", 0, 0, &fx::needed_fixture());
    emit("valid32", 0, 0, &fx::needed32_fixture());
    // Static shapes: no program headers, no PT_DYNAMIC, nameless dynamic.
    let mut bytes = fx::needed_fixture();
    fx::put_u16(&mut bytes, 0x38, 0);
    emit("static-phnum0", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u32(&mut bytes, 176, 1);
    emit("static-no-dynamic", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    for index in 0..5 {
        fx::put_u64(&mut bytes, 0x200 + index * 16, 0);
        fx::put_u64(&mut bytes, 0x200 + index * 16 + 8, 0);
    }
    emit("dynamic-only-null", 0, 0, &bytes);
    // Malformed headers.
    let mut bytes = fx::needed_fixture();
    bytes[0] = 0;
    emit("bad-magic", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    bytes[4] = 3;
    emit("bad-class", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    bytes[5] = 2;
    emit("big-endian", 0, 0, &bytes);
    emit("short-10B", 0, 0, &[0x7f, b'E', b'L', 0, 0, 0, 0, 0, 0, 0]);
    emit("empty", 0, 0, &[]);
    let mut bytes = fx::needed_fixture();
    fx::put_u16(&mut bytes, 0x38, 0xffff);
    emit("xnum", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u16(&mut bytes, 0x36, 55);
    emit("phentsize-small", 0, 0, &bytes);
    // Dynamic-array defects.
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 208, 100); // filesz % 16 != 0
    emit("dyn-not-multiple", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x230, 99); // retag STRTAB
    emit("needed-no-strtab", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x240, 99); // retag STRSZ
    emit("needed-no-strsz", 0, 0, &bytes);
    // String-table translation defects.
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x238, 0x900000);
    emit("strtab-outside-loads", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x248, 0x2000);
    emit("strtab-past-load-end", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x208, 9000); // first NEEDED past the table
    emit("name-past-strtab", 0, 0, &bytes);
    // Unterminated tail: strip every NUL past offset 1.
    let mut bytes = fx::needed_fixture();
    for byte in bytes.iter_mut().skip(0x301) {
        if *byte == 0 {
            *byte = b'z';
        }
    }
    emit("unterminated", 0, 0, &bytes);
    // Name-length boundary via a relocated table.
    for (case, len) in [("name-255", 255usize), ("name-256", 256)] {
        let mut table = vec![0u8];
        table.extend(std::iter::repeat_n(b'n', len));
        table.push(0);
        let at = 0x340;
        let mut grown = vec![0u8; at + table.len()];
        grown[..0x340].copy_from_slice(&fx::needed_fixture()[..0x340]);
        grown[at..].copy_from_slice(&table);
        fx::put_u64(&mut grown, 0x238, 0x400000 + at as u64);
        fx::put_u64(&mut grown, 0x248, table.len() as u64);
        emit(case, 0, 0, &grown);
    }
    // Over-long SONAME (second entry's name pushed past the limit).
    let mut table = vec![0u8];
    table.extend(std::iter::repeat_n(b's', 300));
    table.push(0);
    let at = 0x340;
    let mut grown = vec![0u8; at + table.len()];
    grown[..0x340].copy_from_slice(&fx::needed_fixture()[..0x340]);
    grown[at..].copy_from_slice(&table);
    fx::put_u64(&mut grown, 0x238, 0x400000 + at as u64);
    fx::put_u64(&mut grown, 0x248, table.len() as u64);
    emit("soname-300", 0, 0, &grown);
    // Budgets.
    emit("over-analysis", 1024 * 1024 - 63, 0, &fx::needed_fixture());
    emit("over-capture", 0, 64 * 1024 * 1024 - 63, &fx::needed_fixture());
    // Exact fit: probe the valid spans once, then start there.
    let probe = {
        let dir = fx::unique_dir("oracle-needed-probe");
        let path = fx::write_file(&dir, "case.so", &fx::needed_fixture());
        let file = std::fs::File::open(&path).unwrap();
        let mut charge = 0;
        read_elf_needed(&file, &mut charge, 0).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        charge
    };
    emit(
        "charge-exact-fit",
        1024 * 1024 - probe,
        0,
        &fx::needed_fixture(),
    );
    emit("charge-saturated", u64::MAX - 10, 0, &fx::needed_fixture());
    // Biased translation: the strtab lives in the second load.
    let mut bytes = fx::needed_fixture();
    bytes.resize(0x1040, 0);
    bytes[0x1010..0x1010 + 38].copy_from_slice(&fx::needed_fixture()[0x300..0x326]);
    fx::put_u64(&mut bytes, 0x238, 0x401010);
    emit("biased-vaddr-second-load", 0, 0, &bytes);
    // Dynamic vocabulary edges.
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x220, 99); // drop SONAME, keep NEEDED
    emit("soname-dropped", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x200, 99); // drop both NEEDED, keep SONAME
    fx::put_u64(&mut bytes, 0x210, 99);
    emit("soname-only", 0, 0, &bytes);
    // Real objects.
    emit("gcc-provider", 0, 0, &gcc_so);
    emit("gcc-exe", 0, 0, &gcc_exe);
    // A huge program count charges before it reads.
    let mut bytes = fx::needed_fixture();
    fx::put_u16(&mut bytes, 0x38, 1000);
    emit("phnum-huge-short", 0, 0, &bytes);
    // Huge dynamic/string spans refuse before reading.
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 208, 2 * 1024 * 1024);
    emit("dyn-filesz-huge", 0, 0, &bytes);
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x248, 2 * 1024 * 1024);
    emit("strsz-huge", 0, 0, &bytes);
    // Same huge span with a load that admits it: the span read itself
    // refuses over budget (translation passes first).
    let mut bytes = fx::needed_fixture();
    fx::put_u64(&mut bytes, 0x248, 2 * 1024 * 1024);
    fx::put_u64(&mut bytes, 96, 3 * 1024 * 1024); // LOAD0 filesz
    emit("strsz-huge-span", 0, 0, &bytes);
    let _ = std::fs::remove_dir_all(&dir);
}
