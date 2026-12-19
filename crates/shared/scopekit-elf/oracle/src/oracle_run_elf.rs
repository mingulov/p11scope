//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scratch-only oracle for `is_elf_launch` (see `oracle/README.md`).
//! Prints `ORACLE|launch|...` lines; never committed to product source.

use super::launch_exec::is_elf_launch;
use crate::oracle_fixture as fx;

fn emit(case: &str, bytes: &[u8]) {
    let dir = fx::unique_dir("oracle-launch");
    let path = fx::write_file(&dir, "case", bytes);
    let file = std::fs::File::open(&path).unwrap();
    println!(
        "ORACLE|launch|{case}||{}|OK|{}",
        fx::hex(bytes),
        is_elf_launch(&file)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oracle_elf_launch_cases() {
    let dir = fx::unique_dir("oracle-launch-gcc");
    let gcc_exe = std::fs::read(fx::gcc_exe(&dir, "exe")).unwrap();

    let mut good = vec![0u8; 64];
    good[0..4].copy_from_slice(b"\x7fELF");
    good[4] = 2;
    good[5] = 1;
    good[18] = 62;
    emit("elf64", &good);
    let mut good32 = good.clone();
    good32[4] = 1;
    good32[18] = 3;
    emit("elf32", &good32);
    let mut mismatch_a = good.clone();
    mismatch_a[4] = 1;
    mismatch_a[18] = 62;
    emit("mismatch-1-62", &mismatch_a);
    let mut mismatch_b = good.clone();
    mismatch_b[4] = 2;
    mismatch_b[18] = 3;
    emit("mismatch-2-3", &mismatch_b);
    let mut bad_magic = good.clone();
    bad_magic[0] = 0;
    emit("bad-magic", &bad_magic);
    let mut bad_class = good.clone();
    bad_class[4] = 3;
    emit("bad-class", &bad_class);
    let mut big_endian = good.clone();
    big_endian[5] = 2;
    emit("big-endian", &big_endian);
    let mut bad_machine = good.clone();
    bad_machine[18] = 40;
    emit("bad-machine", &bad_machine);
    emit("short-19", &good[..19]);
    emit("exactly-20", &good[..20]);
    emit("empty", &[]);
    emit("script", b"#!/bin/sh\n");
    emit("gcc-exe", &gcc_exe);
    let _ = std::fs::remove_dir_all(&dir);
}
