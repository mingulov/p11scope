//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The shared sibling meter stops the parse queue once spent.
use super::*;
use std::path::Path;

fn u16at(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize
}

fn u32at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn build(dir: &Path, name: &str) -> PathBuf {
    let so = dir.join(name);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixture/sibling_dep.c");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-Wl,--hash-style=gnu", "-o"])
            .arg(&so)
            .arg(source)
            .status()
            .unwrap()
            .success()
    );
    so
}

/// A sibling whose GNU hash chain is relocated past EOF under the last
/// load and headed into a 4 MiB zero run: its agreement count walks
/// past the one per-parse step allowance.
fn hostile(dir: &Path) -> PathBuf {
    let path = build(dir, "libhostile.so");
    let mut bytes = std::fs::read(&path).unwrap();
    let (shoff, shnum) = (u64at(&bytes, 40) as usize, u16at(&bytes, 60));
    let section = |kind: u32| {
        (0..shnum)
            .map(|i| shoff + i * 64)
            .find(|at| u32at(&bytes, at + 4) == kind)
            .unwrap()
    };
    let (gnu, dynamic) = (section(0x6fff_fff6), section(6));
    let (gnu_off, gnu_size) = (
        u64at(&bytes, gnu + 24) as usize,
        u64at(&bytes, gnu + 32) as usize,
    );
    let (nbuckets, symoff, bloom) = (
        u32at(&bytes, gnu_off) as usize,
        u32at(&bytes, gnu_off + 4),
        u32at(&bytes, gnu_off + 8) as usize,
    );
    let (phoff, phnum) = (u64at(&bytes, 32) as usize, u16at(&bytes, 56));
    let load = (0..phnum)
        .map(|i| phoff + i * 56)
        .filter(|at| u32at(&bytes, *at) == 1)
        .max_by_key(|at| u64at(&bytes, at + 16))
        .unwrap();
    let (load_off, load_vaddr) = (u64at(&bytes, load + 8), u64at(&bytes, load + 16));
    let (load_filesz, load_memsz) = (u64at(&bytes, load + 32), u64at(&bytes, load + 40));
    let (dyn_off, dyn_size) = (u64at(&bytes, dynamic + 24), u64at(&bytes, dynamic + 32));
    let ext = 4 * 1024 * 1024usize;
    let new_off = (bytes.len() + 0xfff) & !0xfff;
    bytes.resize(new_off + gnu_size + ext, 0);
    bytes.copy_within(gnu_off..gnu_off + gnu_size, new_off);
    let new_buckets = new_off + 16 + bloom * 8;
    bytes[new_buckets..new_buckets + 4].copy_from_slice(&symoff.to_le_bytes());
    bytes[new_buckets + nbuckets * 4..new_off + gnu_size].fill(0);
    let new_vaddr = load_vaddr + (new_off as u64 - load_off);
    let grown = (new_off as u64 - load_off) + (gnu_size + ext) as u64;
    let put = |bytes: &mut Vec<u8>, at: usize, value: u64| {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(&mut bytes, load + 32, grown);
    put(&mut bytes, load + 40, load_memsz + (grown - load_filesz));
    put(&mut bytes, gnu + 16, new_vaddr);
    put(&mut bytes, gnu + 24, new_off as u64);
    put(&mut bytes, gnu + 32, (gnu_size + ext) as u64);
    for at in (dyn_off as usize..(dyn_off + dyn_size) as usize).step_by(16) {
        if u32at(&bytes, at) == 0x6fff_fef5 {
            put(&mut bytes, at + 8, new_vaddr);
        }
    }
    std::fs::write(&path, &bytes).unwrap();
    path
}

/// Savant 3 / DS F3: after a sibling spends the shared meter, no
/// queued sibling is parsed; the twin queue parses the plain sibling
/// before the hostile one spends it, so both are parsed.
#[test]
fn a_spent_meter_stops_the_sibling_parse() {
    let dir = std::env::temp_dir().join(format!("sibling-meter-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let plain = build(&dir, "libplain.so");
    let hostile = hostile(&dir);
    for (queue, want) in [
        (vec![plain.clone(), hostile.clone()], vec![hostile.clone()]),
        (
            vec![hostile.clone(), plain.clone()],
            vec![hostile.clone(), plain.clone()],
        ),
    ] {
        let mut to_parse = queue.clone();
        let mut parsed = BTreeSet::new();
        let ((), spend) =
            ProofMeter::tallied(|meter| parse_queued(&mut to_parse, &mut parsed, meter, |_| None));
        assert!(spend.exhausted, "the hostile sibling spends the meter");
        let want: BTreeSet<PathBuf> = want.into_iter().collect();
        assert_eq!(parsed, want, "{queue:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
