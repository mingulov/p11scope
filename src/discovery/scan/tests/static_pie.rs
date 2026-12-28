//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A static program that runs at any address fills in its own function table
//! when it starts. A scan that comes before that sees link-time numbers.
use super::*;
use std::os::unix::fs::FileExt as _;

const SOURCE: &str = "
static unsigned long f(void) { return 0; }
struct list { unsigned long version; void *slots[68]; };
struct list table = { 0x2802, { [0 ... 67] = (void *)f } };
void _start(void) { for (;;) __asm__ volatile (\"\" : : \"r\"(&table)); }
";

#[test]
fn a_static_program_that_has_not_relocated_itself_shows_its_table() {
    let dir = tempfile::tempdir().unwrap();
    let (input, program) = (dir.path().join("p.c"), dir.path().join("program"));
    std::fs::write(&input, SOURCE).unwrap();
    let built = std::process::Command::new("cc")
        .args(["-O1", "-static-pie", "-fPIE", "-nostdlib", "-o"])
        .args([&program, &input])
        .status();
    assert!(built.unwrap().success());
    let file = File::open(&program).unwrap();
    let segments = scopekit_elf::read_loaded_segments(&file).unwrap();
    // The kernel has mapped it, and nothing has run.
    let bias = 0x7000_0000_0000;
    let maps: Vec<_> = (segments.loads.iter())
        .map(|(load, writable)| {
            let skew = load.vaddr % 4096;
            MapEntry {
                start: bias + load.vaddr - skew,
                end: (bias + load.vaddr + load.filesz).next_multiple_of(4096),
                file_offset: load.offset - skew,
                permissions: [
                    b'r',
                    if *writable { b'w' } else { b'-' },
                    if load.executable { b'x' } else { b'-' },
                    b'p',
                ],
                device: Device { major: 8, minor: 1 },
                inode: 7,
                raw_path: Some(b"/program".to_vec()),
            }
        })
        .collect();
    let data = maps.iter().find(|entry| entry.permissions[1] == b'w');
    let data = data.unwrap();
    let mut bytes = vec![0; (data.end - data.start) as usize];
    file.read_at(&mut bytes, data.file_offset).unwrap();
    let mut snapshots = [DataSnapshot {
        index: 0,
        base: data.start,
        bytes,
        truncated: false,
        read_start: 0,
    }];
    let index = MapIndex::new(&maps).unwrap();
    let mut budget = CaptureWorkBudget::default();
    let mut look = |bytes: &[u8]| detect_tables(bytes, data.start, &index, &mut budget).0;
    assert_eq!(look(&snapshots[0].bytes), []);
    let layout = LinuxLayout::Lp64;
    let mappings: Vec<_> = maps.iter().collect();
    let mut work = CaptureWorkBudget::default();
    let loader = LoaderWork::complete(&file, &mappings, layout, &mut snapshots, &mut work);
    let mut tables = look(&snapshots[0].bytes);
    assert!(!loader.drop_open(&mut tables, &snapshots[0], layout));
    assert_eq!(tables.len(), 1);
    assert_eq!((tables[0].version, tables[0].entries.len()), ((2, 40), 68));
}
