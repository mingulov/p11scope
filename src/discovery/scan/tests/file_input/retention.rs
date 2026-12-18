//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Each existing file-fact map and the decode cursors share the ceiling.
use super::super::{decode_cursor_for_test, elf_export_facts, object_key_of, tight_export_limits};
use super::{CaptureWorkBudget, File, pin_of};
use crate::discovery::scan::{
    IO_CEILING_REASON, InspectedFileKey, InventoryWindowLimits, LoaderElfFacts, LoaderFactsKey,
    PreopenEntry, PreopenFileKey, RetainedFileFacts, WindowId,
    file_input::{FileInput, Purpose},
};
use p11scope_manifest::elf::file_build::{Fault, Stop};
use std::os::unix::fs::MetadataExt;

fn store(b: &mut CaptureWorkBudget, index: usize) -> bool {
    let file = File::open("/bin/sh").unwrap();
    let pin = pin_of(&file).unwrap();
    let subject = object_key_of(&file);
    let key = InspectedFileKey::for_open_file(&file, subject.device, subject.inode, pin).unwrap();
    let facts = elf_export_facts(
        p11scope_manifest::elf::ElfAbi::Lp64,
        vec![("C_Initialize".into(), 11)],
    );
    let meta = file.metadata().unwrap();
    match index {
        0 => b.note_inspected_file(
            key,
            p11scope_manifest::identity::inspect_file(&file).unwrap(),
        ),
        1 => b.note_loader_elf_facts(
            LoaderFactsKey {
                device: meta.dev(),
                pin,
            },
            LoaderElfFacts {
                abi: facts.abi,
                hook: Ok(None),
                state_address: Ok(None),
            },
        ),
        2 => b.note_table_cap_refusal(key, "bounds".into()),
        3 => b.note_elf_export_facts(key, facts),
        4 => b.note_preopen_facts(
            PreopenFileKey::for_target(
                crate::process::MountNamespaceId {
                    device: 8,
                    inode: 1,
                },
                key.device,
                key.inode,
                &meta,
            ),
            PreopenEntry {
                facts,
                stored_ns: 1,
            },
        ),
        5 => {
            let (k, c) = decode_cursor_for_test(7, 9, 11, false, 0);
            b.record_decode_cursor(k, c)
        }
        _ => panic!(),
    }
}

fn inventory(limit: u64) -> CaptureWorkBudget {
    let mut b = CaptureWorkBudget::for_inventory(tight_export_limits(limit))
        .with_retained_file_facts(RetainedFileFacts::default());
    let win = b
        .begin_window_with_limits(
            WindowId::new(1),
            InventoryWindowLimits::new(23, 4096, 1, 1, 1).unwrap(),
            u64::MAX,
        )
        .unwrap();
    b.checkpoint(win).unwrap();
    b
}

fn cut(b: &mut CaptureWorkBudget) -> (FileInput, Stop) {
    let mut reader =
        FileInput::open(File::open("/bin/sh").unwrap(), b, Purpose::Raw, &|| true).unwrap();
    let stop = reader.advance(b, &|| true).unwrap_err();
    (reader, stop)
}

#[test]
fn the_parked_reader_and_each_cache_share_the_last_byte() {
    let mut reference = inventory(1 << 20);
    let (r, stop) = cut(&mut reference);
    assert_eq!(stop, Stop::Yield(IO_CEILING_REASON));
    let bytes = r.retained_bytes() as u64;
    assert_eq!(reference.file_reservations.bytes(), bytes);
    assert!(bytes > 23);
    for index in 0..6 {
        let mut alone = inventory(1 << 20);
        assert!(store(&mut alone, index));
        let other = alone.retained_counts().bytes;
        assert!(other > 0);
        for fits in [true, false] {
            let cap = bytes + other - u64::from(!fits);
            let mut first = inventory(cap);
            assert!(store(&mut first, index));
            let (r, stop) = cut(&mut first);
            assert_eq!(first.retained_counts().bytes, other);
            if fits {
                assert_eq!(stop, Stop::Yield(IO_CEILING_REASON));
                assert_eq!(first.file_reservations.bytes(), bytes);
            } else {
                assert_eq!(stop, Stop::Refused(Fault::Retention));
                assert_eq!(first.file_reservations.bytes(), 0);
            }
            drop(r);
            assert_eq!(first.retained_byte_limit(), cap);
            let mut second = inventory(cap);
            let (r, stop) = cut(&mut second);
            assert_eq!(stop, Stop::Yield(IO_CEILING_REASON));
            assert_eq!(second.retained_byte_limit(), cap - bytes);
            assert_eq!(store(&mut second, index), fits, "index {index}");
            assert_eq!(second.retained_counts().bytes, if fits { other } else { 0 });
            drop(r);
            assert_eq!(second.file_reservations.bytes(), 0);
            if !fits {
                assert!(store(&mut second, index));
            }
        }
    }
}

#[test]
fn completed_screens_and_pins_do_not_escape_retention() {
    for purpose in [Purpose::Raw, Purpose::Snapshot, Purpose::Pin] {
        let build = |limit| {
            let mut b = CaptureWorkBudget::for_inventory(tight_export_limits(limit));
            let w = b.begin_window(WindowId::new(1), u64::MAX).unwrap();
            b.checkpoint(w).unwrap();
            let mut r =
                FileInput::open(File::open("/bin/sh").unwrap(), &mut b, purpose, &|| true).unwrap();
            let result = r.advance(&mut b, &|| true);
            (b, result)
        };
        let (b, value) = build(8 << 20);
        let reference = value.unwrap();
        let retained = b.file_reservations.bytes();
        assert!(retained > 0);
        let (exact, value) = build(retained);
        let result = value.unwrap();
        assert_eq!(exact.retained_byte_limit(), 0);
        let (smaller, value) = build(retained - 1);
        assert_eq!(value.unwrap_err(), Stop::Refused(Fault::Retention));
        assert_eq!(smaller.file_reservations.bytes(), 0);
        drop((reference, result));
        assert_eq!(
            (b.file_reservations.bytes(), exact.file_reservations.bytes()),
            (0, 0)
        );
    }
}
