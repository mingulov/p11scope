//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A library file whose metadata changes while its program is recorded.
//!
//! The calls made are those the programs count themselves: the trace counter
//! refuses a count whose files changed.

use std::path::PathBuf;
use std::time::Duration;

use super::disturb::{self, Change};
use super::pkcs11;

/// One program with its own copy of the library, and what happens to it.
struct Program {
    change: Option<Change>,
    inode: u64,
    process: u32,
    made: u64,
}

const CASES: [(&str, Option<Change>); 5] = [
    ("libcontrol.so", None),
    ("libhardlink.so", Some(Change::HardLink)),
    ("libchmod.so", Some(Change::Chmod)),
    ("libtouch.so", Some(Change::Touch)),
    ("libremoved.so", Some(Change::RemoveName)),
];

/// Five programs call every 10 ms for some 9 s under `inventory --system`;
/// after 4 s the file of each but the control changes.
fn record_changes() -> (serde_json::Value, Vec<Program>) {
    let folder = tempfile::tempdir().expect("tempdir");
    let folder = folder.path().canonicalize().expect("the folder's own path");
    let config = pkcs11::softhsm_config(&folder);
    let client = pkcs11::client(&folder);
    let (gate, out) = (folder.join("go"), folder.join("report.json"));
    let libraries: Vec<(PathBuf, Option<Change>, u64)> = CASES
        .iter()
        .map(|(name, change)| {
            let library = pkcs11::softhsm_copy(&folder, name);
            let inode = std::os::unix::fs::MetadataExt::ino(&library.metadata().expect("stat"));
            (library, *change, inode)
        })
        .collect();
    let mut running: Vec<_> = libraries
        .iter()
        .map(|(library, ..)| {
            let mut program = pkcs11::call(
                &client,
                &config,
                &[
                    library.as_os_str(),
                    "info".as_ref(),
                    "800".as_ref(),
                    "10000".as_ref(),
                    gate.as_os_str(),
                ],
            );
            program.wait_for("ready ", Duration::from_secs(20));
            program
        })
        .collect();
    let mut observer = pkcs11::observe(&[
        "inventory".as_ref(),
        "--system".as_ref(),
        "--duration".as_ref(),
        pkcs11::CAPTURE_LIMIT.as_ref(),
        "-v".as_ref(),
        "-o".as_ref(),
        out.as_os_str(),
    ]);
    // The first pass has attached once it is reported.
    observer.wait_for("pass 0:", Duration::from_secs(90));
    std::fs::write(&gate, []).expect("open the gate");
    std::thread::sleep(Duration::from_secs(4));
    for (library, change, _) in &libraries {
        if let Some(change) = change {
            disturb::change(library, *change);
        }
    }
    let programs = running
        .iter_mut()
        .zip(&libraries)
        .map(|(program, (_, change, inode))| {
            let made = program
                .wait_for("made ", Duration::from_secs(60))
                .parse()
                .expect("a count");
            program.finish(Duration::from_secs(20));
            Program {
                change: *change,
                inode: *inode,
                process: program.pid(),
                made,
            }
        })
        .collect();
    // The passes after their end settle what they called.
    std::thread::sleep(Duration::from_secs(3));
    observer.stop(Duration::from_secs(90));
    (pkcs11::report(&out), programs)
}

/// Whatever happens to the file's metadata, every call stands in a row or a
/// named gap, and no call is given to another program.
#[test]
#[ignore = "privileged: changes a library file's metadata during a capture (root, BPF, SoftHSM)"]
fn privileged_forced_file_change_keeps_every_call_accounted() {
    let (report, programs) = record_changes();
    let processes: Vec<u32> = programs.iter().map(|program| program.process).collect();
    let mut in_rows = 0;
    for program in &programs {
        let rows = pkcs11::rows(&report, program.inode);
        eprintln!(
            "{:?}: made {} rows {:?} unnamed {}",
            program.change, program.made, rows.named, rows.unnamed
        );
        assert!(
            rows.named.keys().all(|process| *process == program.process),
            "calls of {:?} given to another program: {:?}",
            program.change,
            rows.named
        );
        if program.change.is_none() {
            assert_eq!(rows.all(), program.made, "the unchanged library");
        }
        in_rows += rows.all();
    }
    let named = pkcs11::named_in_gaps(&report, &processes);
    let made: u64 = programs.iter().map(|program| program.made).sum();
    eprintln!("made {made}: rows {in_rows} gaps {named}");
    assert_eq!(in_rows + named, made, "rows {in_rows}, gaps {named}");
}

/// Decision 99, open: after the change the calls should still carry their
/// program. Today they stand in gaps.
#[test]
#[ignore = "privileged: expected failure until a metadata change keeps the program named (root, BPF, SoftHSM)"]
fn privileged_forced_file_change_keeps_the_program_named() {
    let (report, programs) = record_changes();
    for program in &programs {
        let rows = pkcs11::rows(&report, program.inode);
        let named: u64 = rows.named.values().sum();
        assert_eq!(
            named, program.made,
            "decision 99: calls after a file metadata change lose their program ({:?})",
            program.change
        );
    }
}
