//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A library file that changes while programs that have it mapped are
//! recorded: its times, mode or names, a new file under its name, its bytes.
//!
//! The calls made are those the programs count themselves: the trace counter
//! refuses a count whose files changed.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::disturb::{self, Change};
use super::pkcs11;

/// One program with its own copy of the library, and what happened to it.
struct Program {
    change: Option<Change>,
    /// Started after its library file was replaced.
    later: bool,
    inode: u64,
    process: u32,
    made: u64,
}

const CASES: [(&str, Option<Change>); 7] = [
    ("libcontrol.so", None),
    ("libhardlink.so", Some(Change::HardLink)),
    ("libchmod.so", Some(Change::Chmod)),
    ("libtouch.so", Some(Change::Touch)),
    ("libsame.so", Some(Change::ReplaceSame)),
    ("libother.so", Some(Change::ReplaceOther)),
    ("librewrite.so", Some(Change::Rewrite)),
];

fn inode(path: &Path) -> u64 {
    std::os::unix::fs::MetadataExt::ino(&path.metadata().expect("stat"))
}

/// Seven programs call every 10 ms for some 9 s under `inventory --system`;
/// after 4 s the file of each but the control changes, and a program each
/// starts with the two that were replaced. Those two live long enough for a
/// slow pass to find them.
fn record_changes() -> (serde_json::Value, Vec<Program>) {
    let folder = tempfile::tempdir().expect("tempdir");
    let folder = folder.path().canonicalize().expect("the folder's own path");
    let config = pkcs11::softhsm_config(&folder);
    let client = pkcs11::client(&folder);
    let (gate, out) = (folder.join("go"), folder.join("report.json"));
    let start = |library: &Path, calls: &str| {
        let arguments: [&std::ffi::OsStr; 5] = [
            library.as_os_str(),
            "info".as_ref(),
            calls.as_ref(),
            "10000".as_ref(),
            gate.as_os_str(),
        ];
        pkcs11::call(&client, &config, &arguments)
    };
    let libraries: Vec<(PathBuf, Option<Change>)> = CASES
        .iter()
        .map(|(name, change)| (pkcs11::softhsm_copy(&folder, name), *change))
        .collect();
    let mut running: Vec<_> = libraries
        .iter()
        .map(|(library, change)| {
            let mut program = start(library, "800");
            program.wait_for("ready ", Duration::from_secs(20));
            (program, *change, false, inode(library))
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
    for (library, change) in &libraries {
        let Some(change) = *change else { continue };
        disturb::change(library, change);
        if change.makes_a_new_file() {
            running.push((start(library, "1500"), Some(change), true, inode(library)));
        }
    }
    std::thread::sleep(Duration::from_secs(2));
    for (library, change) in &libraries {
        if let Some(change) = *change {
            disturb::change_back(library, change);
        }
    }
    let programs = running
        .into_iter()
        .map(|(mut program, change, later, inode)| {
            let made = program
                .wait_for("made ", Duration::from_secs(60))
                .parse()
                .expect("a count");
            program.finish(Duration::from_secs(20));
            Program {
                change,
                later,
                inode,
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

/// Whatever happens to the file, a running program keeps its name on its
/// calls, and a program started with a new file is named with that one.
#[test]
#[ignore = "privileged: changes library files under running programs during a capture (root, BPF, SoftHSM)"]
fn privileged_forced_file_change_keeps_the_program_named() {
    let (report, programs) = record_changes();
    for (subject, reason) in pkcs11::gaps(&report) {
        eprintln!("gap {subject}: {reason}");
    }
    let mut wrong = Vec::new();
    for program in &programs {
        let contents = pkcs11::rows_by_content(&report, program.inode);
        let named: Vec<u64> = contents
            .iter()
            .map(|rows| rows.named.values().sum())
            .collect();
        let unnamed: u64 = contents.iter().map(|rows| rows.unnamed).sum();
        let who = format!("{:?} later {}", program.change, program.later);
        eprintln!(
            "{who}: made {} named {named:?} unnamed {unnamed}",
            program.made
        );
        assert!(
            contents
                .iter()
                .flat_map(|rows| rows.named.keys())
                .all(|process| *process == program.process),
            "{who}: calls given to another program"
        );
        let all: u64 = named.iter().sum();
        let right = if program.change == Some(Change::Rewrite) {
            // Hooks in the old bytes end and hooks in the new ones begin.
            // What lies between is said to be missing from this program.
            named.len() == 2
                && !named.contains(&0)
                && all <= program.made
                && (all == program.made || pkcs11::named_in_gaps_of(&report, program.process))
        } else if program.later {
            all > 0 && all <= program.made
        } else {
            all == program.made
        };
        if !right {
            wrong.push(format!("{who}: {named:?} of {}", program.made));
        }
    }
    assert!(wrong.is_empty(), "calls without their program: {wrong:#?}");
}
