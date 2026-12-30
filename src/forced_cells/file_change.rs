//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A library file that changes while programs that have it mapped are
//! recorded: its times, mode or names, a new file under its name, its bytes.
//!
//! The calls made are those the programs count themselves: the trace counter
//! refuses a count whose files changed.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::disturb::{self, Change};
use super::pkcs11;
use crate::discovery::inventory_attach_set::CHANGED_REASON;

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
    let [gate, end, out] = ["go", "end", "report.json"].map(|name| folder.join(name));
    let start = |library: &Path| {
        let arguments: [&std::ffi::OsStr; 6] = [
            library.as_os_str(),
            "until".as_ref(),
            "800".as_ref(),
            "10000".as_ref(),
            gate.as_os_str(),
            end.as_os_str(),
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
            let mut program = start(library);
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
            running.push((start(library), Some(change), true, inode(library)));
        }
    }
    std::thread::sleep(Duration::from_secs(2));
    for (library, change) in &libraries {
        if let Some(change) = *change {
            disturb::change_back(library, change);
        }
    }
    // The next look, or the one after it, hooks the new bytes. How long a look
    // takes depends on how many programs the machine runs.
    for (which, branch, library) in [
        (2, "new", "libsame.so"),
        (2, "new", "libother.so"),
        (1, "new-bytes", "librewrite.so"),
    ] {
        let line = format!("attach {branch} {} ", folder.join(library).display());
        observer.wait_for_line(which, &line, Duration::from_secs(60));
    }
    // Calls through the new hooks.
    std::thread::sleep(Duration::from_secs(2));
    std::fs::write(&end, []).expect("let them end");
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
/// calls, and a program started with a new file is named with that one. Calls are
/// missing only where the file was written over, and the report says so.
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
            // Hooks in the old bytes end before the write, and hooks in the new
            // ones begin when the file is closed. The calls between are missing,
            // and nobody can number them: that they are told is asked below. A look
            // at the file while it was open for writing has a row without calls.
            named.iter().filter(|calls| **calls > 0).count() == 2 && all <= program.made
        } else if program.later {
            all > 0 && all <= program.made
        } else {
            all == program.made
        };
        if !right {
            let gaps = pkcs11::named_in_gaps_of(&report, program.process);
            wrong.push(format!(
                "{who}: {named:?}, {gaps} in gaps, of {}",
                program.made
            ));
        }
    }
    assert!(wrong.is_empty(), "calls without their program: {wrong:#?}");
    assert_eq!(
        pkcs11::repeats_of(&report, CHANGED_REASON),
        1,
        "the rewritten file is told, and no other"
    );
}

/// The capture is stopped right after a library file got another mode, so its
/// last readings find a file they first have to read again. One program is in
/// a row since long and still runs; the other one started a moment ago and has
/// ended.
#[test]
#[ignore = "privileged: a stop right after a library file's mode changed (root, BPF, SoftHSM)"]
fn privileged_forced_stop_after_a_file_change_counts_every_call() {
    let folder = tempfile::tempdir().expect("tempdir");
    let folder = folder.path().canonicalize().expect("the folder's own path");
    let config = pkcs11::softhsm_config(&folder);
    let client = pkcs11::client(&folder);
    let [gate, stay, go_on] = ["go", "stay", "end"].map(|name| folder.join(name));
    let out = folder.join("report.json");
    let libraries = ["liblong.so", "libshort.so"].map(|name| pkcs11::softhsm_copy(&folder, name));
    let start = |library: &Path, calls: &str, gate: &Path, stay: &Path| {
        let arguments: [&std::ffi::OsStr; 7] = [
            library.as_os_str(),
            "ending".as_ref(),
            calls.as_ref(),
            "10000".as_ref(),
            gate.as_os_str(),
            "500".as_ref(),
            stay.as_os_str(),
        ];
        pkcs11::call(&client, &config, &arguments)
    };
    let made = |program: &mut pkcs11::Lines| -> u64 {
        let said = program.wait_for("made ", Duration::from_secs(60));
        said.parse().expect("a count")
    };
    let mut long = start(&libraries[0], "400", &gate, &stay);
    // It keeps the second library hooked until its other program starts.
    let mut holder = start(&libraries[1], "0", &stay, &stay);
    long.wait_for("ready ", Duration::from_secs(20));
    holder.wait_for("ready ", Duration::from_secs(20));
    let mut observer = pkcs11::observe(&[
        "inventory".as_ref(),
        "--system".as_ref(),
        "--duration".as_ref(),
        pkcs11::CAPTURE_LIMIT.as_ref(),
        "-v".as_ref(),
        "-o".as_ref(),
        out.as_os_str(),
    ]);
    observer.wait_for("pass 0:", Duration::from_secs(90));
    std::fs::write(&gate, []).expect("open the gate");
    std::fs::write(&go_on, []).expect("nothing to wait for");
    let long_made = made(&mut long);
    let mut short = start(&libraries[1], "1", &go_on, &go_on);
    let short_made = made(&mut short);
    short.finish(Duration::from_secs(20));
    for library in &libraries {
        disturb::change(library, Change::Chmod);
    }
    observer.stop(Duration::from_secs(90));
    let report = pkcs11::report(&out);
    for (subject, reason) in pkcs11::gaps(&report) {
        eprintln!("gap {subject}: {reason}");
    }
    let rows = pkcs11::rows(&report, inode(&libraries[0]));
    let gaps = pkcs11::named_in_gaps_of(&report, long.pid());
    eprintln!("long: made {long_made} named {:?} gaps {gaps}", rows.named);
    let named = rows.named.get(&long.pid()).copied();
    assert_eq!((named, gaps), (Some(long_made), 0), "the running program");
    let rows = pkcs11::rows(&report, inode(&libraries[1]));
    let gaps = pkcs11::named_in_gaps_of(&report, short.pid());
    let all = rows.all();
    eprintln!(
        "short: made {short_made} named {:?} unnamed {} gaps {gaps}",
        rows.named, rows.unnamed
    );
    std::fs::write(&stay, []).expect("let them end");
    // Its library was hooked when it started, so the two calls it makes before
    // it begins to count, C_GetFunctionList and C_Initialize, are told as well.
    assert_eq!(all + gaps, short_made + 2, "the program that has ended");
}

/// The BPF links that the process `pid` holds.
fn links_of(pid: u32) -> std::collections::BTreeSet<String> {
    let folder = std::fs::read_dir(format!("/proc/{pid}/fdinfo")).expect("open files");
    folder
        .filter_map(|file| std::fs::read_to_string(file.ok()?.path()).ok())
        .filter_map(|text| {
            let mut lines = text.lines();
            lines
                .find(|line| line.starts_with("link_id:"))
                .map(str::to_owned)
        })
        .collect()
}

/// A program has a library and calls nothing, and nothing else happens in the
/// scope of the trace. Its loop still finds the rewritten file and takes the
/// hooks off.
#[test]
#[ignore = "privileged: a library rewritten during an idle trace (root, BPF, SoftHSM)"]
fn privileged_forced_rewrite_in_an_idle_trace_takes_the_hooks_off() {
    let folder = tempfile::tempdir().expect("tempdir");
    let folder = folder.path().canonicalize().expect("the folder's own path");
    let config = pkcs11::softhsm_config(&folder);
    let client = pkcs11::client(&folder);
    let library = pkcs11::softhsm_copy(&folder, "libidle.so");
    let gate = folder.join("go");
    let mut program = pkcs11::call(
        &client,
        &config,
        &[
            library.as_os_str(),
            "info".as_ref(),
            "1".as_ref(),
            "10000".as_ref(),
            gate.as_os_str(),
        ],
    );
    program.wait_for("ready ", Duration::from_secs(20));
    let scope = program.pid().to_string();
    let mut observer = pkcs11::observe(&["trace".as_ref(), "--pid".as_ref(), scope.as_ref()]);
    observer.wait_for("capturing:", Duration::from_secs(90));
    std::thread::sleep(Duration::from_secs(3));
    let hooks = links_of(observer.pid());
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(links_of(observer.pid()), hooks, "the trace is not idle");
    assert!(!hooks.is_empty());

    disturb::change(&library, Change::Rewrite);
    let changed = std::time::Instant::now();
    while links_of(observer.pid()).is_superset(&hooks) {
        assert!(
            changed.elapsed() < Duration::from_secs(10),
            "old hooks stay"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    eprintln!("old hooks are off after {:?}", changed.elapsed());
    std::fs::write(&gate, []).expect("open the gate");
    program.finish(Duration::from_secs(20));
    observer.stop(Duration::from_secs(90));
}
