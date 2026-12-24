//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A burst of calls right before the end of a program, as when Firefox
//! closes. The kernel counts them; they reach the program's row only if
//! p11scope still reads and places them after the program has gone.

use std::time::Duration;

use super::{pkcs11, truth};

/// Calls made without a pause right before the program ends.
const BURST: u64 = 2_000;

#[test]
#[ignore = "privileged: calls in a burst right before a program ends (root, BPF, SoftHSM, trace probes)"]
fn privileged_forced_burst_at_the_end_is_counted_in_the_programs_row() {
    let folder = tempfile::tempdir().expect("tempdir");
    let folder = folder.path().canonicalize().expect("the folder's own path");
    let library = pkcs11::softhsm_copy(&folder, "libending.so");
    let inode = std::os::unix::fs::MetadataExt::ino(&library.metadata().expect("stat"));
    let config = pkcs11::softhsm_config(&folder);
    let client = pkcs11::client(&folder);
    let (gate, out) = (folder.join("go"), folder.join("report.json"));
    let burst = BURST.to_string();
    let counter = truth::Counter::start(&[&library]);
    let mut program = pkcs11::call(
        &client,
        &config,
        &[
            library.as_os_str(),
            "ending".as_ref(),
            "300".as_ref(),
            "10000".as_ref(),
            gate.as_os_str(),
            burst.as_ref(),
        ],
    );
    program.wait_for("ready ", Duration::from_secs(20));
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
    let gate_ns = crate::attach::monotonic_ns().expect("a clock");
    std::fs::write(&gate, []).expect("open the gate");
    let said: u64 = program
        .wait_for("made ", Duration::from_secs(60))
        .parse()
        .expect("a count");
    program.finish(Duration::from_secs(20));
    // The capture goes on past the program's end and its passes settle what
    // the program called.
    std::thread::sleep(Duration::from_secs(3));
    observer.stop(Duration::from_secs(90));
    // What it called before the gate preceded the capture.
    let made = counter
        .stop(&folder)
        .into_iter()
        .filter(|call| call.pid == program.pid() && call.file == library && call.ns >= gate_ns)
        .count() as u64;
    assert_eq!(made, said, "the program and the trace probes differ");
    let report = pkcs11::report(&out);
    let rows = pkcs11::rows(&report, inode);
    let named = pkcs11::named_in_gaps(&report, &[program.pid()]);
    eprintln!(
        "made {made} rows {:?} unnamed {} gaps {named}",
        rows.named, rows.unnamed
    );
    assert_eq!(
        rows.all() + named,
        made,
        "a call is neither in a row nor in a gap"
    );
    assert!(
        rows.named.keys().all(|process| *process == program.pid()),
        "calls given to another program: {:?}",
        rows.named
    );
    assert!(
        rows.named.values().sum::<u64>() >= BURST,
        "the calls right before the end are not in the program's row: {:?}, gaps {named}",
        rows.named
    );
}
