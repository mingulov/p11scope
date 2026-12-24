//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The kernel skips the hook on a program change while a program signs.

use std::ffi::OsStr;
use std::process::ExitStatus;
use std::time::Duration;

use super::{disturb, pkcs11, truth};
use crate::inventory_present::reload_disclosure_privileged_tests::manifest_for;

/// Bursts of program starts tried until the kernel skips the hook.
const BURSTS: u32 = 3;
const BURST_MS: u32 = 2_500;

/// What one recording with skipped hooks gave.
struct Recording {
    status: ExitStatus,
    /// The observer said why it gave up its last publication.
    gave_up: bool,
    report: serde_json::Value,
    inode: u64,
    signer: u32,
    /// Calls from outside into the library, and when.
    made: Vec<u64>,
    gate_ns: u64,
    skipped_by: u64,
}

/// What the observer says when it gives up the last publication at its end.
const GAVE_UP: &str = "joint finish settle bound reached";

/// A program signs while bursts of program starts make the kernel skip the
/// hook on a program change; the capture is stopped after the program ends.
fn record_skips() -> Recording {
    let folder = tempfile::tempdir().expect("tempdir");
    let folder = folder.path().canonicalize().expect("the folder's own path");
    let library = pkcs11::sign_provider(&folder);
    let inode = std::os::unix::fs::MetadataExt::ino(&library.metadata().expect("stat"));
    let manifest = folder.join("manifest.json");
    manifest_for(&library, &manifest).expect("the manifest");
    let client = pkcs11::client(&folder);
    let starts = disturb::ProgramStarts::compile(&folder);
    let (gate, out) = (folder.join("go"), folder.join("report.json"));
    let counter = truth::Counter::start(&[&library]);
    let mut observer = pkcs11::observe(&[
        "inventory".as_ref(),
        "--system".as_ref(),
        "--manifest".as_ref(),
        manifest.as_os_str(),
        "--key-operations".as_ref(),
        "--duration".as_ref(),
        pkcs11::CAPTURE_LIMIT.as_ref(),
        "-o".as_ref(),
        out.as_os_str(),
    ]);
    observer.wait_for("semantic lane ready", Duration::from_secs(90));
    let arguments: [&OsStr; 5] = [
        library.as_os_str(),
        "sign".as_ref(),
        "17000".as_ref(),
        "1000".as_ref(),
        gate.as_os_str(),
    ];
    let mut signer = pkcs11::call(&client, &folder, &arguments);
    signer.wait_for("ready ", Duration::from_secs(20));
    // Time for a pass to find the signer's library and to attach to it.
    std::thread::sleep(Duration::from_secs(4));
    let gate_ns = crate::attach::monotonic_ns().expect("a clock");
    std::fs::write(&gate, []).expect("open the gate");
    std::thread::sleep(Duration::from_secs(3));
    // The hook on a program change: before Linux 7.3 the exec one.
    let hook = ["p11_image_exec_", "p11_image_mmap_"]
        .into_iter()
        .find(|name| disturb::hook_skips(name).is_some())
        .expect("the capture loads a hook on a program change");
    let before = disturb::hook_skips(hook);
    let mut skipped_by = None;
    for _ in 0..BURSTS {
        starts.burst(BURST_MS);
        if disturb::hook_skips(hook) > before {
            skipped_by = crate::attach::monotonic_ns();
            break;
        }
    }
    signer.finish(Duration::from_secs(60));
    // The passes after its end settle what it called.
    std::thread::sleep(Duration::from_secs(3));
    observer.interrupt();
    let status = observer.wait(Duration::from_secs(90));
    let made = counter
        .stop(&folder)
        .into_iter()
        .filter(|call| call.pid == signer.pid() && call.file == library)
        .map(|call| call.ns)
        .collect();
    let Some(skipped_by) = skipped_by else {
        disturb::not_run("the kernel ran the program-change hook at every start");
    };
    Recording {
        status,
        gave_up: observer.saw(GAVE_UP),
        report: pkcs11::report(&out),
        inode,
        signer: signer.pid(),
        made,
        gate_ns,
        skipped_by,
    }
}

/// A skipped hook does not end the recording: mechanisms are still told after
/// it, only to the signing program, and every call stands in a row or a named
/// gap. Whether the capture then stops cleanly is the next test's question.
#[test]
#[ignore = "privileged: forces skipped hooks with real-time program starts (root, BPF, trace probes)"]
fn privileged_forced_skipped_program_change_hook_does_not_end_the_recording() {
    let Recording {
        status,
        gave_up,
        report,
        inode,
        signer,
        made,
        gate_ns,
        skipped_by,
    } = record_skips();
    assert!(status.success() || gave_up, "the capture failed: {status}");
    let told = pkcs11::mechanism_use(&report, inode);
    let last_told = told.iter().map(|(_, last)| *last).max().unwrap_or(0);
    let last_made = *made.last().expect("the signer called");
    eprintln!(
        "made {} last mechanism told {:.2} s after the skip, last call {:.2} s after, {status}",
        made.len(),
        (last_told as f64 - skipped_by as f64) / 1e9,
        (last_made as f64 - skipped_by as f64) / 1e9
    );
    assert!(
        last_made > skipped_by + 4_000_000_000,
        "the program stopped signing too soon after the skip to judge"
    );
    assert!(
        last_told > skipped_by + 1_000_000_000,
        "the recording ended at the skipped hook: {told:?}"
    );
    assert!(
        told.iter().all(|(process, _)| *process == signer),
        "mechanisms told for another program: {told:?}"
    );
    // What it called before the gate may have preceded the probes.
    let after_gate = made.iter().filter(|made| **made >= gate_ns).count() as u64;
    let rows = pkcs11::rows(&report, inode);
    let named = pkcs11::named_in_gaps(&report, &[signer]);
    let accounted = rows.all() + named;
    eprintln!(
        "made {} of them {after_gate} after the gate: rows {} gaps {named}",
        made.len(),
        rows.all()
    );
    assert!(
        after_gate <= accounted && accounted <= made.len() as u64,
        "{after_gate} to {} calls made, rows {:?} unnamed {} gaps {named}",
        made.len(),
        rows.named,
        rows.unnamed
    );
    assert!(
        rows.named.keys().all(|process| *process == signer),
        "calls given to another program: {:?}",
        rows.named
    );
}

/// Open: a stop within seconds of many skipped hooks can give up the last
/// publication after 13 s without progress and end with status 1. Not every
/// time, so it is not run with the others.
#[test]
#[ignore = "privileged: red at times until a capture stops cleanly after many skipped hooks (root, BPF, trace probes)"]
fn privileged_forced_skipped_program_change_hook_leaves_a_clean_stop() {
    let recording = record_skips();
    assert!(
        recording.status.success(),
        "the capture did not stop cleanly after skipped hooks: {}, gave up its last publication: {}",
        recording.status,
        recording.gave_up
    );
}
