//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The kernel skips the hook on a program change while a program signs.

use std::ffi::OsStr;
use std::time::Duration;

use super::{disturb, pkcs11, truth};
use crate::inventory_present::reload_disclosure_privileged_tests::manifest_for;

/// Bursts of program starts tried until the kernel skips the hook.
const BURSTS: u32 = 3;
const BURST_MS: u32 = 2_500;

/// Both sides stamp a call in the same probe hit, some microseconds apart.
const STAMPS_APART_NS: u64 = 200_000;

/// What one recording with skipped hooks gave.
struct Recording {
    /// All the observer said: a failed cell is judged from its log.
    said: String,
    report: serde_json::Value,
    inode: u64,
    signer: u32,
    /// Calls from outside into the library, and when.
    made: Vec<u64>,
    gate_ns: u64,
    /// When the hook was skipped, if it was.
    skipped_by: Option<u64>,
    _kept: pkcs11::KeptWhenRed,
}

/// A program signs while bursts of program starts make the kernel skip the
/// hook on a program change; the capture is stopped after the program ends.
/// `judge` gets every try: a call lost without the fault is lost as well.
/// Returns the forced one and when the hook was skipped.
fn record_skips(judge: impl Fn(&Recording)) -> (Recording, u64) {
    disturb::needs_a_kernel_that_interrupts_itself();
    disturb::until_forced(|| {
        let recording = record_once();
        if let Some((counted, first_ns)) =
            pkcs11::counted_for_no_process(&recording.report, recording.inode)
        {
            // On a slow machine the signer ends before the first pass over
            // all programs: its calls are counted, but no process has them.
            let made = (recording.made.iter())
                .filter(|at| **at + STAMPS_APART_NS > first_ns)
                .count();
            assert_eq!(
                counted, made as u64,
                "calls are lost since the first counted one"
            );
            return Err(disturb::NotForced(
                "the signer ended before the capture looked at it, all its calls are counted",
            ));
        }
        judge(&recording);
        match recording.skipped_by {
            Some(at) => Ok((recording, at)),
            None => Err(disturb::NotForced(
                "the kernel ran the program-change hook at every start",
            )),
        }
    })
}

fn record_once() -> Recording {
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
    // Time for a pass to find the signer's library. The counting probes come
    // only seconds later, so the first calls are made before them.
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
    let stop = std::time::Instant::now();
    observer.interrupt();
    let status = observer.wait(Duration::from_secs(90));
    eprintln!("stop took {:.1} s", stop.elapsed().as_secs_f64());
    let mut made: Vec<u64> = counter
        .stop(&folder)
        .into_iter()
        .filter(|call| call.pid == signer.pid() && call.file == library)
        .map(|call| call.ns)
        .collect();
    made.sort_unstable();
    let said = observer.said();
    let kept = pkcs11::KeptWhenRed::new(&folder, &said);
    assert!(
        status.success(),
        "the capture did not stop cleanly, skipped hook at {skipped_by:?}: {status}; it said:\n{said}"
    );
    let report = pkcs11::report(&out);
    let stop_line = said.lines().find(|line| line.contains("semantic calls: "));
    eprintln!("{}", stop_line.unwrap_or("no stop line"));
    if let (Some(first), Some(last)) = (made.first(), made.last()) {
        pkcs11::print_times(
            &report,
            inode,
            *first,
            &[("gate", gate_ns), ("last call", *last)],
        );
    }
    Recording {
        said,
        report,
        inode,
        signer: signer.pid(),
        made,
        gate_ns,
        skipped_by,
        _kept: kept,
    }
}

/// The plain count: every call is in a row or in a gap, or it was made before
/// the counting probes were set and the row names that time.
fn every_call_is_counted_or_named(
    report: &serde_json::Value,
    inode: u64,
    signer: u32,
    made: &[u64],
    gate_ns: u64,
) -> pkcs11::Rows {
    let rows = pkcs11::rows(report, inode);
    let named = pkcs11::named_in_gaps(report, &[signer]);
    let counting = pkcs11::counting(report, inode);
    let told = rows.all() + named;
    eprintln!(
        "made {}: rows {} gaps {named}, {counting:?}, {} before the first counted call, {} \
         before the gate",
        made.len(),
        rows.all(),
        made.iter().filter(|at| **at < counting.since_ns).count(),
        made.iter().filter(|at| **at < gate_ns).count(),
    );
    let early = (made.len() as u64)
        .checked_sub(told)
        .expect("no more calls told than made") as usize;
    if let Some(last_early) = early.checked_sub(1).map(|last| made[last]) {
        assert!(
            last_early < counting.since_ns + STAMPS_APART_NS,
            "{early} calls are missing, but fewer were made before the first counted one: \
             {counting:?}"
        );
        // No other program maps this library, so its probes are set because
        // a scan saw it in the signer: the row knows that calls are missing.
        assert!(
            counting
                .uncounted_before_ns
                .is_some_and(|before| last_early < before),
            "{early} calls before the first counted one are missing and not named as such: \
             {counting:?}"
        );
        assert!(
            counting.maybe_uncounted_before_ns.is_none(),
            "the row is not sure of calls that are missing: {counting:?}"
        );
    }
    assert!(
        made[early] + STAMPS_APART_NS > counting.since_ns,
        "calls before the first counted one are told as counted: {counting:?}"
    );
    rows
}

/// A skipped hook does not end the recording: mechanisms are still told after
/// it, only to the signing program, and every call stands in a row, in a named
/// gap, or in the time the row names as not counted. Whether the capture then
/// stops cleanly is the next test's question.
#[test]
#[ignore = "privileged: forces skipped hooks with real-time program starts (root, BPF, trace probes)"]
fn privileged_forced_skipped_program_change_hook_does_not_end_the_recording() {
    let (recording, skipped_by) = record_skips(|recording| {
        let (report, inode, signer) = (&recording.report, recording.inode, recording.signer);
        let (made, gate_ns) = (&recording.made, recording.gate_ns);
        let rows = every_call_is_counted_or_named(report, inode, signer, made, gate_ns);
        assert!(
            rows.named.keys().all(|process| *process == signer),
            "calls given to another program: {:?}",
            rows.named
        );
    });
    let (signer, made) = (recording.signer, &recording.made);
    let told = pkcs11::mechanism_use(&recording.report, recording.inode);
    let last_told = told.iter().map(|(_, last)| *last).max().unwrap_or(0);
    let last_made = *made.last().expect("the signer called");
    eprintln!(
        "made {} last mechanism told {:.2} s after the skip, last call {:.2} s after",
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
}

/// A stop within seconds of many skipped hooks still ends with a report and
/// status 0; what could not be settled by then is named in the report.
#[test]
#[ignore = "privileged: a stop after many skipped hooks ends with a report and status 0 (root, BPF, trace probes)"]
fn privileged_forced_skipped_program_change_hook_leaves_a_clean_stop() {
    record_skips(every_collected_call_is_told_once);
}

fn every_collected_call_is_told_once(recording: &Recording) {
    let report = &recording.report;
    let (inode, signer, made) = (recording.inode, recording.signer, &recording.made);
    every_call_is_counted_or_named(report, inode, signer, made, recording.gate_ns);
    // Key operations: the manifest names the library, so its hooks are set
    // before the program starts, and every call is collected.
    pkcs11::print_waits(report);
    pkcs11::print_refused_inputs(report);
    pkcs11::check_end(report);
    let (rows, named) = pkcs11::key_operation_calls(report, inode, signer);
    let stop = pkcs11::stop_line(&recording.said);
    let made = made.len() as u64;
    eprintln!(
        "made {made} collected {}: rows {rows} named {named} no key operation {}",
        stop.collected, stop.no_key_operation
    );
    assert_eq!(
        stop.collected, made,
        "calls no hook saw: {}",
        recording.said
    );
    assert_eq!(
        rows + named + stop.no_key_operation,
        made,
        "calls are lost without a word: {}",
        recording.said
    );
    assert!(
        !recording.said.contains("fault in the count"),
        "calls are told twice: {}",
        recording.said
    );
}
