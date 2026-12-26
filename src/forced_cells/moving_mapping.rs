//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! A program that keeps moving a mapping of its library while it starts.

use std::ffi::OsStr;
use std::time::Duration;

use super::{disturb, pkcs11, truth};

/// The longest a library may stay unhooked after its program's maps hold
/// still: the next rescan and its attach. A debug build of p11scope on a
/// busy machine takes some 3 s; with no rescan the library is never hooked.
const HOOK_AFTER_NS: u64 = 8_000_000_000;

/// For 3 s the program moves a mapping of its library, so that every scan of
/// it is refused, and it calls every 10 ms throughout. The library must be
/// hooked soon after the maps hold still, every call from then on counted,
/// and the time before named in the report.
#[test]
#[ignore = "privileged: a mapping that moves while its program is scanned (root, BPF, SoftHSM, trace probes)"]
fn privileged_forced_moving_mapping_is_hooked_soon_after_it_stops() {
    disturb::until_forced(move_and_judge);
}

fn move_and_judge() -> Result<(), disturb::NotForced> {
    let folder = tempfile::tempdir().expect("tempdir");
    let folder = folder.path().canonicalize().expect("the folder's own path");
    let library = pkcs11::softhsm_copy(&folder, "libmoving.so");
    let config = pkcs11::softhsm_config(&folder);
    let client = pkcs11::client(&folder);
    let out = folder.join("report.json");
    let counter = truth::Counter::start(&[&library]);
    let mut observer = pkcs11::observe(&[
        "profile".as_ref(),
        "--system".as_ref(),
        "--mode".as_ref(),
        "metrics".as_ref(),
        "--counter-mode".as_ref(),
        "counts".as_ref(),
        "--duration".as_ref(),
        pkcs11::CAPTURE_LIMIT.as_ref(),
        "-v".as_ref(),
        "-o".as_ref(),
        out.as_os_str(),
    ]);
    observer.wait_for("capturing:", Duration::from_secs(60));
    let arguments: [&OsStr; 6] = [
        library.as_os_str(),
        "info".as_ref(),
        "1200".as_ref(),
        "10000".as_ref(),
        "-".as_ref(),
        "3000".as_ref(),
    ];
    let mut program = pkcs11::call(&client, &config, &arguments);
    let still_from: u64 = program
        .wait_for("moved-until ", Duration::from_secs(30))
        .parse()
        .expect("the time the maps held still");
    program.finish(Duration::from_secs(60));
    observer.stop(Duration::from_secs(60));
    let made: Vec<u64> = counter
        .stop(&folder)
        .into_iter()
        .filter(|call| call.pid == program.pid() && call.file == library)
        .map(|call| call.ns)
        .collect();
    assert!(made.len() > 1200, "the truth has {} calls", made.len());
    if !observer.saw("mapping changed during acquisition") {
        return Err(disturb::NotForced("no scan met the moving mapping"));
    }
    let report = pkcs11::report(&out);
    let hooked = pkcs11::hooked(&report, &library).unwrap_or_else(|| {
        panic!(
            "never hooked: {} calls made, none of them named",
            made.len()
        )
    });
    let since = |ns: u64| made.iter().filter(|made| **made >= ns).count() as u64;
    eprintln!(
        "made {} counted {} hooked {:.2} s after the maps held still",
        made.len(),
        hooked.counted,
        (hooked.attached_ns as f64 - still_from as f64) / 1e9
    );
    assert!(
        hooked.attached_ns <= still_from + HOOK_AFTER_NS,
        "hooked {} ns after the maps held still",
        hooked.attached_ns - still_from
    );
    assert!(
        since(hooked.attached_ns) <= hooked.counted && hooked.counted <= since(hooked.began_ns),
        "counted {} of {} calls made since the probes were set ({} since the first one began)",
        hooked.counted,
        since(hooked.attached_ns),
        since(hooked.began_ns)
    );
    // Every call that is not counted lies in a time the report names.
    for missed in &made[..made.len() - hooked.counted as usize] {
        assert!(
            hooked
                .unobserved
                .iter()
                .any(|(from, to)| from <= missed && missed <= to),
            "the call at {missed} is neither counted nor in a named time: {:?}",
            hooked.unobserved
        );
    }
    assert_eq!(report["evidence"]["completeness"], "PARTIAL");
    Ok(())
}
