//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Rules of the BPF programs, read from the objects the product embeds: no
//! count is added without an atomic, a lost record is counted in its own cell,
//! no info row outlives its thread, a return retires its START, and an info
//! entry reads only the arguments its kind names; and the structure of the
//! discovery record paths. The retirement of the native start and side rows is
//! run by the fixtures in tests/fixtures/task-owner and
//! tests/fixtures/object-journal.

use std::process::Command;

#[test]
fn embedded_objects_keep_the_counting_rules() {
    check_embedded_objects("scripts/check-bpf-counting-object.py");
}

#[test]
fn embedded_objects_keep_the_probe_rules() {
    check_embedded_objects("scripts/check-bpf-probe-object.py");
}

/// Run `checker` on every object this build embeds.
fn check_embedded_objects(checker: &str) {
    let directory = tempfile::tempdir().expect("objects to check");
    let mut command = Command::new("python3");
    command
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", checker]);
    let mut checked = 0;
    for (name, bytes) in [
        ("detailed", p11scope::EBPF_OBJECT),
        ("inventory", p11scope::EBPF_INVENTORY_OBJECT),
        ("inventory-callers", p11scope::EBPF_INVENTORY_CALLERS_OBJECT),
        // Empty in a build that leaves the object out.
        ("journal", p11scope::EBPF_JOURNAL_OBJECT),
        ("counter-counts", p11scope::EBPF_COUNTER_COUNTS_OBJECT),
        (
            "counter-timestamps",
            p11scope::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        ),
        ("counter-latency", p11scope::EBPF_COUNTER_LATENCY_OBJECT),
    ] {
        if !bytes.is_empty() {
            let path = directory.path().join(name);
            std::fs::write(&path, bytes).expect("write the embedded object");
            command.arg(path);
            checked += 1;
        }
    }
    assert!(checked >= 3, "the unconditional objects are embedded");
    let output = command.output().expect("run the object checker");
    let report = String::from_utf8_lossy(&output.stdout);
    println!("{report}");
    assert!(
        output.status.success(),
        "{report}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(report.lines().count(), checked, "one result per object");
}

/// The discovery record is zeroed over its whole length before anything is
/// written into it, so no stale kernel bytes reach the ring; the pause writer
/// keeps its order; the table writes stay in bounds.
#[test]
fn detailed_object_keeps_the_discovery_record_structure() {
    let directory = tempfile::tempdir().expect("object to check");
    let path = directory.path().join("detailed");
    std::fs::write(&path, p11scope::EBPF_OBJECT).expect("write the embedded object");
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-I",
            "scripts/check-live-discovery-object.py",
            "--structure",
        ])
        .arg(&path)
        .output()
        .expect("run the live discovery checker");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
