//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Counting rules of the BPF programs, read from the objects the product
//! embeds: no count is added without an atomic, a lost record is counted,
//! and no info row outlives its thread. The retirement of the native start
//! and side rows is run by the fixtures in tests/fixtures/task-owner and
//! tests/fixtures/object-journal.

use std::process::Command;

#[test]
fn embedded_objects_keep_the_counting_rules() {
    let directory = tempfile::tempdir().expect("objects to check");
    let mut command = Command::new("python3");
    command
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "scripts/check-bpf-counting-object.py"]);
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
    let output = command.output().expect("run the counting checker");
    let report = String::from_utf8_lossy(&output.stdout);
    println!("{report}");
    assert!(
        output.status.success(),
        "{report}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(report.lines().count(), checked, "one result per object");
}
