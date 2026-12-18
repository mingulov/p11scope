//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scratch-only oracle for `read_process_table_layout` (see
//! `oracle/README.md`). Prints `ORACLE|layout|...` lines; never
//! committed to product source. Live processes always exec valid
//! binaries, so only the Ok arms are reachable here; the refusal arms
//! are pinned by the port's exhaustive decision-table unit tests (the
//! in-tree arms have no live callers beyond this shape either).

use super::Engine;
use crate::discovery::scan::CaptureWorkBudget;
use crate::oracle_fixture as fx;
use crate::process::{ProcessView, ProcessViewId};

fn emit(case: &str, pid: u32) {
    let view = ProcessView::open(ProcessViewId(1), pid).expect("a live view");
    let mut budget = CaptureWorkBudget::default();
    let outcome = match Engine::read_process_table_layout(&view, &mut budget) {
        Ok(layout) => format!("OK|{layout:?}"),
        Err(refusal) => format!("ERR|{refusal:?}"),
    };
    let exe = std::fs::read(format!("/proc/{pid}/exe")).unwrap_or_default();
    let header = &exe[..exe.len().min(20)];
    // No pid in the output: pids differ between capture runs and would
    // break the determinism check (the launch suite keeps the same
    // empty-params shape).
    println!("ORACLE|layout|{case}||{}|{outcome}", fx::hex(header));
}

#[test]
fn oracle_elf_layout_cases() {
    // This test binary: a conventional 64-bit executable.
    emit("self-exe", std::process::id());
    // Spawned sleepers with controlled executables.
    let dir = fx::unique_dir("oracle-layout-gcc");
    let sleeper64 = fx::gcc(
        &dir,
        "sleeper64",
        "#include <unistd.h>\nint main(void){for(;;)pause();return 0;}\n",
        &["-m64"],
    );
    let sleeper32 = fx::gcc(
        &dir,
        "sleeper32",
        "#include <unistd.h>\nint main(void){for(;;)pause();return 0;}\n",
        &["-m32"],
    );
    let mut child64 = std::process::Command::new(&sleeper64)
        .spawn()
        .expect("spawn sleeper64");
    let mut child32 = std::process::Command::new(&sleeper32)
        .spawn()
        .expect("spawn sleeper32");
    emit("sleeper64", child64.id());
    emit("sleeper32", child32.id());
    child64.kill().ok();
    child32.kill().ok();
    child64.wait().ok();
    child32.wait().ok();
    let _ = std::fs::remove_dir_all(&dir);
}
