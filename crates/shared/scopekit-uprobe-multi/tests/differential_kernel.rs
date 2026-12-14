//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live differential tests (kernel-reaching API): the `oracle_dump`
//! example loads the scratch program and runs the pid-filter probe in a
//! child process, this binary runs the port's copies in-process, and the
//! outcome shapes must be identical. Unprivileged lanes take the Err legs
//! on both sides; privileged lanes take the Ok legs on both sides. The
//! pure probe-target function is compared here too, before any probe is
//! attached, so this binary's own direct calls never overlap its probe.
//!
//! Two binaries, not one: the old and new crates cannot link into the
//! same binary (both export the `#[no_mangle]` probe target), so this
//! binary links only the port and the example links only the old crate.
//! Each side's probe counts only its own process's calls, sequentially.

use scopekit_uprobe_multi as ported;
use std::io;
use std::os::fd::AsRawFd as _;

/// `io::Error` rendered structurally: kind, errno and message text.
fn error_shape(error: &io::Error) -> (io::ErrorKind, Option<i32>, String) {
    (error.kind(), error.raw_os_error(), error.to_string())
}

/// Run the oracle example over `cases` (one stdin line each) and return
/// its stdout lines in order.
fn oracle(cases: &[String]) -> Vec<String> {
    let exe = std::env::current_exe().expect("own test binary path");
    let example = exe
        .parent()
        .and_then(|deps| deps.parent())
        .expect("deps dir")
        .join("examples")
        .join("oracle_dump");
    assert!(
        example.is_file(),
        "oracle example built at {}",
        example.display()
    );
    let mut child = std::process::Command::new(&example)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("spawn the oracle example");
    use std::io::Write as _;
    let mut stdin = child.stdin.take().expect("oracle stdin");
    for case in cases {
        writeln!(stdin, "{case}").expect("write a case");
    }
    drop(stdin);
    let output = child.wait_with_output().expect("oracle output");
    assert!(output.status.success(), "oracle example failed");
    let text = String::from_utf8(output.stdout).expect("oracle speaks UTF-8");
    text.lines().map(str::to_string).collect()
}

#[test]
fn kernel_outcomes_match() {
    // The pure probe-target function first (no probe attached yet).
    let mut cases: Vec<String> = Vec::new();
    let mut ported_lines: Vec<String> = Vec::new();
    for value in [0, 1, 2, 0x5a, 0xdead_beef, u64::MAX] {
        let out = ported::p11scope_multi_pid_filter_probe_target(value);
        assert_eq!(out, value ^ 0x5a, "value={value}");
        cases.push(format!("target {value}"));
        ported_lines.push(format!("{out:?}"));
    }
    // The scratch load, then the pid-filter probe.
    cases.push("scratch".to_string());
    match ported::prog_load_scratch_multi() {
        Ok(fd) => {
            assert!(fd.as_raw_fd() >= 0);
            ported_lines.push(format!(
                "{:?}",
                Ok::<(), (io::ErrorKind, Option<i32>, String)>(())
            ));
        }
        Err(error) => {
            ported_lines.push(format!("{:?}", Err::<(), _>(error_shape(&error))));
        }
    }
    cases.push("probe".to_string());
    match ported::probe_pid_filter_hits() {
        Ok(hits) => {
            eprintln!(
                "PIDFLT_DIFF_PORTED own={} other={}",
                hits.own_threads, hits.other_process
            );
            let pair = (hits.own_threads, hits.other_process);
            ported_lines.push(format!(
                "{:?}",
                Ok::<_, (io::ErrorKind, Option<i32>, String)>(pair)
            ));
        }
        Err(error) => {
            ported_lines.push(format!("{:?}", Err::<(u64, u64), _>(error_shape(&error))));
        }
    }

    let oracle_lines = oracle(&cases);
    assert_eq!(oracle_lines.len(), ported_lines.len(), "one line per case");
    for (index, (old, new)) in oracle_lines.iter().zip(&ported_lines).enumerate() {
        assert_eq!(new, old, "case {}: {}", index, cases[index]);
    }
    eprintln!(
        "kernel differential ran {} cases, all identical",
        cases.len()
    );
}
