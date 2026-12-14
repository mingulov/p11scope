//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live differential tests (pure API): the `oracle_dump` example runs the
//! old crate over a case batch in a child process, this binary runs the
//! port over the same batch in-process, and every outcome line must be
//! identical. A fix to the old code that changes any covered behaviour
//! turns these tests red until the port follows.
//!
//! Two binaries, not one: the old and new crates cannot link into the
//! same binary (both export the `#[no_mangle]` probe target), so this
//! binary links only the port and the example links only the old crate.
//! This binary never attaches a probe, so it cannot disturb anything;
//! the attaching comparisons live in `differential_kernel`.

use scopekit_uprobe_multi as ported;
use std::io;

/// `io::Error` rendered structurally: kind, errno and message text.
fn error_shape(error: &io::Error) -> (io::ErrorKind, Option<i32>, String) {
    (error.kind(), error.raw_os_error(), error.to_string())
}

/// A boxed `Error::source` rendered structurally: `io::Error`'s `Debug`
/// carries code, kind and message, and `Display` carries the message.
fn dyn_shape(error: &(dyn std::error::Error + 'static)) -> String {
    format!("{error:?} | {error}")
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

fn os_error(errno: i32) -> io::Error {
    io::Error::from_raw_os_error(errno)
}

/// `io::Error` is not `Clone`; OS errors round-trip exactly, anything
/// else keeps kind and text (the same rule as the ported `split_error`).
fn os_error_clone(error: &io::Error) -> io::Error {
    match error.raw_os_error() {
        Some(errno) => io::Error::from_raw_os_error(errno),
        None => io::Error::new(error.kind(), error.to_string()),
    }
}

#[test]
fn api_outcomes_match() {
    use std::error::Error as _;
    let mut cases: Vec<String> = Vec::new();
    let mut ported_lines: Vec<String> = Vec::new();
    let mut push = |case: String, line: String| {
        cases.push(case);
        ported_lines.push(line);
    };

    push(
        "consts".to_string(),
        format!(
            "{:?}",
            (
                ported::BPF_LINK_CREATE,
                ported::BPF_PROG_LOAD,
                ported::BPF_PROG_TYPE_KPROBE,
                ported::BPF_TRACE_UPROBE_MULTI,
                ported::BPF_F_UPROBE_MULTI_RETURN,
            )
        ),
    );
    for is_return in [false, true] {
        push(
            format!("flags {}", u8::from(is_return)),
            format!("{:?}", ported::multi_link_flags(is_return)),
        );
    }
    for errno in [
        0,
        1,
        -1,
        libc::EINVAL,
        libc::EPERM,
        libc::EACCES,
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        524,
        i32::MAX,
        i32::MIN,
    ] {
        push(
            format!("unsupported {errno}"),
            format!("{:?}", ported::is_unsupported_kernel_errno(errno)),
        );
    }
    let errspecs: Vec<(String, io::Error)> =
        [libc::EPERM, libc::EINVAL, libc::EMFILE, libc::ENOTSUP]
            .into_iter()
            .map(|errno| (format!("E{errno}"), os_error(errno)))
            .chain([
                (
                    "CInvalidInput:boom".to_string(),
                    io::Error::new(io::ErrorKind::InvalidInput, "boom"),
                ),
                ("COther:custom".to_string(), io::Error::other("custom")),
            ])
            .collect();
    for (spec, error) in &errspecs {
        for variant in ["U", "E"] {
            let halt = match variant {
                "U" => ported::GroupHalt::Unsupported(os_error_clone(error)),
                _ => ported::GroupHalt::Exhausted(os_error_clone(error)),
            };
            push(
                format!("ghalt {variant} {spec}"),
                format!("{:?}", (halt.to_string(), halt.source().map(dyn_shape))),
            );
        }
        for leaves in [0, 1, 2, 50] {
            let halted = ported::BisectHalt {
                halt: ported::GroupHalt::Exhausted(os_error_clone(error)),
                closed_leaves: leaves,
            };
            push(
                format!("bhalt E {spec} {leaves}"),
                format!("{:?}", halted.to_string()),
            );
        }
    }
    for side in ["up", "ret"] {
        for shape in ["empty", "mismatch", "ok"] {
            let path = c"/probe-target";
            let outcome = match (side, shape) {
                ("up", "empty") => ported::link_create_uprobe_multi(-1, path, &[], &[], 0),
                ("ret", "empty") => ported::link_create_uretprobe_multi(-1, path, &[], &[], 0),
                ("up", "mismatch") => ported::link_create_uprobe_multi(-1, path, &[1, 2], &[7], 0),
                ("ret", "mismatch") => {
                    ported::link_create_uretprobe_multi(-1, path, &[1, 2], &[7], 0)
                }
                ("up", "ok") => ported::link_create_uprobe_multi(-1, path, &[1], &[7], 0),
                (_, _) => ported::link_create_uretprobe_multi(-1, path, &[1], &[7], 0),
            };
            // Local validation (empty, mismatch) never reaches the
            // kernel: InvalidInput with no errno, pinned here.
            if shape != "ok" {
                let error = outcome.as_ref().unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{side} {shape}");
                assert!(error.raw_os_error().is_none(), "{side} {shape}");
            }
            push(
                format!("linkval {side} {shape}"),
                format!(
                    "{:?}",
                    outcome.map(|_| ()).map_err(|error| error_shape(&error))
                ),
            );
        }
    }
    {
        use std::os::unix::ffi::OsStrExt as _;
        for (shape, bytes) in [
            ("nul", b"a\0b".as_slice()),
            ("nonutf8", b"/no/such/\xff.so".as_slice()),
            ("plain", b"/no/such/file.so".as_slice()),
        ] {
            for is_return in [false, true] {
                let path = std::path::Path::new(std::ffi::OsStr::from_bytes(bytes));
                let outcome = ported::attach_group(-1, 0, path, &[1], &[1], is_return);
                if shape == "nul" {
                    let error = outcome.as_ref().unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                } else {
                    assert!(outcome.as_ref().unwrap_err().raw_os_error().is_some());
                }
                push(
                    format!("attach {shape} {}", u8::from(is_return)),
                    format!(
                        "{:?}",
                        outcome.map(|_| ()).map_err(|error| error_shape(&error))
                    ),
                );
            }
        }
    }
    for (own_threads, other_process, proves) in [
        (2, 0, true),
        (1, 0, false),
        (2, 1, false),
        (0, 0, false),
        (0, 1, false),
        (3, 0, false),
        (2, 2, false),
    ] {
        let hits = ported::PidFilterHits {
            own_threads,
            other_process,
        };
        assert_eq!(
            hits.proves_pid_scope(),
            proves,
            "own={own_threads} other={other_process}"
        );
        push(
            format!("proves {own_threads} {other_process}"),
            format!("{:?}", hits.proves_pid_scope()),
        );
    }

    let oracle_lines = oracle(&cases);
    assert_eq!(oracle_lines.len(), ported_lines.len(), "one line per case");
    for (index, (old, new)) in oracle_lines.iter().zip(&ported_lines).enumerate() {
        assert_eq!(new, old, "case {}: {}", index, cases[index]);
    }
    eprintln!("api differential ran {} cases, all identical", cases.len());
}
