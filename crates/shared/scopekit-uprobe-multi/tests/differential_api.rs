//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Differential test (pure API): the port's outcomes over the fixed
//! corpus must equal the pinned base behavior in `tests/data/api.txt`,
//! line for line (typed records, exact equality). Drift in the port,
//! the harness inputs, or the rendering turns this red; drift in the
//! old crate turns the mirror's verbatim gate red. Re-record with
//! `SCOPEKIT_RECORD_GOLDEN=1` and review the diff.

#[path = "support/golden.rs"]
mod golden;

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
fn api_outcomes_match_golden() {
    // Not told, the crate looks at the file first and answers for a missing one.
    // Here the answer of the kernel is wanted.
    scopekit_uprobe_multi::links_keep_their_file(true);
    use std::error::Error as _;
    let mut labels: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let mut push = |label: String, line: String| {
        labels.push(label);
        lines.push(line);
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
            } else {
                assert!(outcome.as_ref().unwrap_err().raw_os_error().is_some());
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

    golden::check_or_record("api", &labels, &lines);
    eprintln!("api golden compared {} cases", labels.len());
}
