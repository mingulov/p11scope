//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Oracle side of the live differential tests: evaluates one case per
//! stdin line through `p11scope_bpf_multi` and prints one outcome line
//! per case on stdout. Links ONLY the old crate: the old and new crates
//! cannot share one binary (both export the `#[no_mangle]` probe target
//! `p11scope_multi_pid_filter_probe_target`), so the differential tests
//! run this example as a child process and compare its lines with
//! same-shaped lines they compute in-process through the port.
//!
//! Protocol (one line in, one line out; unknown commands exit nonzero):
//! `consts`, `flags <0|1>`, `unsupported <errno>`,
//! `ghalt <U|E> <errspec>`, `bhalt <U|E> <errspec> <leaves>`,
//! `linkval <up|ret> <empty|mismatch|ok>`,
//! `attach <nul|nonutf8|plain> <0|1>`, `bisect <failspec>`,
//! `target <u64>`, `proves <own> <other>`, `scratch`, `probe`.
//! `<errspec>` is `E<errno>`, `CInvalidInput:<text>` or `COther:<text>`;
//! `<failspec>` is comma-separated per-site `.`, `E<errno>` or `C<kind>:<text>`
//! (empty means no sites). Outcomes are `Debug` renderings of plain data.

use p11scope_bpf_multi as oracle;
use std::io::{self, BufRead as _, Write as _};

/// `io::Error` rendered structurally: kind, errno and message text.
fn error_shape(error: &io::Error) -> (io::ErrorKind, Option<i32>, String) {
    (error.kind(), error.raw_os_error(), error.to_string())
}

/// A boxed `Error::source` rendered structurally: `io::Error`'s `Debug`
/// carries code, kind and message, and `Display` carries the message.
fn dyn_shape(error: &(dyn std::error::Error + 'static)) -> String {
    format!("{error:?} | {error}")
}

fn parse_errspec(spec: &str) -> io::Error {
    if let Some(errno) = spec.strip_prefix('E') {
        return io::Error::from_raw_os_error(errno.parse().expect("errno"));
    }
    let (kind, text) = spec.split_once(':').expect("custom errspec");
    match kind {
        "CInvalidInput" => io::Error::new(io::ErrorKind::InvalidInput, text.to_string()),
        "COther" => io::Error::other(text.to_string()),
        _ => panic!("bad errspec {spec:?}"),
    }
}

enum Fail {
    Errno(i32),
    Custom(io::ErrorKind, String),
}

impl Fail {
    fn raise(&self) -> io::Error {
        match self {
            Self::Errno(errno) => io::Error::from_raw_os_error(*errno),
            Self::Custom(kind, text) => io::Error::new(*kind, text.clone()),
        }
    }
}

fn parse_fail(spec: &str) -> Option<Fail> {
    if spec == "." {
        return None;
    }
    if let Some(errno) = spec.strip_prefix('E') {
        return Some(Fail::Errno(errno.parse().expect("errno")));
    }
    let (kind, text) = spec.split_once(':').expect("custom failspec");
    match kind {
        "CInvalidInput" => Some(Fail::Custom(io::ErrorKind::InvalidInput, text.to_string())),
        "COther" => Some(Fail::Custom(io::ErrorKind::Other, text.to_string())),
        _ => panic!("bad failspec {spec:?}"),
    }
}

fn eval_bisect(spec: &str) -> String {
    let failures: Vec<Option<Fail>> = if spec.is_empty() {
        Vec::new()
    } else {
        spec.split(',').map(parse_fail).collect()
    };
    let sites: Vec<(u64, u64)> = failures
        .iter()
        .enumerate()
        .map(|(index, _)| (index as u64, 1000 + index as u64))
        .collect();
    let mut attempts: Vec<Vec<(u64, u64)>> = Vec::new();
    let outcome = oracle::bisect_attach_counted(
        &mut |slice| {
            attempts.push(slice.to_vec());
            for &(offset, _) in slice {
                if let Some(fail) = &failures[offset as usize] {
                    return Err(fail.raise());
                }
            }
            Ok(slice.to_vec())
        },
        &sites,
    );
    match outcome {
        Ok((links, refused)) => {
            let refused: Vec<(usize, io::ErrorKind, Option<i32>, String)> = refused
                .iter()
                .map(|site| {
                    let (kind, errno, text) = error_shape(&site.error);
                    (site.index, kind, errno, text)
                })
                .collect();
            format!("OK {:?}", (links, refused, attempts))
        }
        Err(halted) => {
            let (unsupported, kind, errno, text) = match &halted.halt {
                oracle::GroupHalt::Unsupported(error) => {
                    let (kind, errno, text) = error_shape(error);
                    (true, kind, errno, text)
                }
                oracle::GroupHalt::Exhausted(error) => {
                    let (kind, errno, text) = error_shape(error);
                    (false, kind, errno, text)
                }
            };
            format!(
                "HALT {:?}",
                (unsupported, kind, errno, text, halted.closed_leaves)
            )
        }
    }
}

fn eval(line: &str) -> String {
    let (command, rest) = match line.split_once(' ') {
        Some((command, rest)) => (command, rest),
        None => (line, ""),
    };
    match command {
        "consts" => format!(
            "{:?}",
            (
                oracle::BPF_LINK_CREATE,
                oracle::BPF_PROG_LOAD,
                oracle::BPF_PROG_TYPE_KPROBE,
                oracle::BPF_TRACE_UPROBE_MULTI,
                oracle::BPF_F_UPROBE_MULTI_RETURN,
            )
        ),
        "flags" => format!("{:?}", oracle::multi_link_flags(rest == "1")),
        "unsupported" => format!(
            "{:?}",
            oracle::is_unsupported_kernel_errno(rest.parse().expect("errno"))
        ),
        "ghalt" => {
            let (variant, spec) = rest.split_once(' ').expect("ghalt args");
            let error = parse_errspec(spec);
            let halt = match variant {
                "U" => oracle::GroupHalt::Unsupported(error),
                "E" => oracle::GroupHalt::Exhausted(error),
                _ => panic!("bad ghalt variant {variant:?}"),
            };
            use std::error::Error as _;
            format!("{:?}", (halt.to_string(), halt.source().map(dyn_shape)))
        }
        "bhalt" => {
            let mut parts = rest.splitn(3, ' ');
            let variant = parts.next().expect("bhalt variant");
            let spec = parts.next().expect("bhalt errspec");
            let leaves: usize = parts.next().expect("bhalt leaves").parse().expect("leaves");
            let error = parse_errspec(spec);
            let halt = match variant {
                "U" => oracle::GroupHalt::Unsupported(error),
                "E" => oracle::GroupHalt::Exhausted(error),
                _ => panic!("bad bhalt variant {variant:?}"),
            };
            let halted = oracle::BisectHalt {
                halt,
                closed_leaves: leaves,
            };
            format!("{:?}", halted.to_string())
        }
        "linkval" => {
            let (side, shape) = rest.split_once(' ').expect("linkval args");
            let path = c"/probe-target";
            let outcome = match (side, shape) {
                ("up", "empty") => oracle::link_create_uprobe_multi(-1, path, &[], &[], 0),
                ("ret", "empty") => oracle::link_create_uretprobe_multi(-1, path, &[], &[], 0),
                ("up", "mismatch") => oracle::link_create_uprobe_multi(-1, path, &[1, 2], &[7], 0),
                ("ret", "mismatch") => {
                    oracle::link_create_uretprobe_multi(-1, path, &[1, 2], &[7], 0)
                }
                ("up", "ok") => oracle::link_create_uprobe_multi(-1, path, &[1], &[7], 0),
                ("ret", "ok") => oracle::link_create_uretprobe_multi(-1, path, &[1], &[7], 0),
                _ => panic!("bad linkval {rest:?}"),
            };
            format!(
                "{:?}",
                outcome.map(|_| ()).map_err(|error| error_shape(&error))
            )
        }
        "attach" => {
            use std::os::unix::ffi::OsStrExt as _;
            let (shape, ret) = rest.split_once(' ').expect("attach args");
            let is_return = ret == "1";
            let bytes: &[u8] = match shape {
                "nul" => b"a\0b",
                "nonutf8" => b"/no/such/\xff.so",
                "plain" => b"/no/such/file.so",
                _ => panic!("bad attach shape {shape:?}"),
            };
            let path = std::path::Path::new(std::ffi::OsStr::from_bytes(bytes));
            let outcome = oracle::attach_group(-1, 0, path, &[1], &[1], is_return);
            format!(
                "{:?}",
                outcome.map(|_| ()).map_err(|error| error_shape(&error))
            )
        }
        "bisect" => eval_bisect(rest),
        "target" => format!(
            "{:?}",
            oracle::p11scope_multi_pid_filter_probe_target(rest.parse().expect("u64"))
        ),
        "proves" => {
            let (own, other) = rest.split_once(' ').expect("proves args");
            let hits = oracle::PidFilterHits {
                own_threads: own.parse().expect("own"),
                other_process: other.parse().expect("other"),
            };
            format!("{:?}", hits.proves_pid_scope())
        }
        "scratch" => format!(
            "{:?}",
            oracle::prog_load_scratch_multi()
                .map(|_| ())
                .map_err(|error| error_shape(&error))
        ),
        "probe" => format!(
            "{:?}",
            oracle::probe_pid_filter_hits()
                .map(|hits| (hits.own_threads, hits.other_process))
                .map_err(|error| error_shape(&error))
        ),
        _ => panic!("unknown command {command:?}"),
    }
}

fn main() {
    let stdin = io::stdin();
    let mut out = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line.expect("read a case line");
        writeln!(out, "{}", eval(&line)).expect("write an outcome line");
    }
}
