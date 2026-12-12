//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Independent oracle for scopekit-cgroup.
//!
//! Executes the REAL base implementations (re-extracted from base blobs at
//! every build, see `build.rs`) on corpus inputs:
//!
//! ```sh
//! oracle <walk|membership|acquire|retained> --check <corpus>   # verify outcomes
//! oracle <walk|membership|acquire|retained> --write <corpus>   # fill outcomes
//! ```
//!
//! `--write` replaces every recorded outcome with the fresh oracle outcome;
//! review that diff, never merge blindly. `--check` exits nonzero naming
//! every mismatch. Corpus inputs are hand-authored and reviewable; outcomes
//! are always oracle-owned.

#![allow(dead_code)]

mod codec;
mod mem_area;
mod walk_area;

mod real_walk {
    include!(concat!(env!("OUT_DIR"), "/real_inventory_cgroup.rs"));
}

mod caller_metadata {
    include!(concat!(env!("OUT_DIR"), "/real_caller_metadata.rs"));

    pub mod acquisition {
        include!(concat!(env!("OUT_DIR"), "/real_acquisition.rs"));
    }
}

/// Stub pin primitives for the verbatim retained backend. The backend wiring
/// (`RetainedCgroupSource`, `acquire_retained_cgroup_sample`) is the real
/// base code; only the `ProcPin`/`PidPin`/`relative_proc_open` items it
/// borrows are stubbed (those belong to the identity::process port). Path
/// mode opens with the real flags (`O_RDONLY|O_CLOEXEC|O_NOFOLLOW`,
/// `src/process.rs:1591-1595` at base); script mode serves per-call memfd
/// bytes for changed-between-reads scenarios.
mod retained_stub {
    use std::cell::RefCell;
    use std::ffi::CStr;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    #[derive(Clone, Copy, PartialEq)]
    pub enum Liveness {
        Alive,
        Exited,
        Unknown,
    }

    pub enum ScriptOpen {
        Bytes(Vec<u8>),
        Fail,
    }

    pub enum OpenScript {
        Path,
        Script(Vec<ScriptOpen>),
    }

    struct Scenario {
        liveness: Liveness,
        script: OpenScript,
        opens: usize,
    }

    thread_local! {
        static SCENARIO: RefCell<Scenario> = RefCell::new(Scenario {
            liveness: Liveness::Alive,
            script: OpenScript::Path,
            opens: 0,
        });
    }

    pub fn set_scenario(liveness: Liveness, script: OpenScript) {
        SCENARIO.with(|cell| {
            *cell.borrow_mut() = Scenario {
                liveness,
                script,
                opens: 0,
            };
        });
    }

    pub fn reset_scenario() {
        set_scenario(Liveness::Alive, OpenScript::Path);
    }

    pub fn open_count() -> usize {
        SCENARIO.with(|cell| cell.borrow().opens)
    }

    pub struct PidPin;

    impl PidPin {
        pub fn original_exited(&self) -> Result<bool, ()> {
            SCENARIO.with(|cell| match cell.borrow().liveness {
                Liveness::Alive => Ok(false),
                Liveness::Exited => Ok(true),
                Liveness::Unknown => Err(()),
            })
        }
    }

    pub struct ProcPin<'a> {
        pub directory: std::fs::File,
        pub pin: PidPin,
        pub scope: std::marker::PhantomData<&'a ()>,
    }

    pub fn relative_proc_open(directory: BorrowedFd<'_>, path: &CStr) -> Result<OwnedFd, String> {
        SCENARIO.with(|cell| {
            let mut scenario = cell.borrow_mut();
            scenario.opens += 1;
            match &mut scenario.script {
                OpenScript::Path => {
                    assert_eq!(path.to_bytes(), b"cgroup", "backend opens its fixed member");
                    drop(scenario);
                    // SAFETY: live directory fd, NUL-terminated selected path.
                    let fd = unsafe {
                        libc::openat(
                            directory.as_raw_fd(),
                            path.as_ptr(),
                            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                        )
                    };
                    if fd < 0 {
                        return Err(format!(
                            "opening retained proc member: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                    // SAFETY: openat returned a newly owned fd.
                    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
                }
                OpenScript::Script(opens) => {
                    assert!(!opens.is_empty(), "backend opened more often than scripted");
                    match opens.remove(0) {
                        ScriptOpen::Fail => Err("scripted open failure".to_owned()),
                        ScriptOpen::Bytes(bytes) => {
                            let name = c"oracle-membership";
                            // SAFETY: valid name pointer; the fd is checked.
                            let fd =
                                unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
                            assert!(fd >= 0, "memfd_create failed");
                            // SAFETY: memfd_create returned a newly owned fd.
                            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
                            use std::io::{Seek, Write};
                            file.write_all(&bytes).expect("fill scripted member");
                            file.rewind().expect("rewind scripted member");
                            use std::os::fd::IntoRawFd;
                            // SAFETY: the file's fd is transferred, not duplicated.
                            Ok(unsafe { OwnedFd::from_raw_fd(file.into_raw_fd()) })
                        }
                    }
                }
            }
        })
    }

    pub mod context {
        include!(concat!(env!("OUT_DIR"), "/real_cgroup_context.rs"));
    }
}

use std::path::Path;

fn usage() -> ! {
    eprintln!("usage: oracle <walk|membership|acquire|retained> <--check|--write> <corpus>");
    std::process::exit(2);
}

fn run_area(area: &str, input: &str, sandbox: &Path, tag: &str) -> String {
    match area {
        "membership" => {
            let (case, pairs) = codec::parse_input(input, 'm');
            let _ = case;
            mem_area::run_membership(codec::get(&pairs, "in"))
        }
        "acquire" => {
            let (_, pairs) = codec::parse_input(input, 'a');
            mem_area::run_acquire(&pairs)
        }
        "retained" => {
            let (_, mut pairs) = codec::parse_input(input, 'r');
            pairs.push(("case-x".to_owned(), tag.to_owned()));
            mem_area::run_retained(&pairs, sandbox)
        }
        "walk" => {
            let (_, pairs) = codec::parse_input(input, 't');
            walk_area::run_walk(&pairs, sandbox, tag)
        }
        _ => usage(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        usage();
    }
    let (area, mode, corpus_path) = (args[1].as_str(), args[2].as_str(), args[3].as_str());
    if !["walk", "membership", "acquire", "retained"].contains(&area)
        || !["--check", "--write"].contains(&mode)
    {
        usage();
    }
    let text = std::fs::read_to_string(corpus_path).expect("read corpus");
    let sandbox = std::env::temp_dir().join(format!("oracle-cgroup-{}", std::process::id()));
    std::fs::create_dir_all(&sandbox).expect("sandbox");
    let mut failures = 0;
    let mut rewritten = String::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            rewritten.push_str(line);
            rewritten.push('\n');
            continue;
        }
        let (input, recorded) = codec::split_line(trimmed);
        let tag = format!("L{}", index + 1);
        let fresh = run_area(area, input, &sandbox, &tag);
        // Every outcome line is an ORACLE emission; the corpus carries it.
        eprintln!("ORACLE|{area}|{input}|{fresh}");
        if fresh != recorded {
            failures += 1;
            eprintln!(
                "MISMATCH line {}:\n  recorded: {recorded}\n  fresh:    {fresh}",
                index + 1
            );
        }
        if mode == "--write" {
            rewritten.push_str(&format!("{input} => {fresh}\n"));
        } else {
            rewritten.push_str(line);
            rewritten.push('\n');
        }
    }
    let _ = std::fs::remove_dir_all(&sandbox);
    if mode == "--write" {
        std::fs::write(corpus_path, &rewritten).expect("write corpus");
        eprintln!("wrote {corpus_path} ({failures} changed)");
    }
    if mode == "--check" && failures > 0 {
        eprintln!("{failures} mismatch(es) in {corpus_path}");
        std::process::exit(1);
    }
}
