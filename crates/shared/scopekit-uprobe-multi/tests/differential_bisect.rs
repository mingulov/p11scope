//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Live differential tests (bisect inputs): the `oracle_dump` example runs
//! the old crate's `bisect_attach_counted` over a deterministic matrix of
//! group sizes, poison placements and failure kinds in a child process,
//! this binary runs the port over the same tables in-process, and every
//! outcome line (live links, refused sites, halt outcome, and the exact
//! attempt sequence) must be identical.
//!
//! Two binaries, not one: the old and new crates cannot link into the
//! same binary (both export the `#[no_mangle]` probe target), so this
//! binary links only the port and the example links only the old crate.
//! Pure logic, no syscalls: every run is fully deterministic, so any
//! divergence is a port bug, never a flake.

use scopekit_uprobe_multi as ported;
use std::io;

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

/// One site's failure: an errno or a custom (non-OS) error.
#[derive(Clone)]
enum Fail {
    Errno(i32),
    InvalidInput(&'static str),
    Other(&'static str),
}

impl Fail {
    fn raise(&self) -> io::Error {
        match self {
            Self::Errno(errno) => io::Error::from_raw_os_error(*errno),
            Self::InvalidInput(text) => {
                io::Error::new(io::ErrorKind::InvalidInput, (*text).to_string())
            }
            Self::Other(text) => io::Error::other((*text).to_string()),
        }
    }

    fn spec(&self) -> String {
        match self {
            Self::Errno(errno) => format!("E{errno}"),
            Self::InvalidInput(text) => format!("CInvalidInput:{text}"),
            Self::Other(text) => format!("COther:{text}"),
        }
    }
}

/// One case: the `bisect` input line plus the port's outcome line.
/// `failures[i]` is site `i`'s failure, or `None` when site `i`
/// attaches. Sites are `(offset=i, cookie=1000+i)`.
fn ported_case(failures: &[Option<Fail>]) -> (String, String) {
    let spec = failures
        .iter()
        .map(|slot| slot.as_ref().map_or(".".to_string(), Fail::spec))
        .collect::<Vec<_>>()
        .join(",");
    let case = if spec.is_empty() {
        "bisect".to_string()
    } else {
        format!("bisect {spec}")
    };
    let sites: Vec<(u64, u64)> = failures
        .iter()
        .enumerate()
        .map(|(index, _)| (index as u64, 1000 + index as u64))
        .collect();
    let mut attempts: Vec<Vec<(u64, u64)>> = Vec::new();
    let outcome = ported::bisect_attach_counted(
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
    // The documented bound (<= 2n-1 attempts): pinned on the port here;
    // the old crate agrees attempt by attempt in the line comparison.
    let bound = 2 * failures.len().saturating_sub(1) + 1;
    assert!(attempts.len() <= bound.max(1), "case {case}");
    if failures.is_empty() {
        assert!(attempts.is_empty(), "case {case}");
    }
    let line = match outcome {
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
                ported::GroupHalt::Unsupported(error) => {
                    let (kind, errno, text) = error_shape(error);
                    (true, kind, errno, text)
                }
                ported::GroupHalt::Exhausted(error) => {
                    let (kind, errno, text) = error_shape(error);
                    (false, kind, errno, text)
                }
            };
            format!(
                "HALT {:?}",
                (unsupported, kind, errno, text, halted.closed_leaves)
            )
        }
    };
    (case, line)
}

fn check_batch(tables: &[Vec<Option<Fail>>]) {
    let mut cases = Vec::with_capacity(tables.len());
    let mut ported_lines = Vec::with_capacity(tables.len());
    for failures in tables {
        let (case, line) = ported_case(failures);
        cases.push(case);
        ported_lines.push(line);
    }
    let oracle_lines = oracle(&cases);
    assert_eq!(oracle_lines.len(), ported_lines.len(), "one line per case");
    for (index, (old, new)) in oracle_lines.iter().zip(&ported_lines).enumerate() {
        assert_eq!(new, old, "case {}: {}", index, cases[index]);
    }
}

#[test]
fn bisect_unit_corpus_matches() {
    // The existing unit-test scenarios, as failure tables: all good,
    // empty, one EINVAL poison at site 3 of 8, whole-slice EPERM,
    // EMFILE and ENOTSUP halts, and the halt-after-leaf shape (site 0
    // EINVAL, site 3 EMFILE: [0,1] splits to refused [0] plus linked
    // [1], then [2,3] halts with one leaf already linked).
    let all_good: Vec<Option<Fail>> = vec![None; 8];
    let empty: Vec<Option<Fail>> = Vec::new();
    let mut one_poison = vec![None; 8];
    one_poison[3] = Some(Fail::Errno(libc::EINVAL));
    let perm_fail = vec![Some(Fail::Errno(libc::EPERM)); 8];
    let emfile = vec![Some(Fail::Errno(libc::EMFILE)); 4];
    let enotsup = vec![Some(Fail::Errno(libc::ENOTSUP)); 4];
    let halt_after_leaf = vec![
        Some(Fail::Errno(libc::EINVAL)),
        None,
        None,
        Some(Fail::Errno(libc::EMFILE)),
    ];
    check_batch(&[
        all_good,
        empty,
        one_poison,
        perm_fail,
        emfile,
        enotsup,
        halt_after_leaf,
    ]);
}

#[test]
fn bisect_generated_matrix_matches() {
    let sizes = [0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64];
    let failure_kinds = [
        Fail::Errno(libc::EINVAL),
        Fail::Errno(libc::EPERM),
        Fail::Errno(libc::EACCES),
        Fail::Errno(libc::EMFILE),
        Fail::Errno(libc::ENFILE),
        Fail::Errno(libc::ENOTSUP),
        Fail::Errno(libc::EOPNOTSUPP),
        Fail::Errno(524),
        Fail::InvalidInput("poison"),
        Fail::Other("poison"),
    ];
    let mut tables = Vec::new();
    for size in sizes {
        let mut placements: Vec<Vec<usize>> = vec![Vec::new()];
        if size > 0 {
            placements.push(vec![0]);
            placements.push(vec![size - 1]);
            placements.push(vec![size / 2]);
            placements.push((0..size).filter(|i| i % 2 == 0).collect());
            placements.push((0..size).collect());
            if size >= 2 {
                placements.push(vec![size / 2 - 1, size / 2]);
            }
        }
        for poison in &placements {
            for fail in &failure_kinds {
                let mut failures = vec![None; size];
                for &index in poison {
                    failures[index] = Some(fail.clone());
                }
                tables.push(failures);
            }
        }
    }
    // Mixed failures: different sites fail with different errors.
    for size in [2, 8, 17] {
        let cycle = [
            Fail::Errno(libc::EINVAL),
            Fail::Errno(524),
            Fail::Other("poison"),
        ];
        tables.push(
            (0..size)
                .map(|index| {
                    if index % 3 == 2 {
                        None
                    } else {
                        Some(cycle[index % 3].clone())
                    }
                })
                .collect(),
        );
    }
    // A permission failure beside bisectable poison: the permission leg
    // fail-fasts its own slice only after the split isolates it.
    tables.push(vec![
        Some(Fail::Errno(libc::EINVAL)),
        Some(Fail::Errno(libc::EINVAL)),
        Some(Fail::Errno(libc::EPERM)),
        Some(Fail::Errno(libc::EPERM)),
        None,
        None,
        Some(Fail::Errno(524)),
        None,
    ]);
    assert!(tables.len() > 1000, "matrix ran {} cases", tables.len());
    check_batch(&tables);
    eprintln!("bisect matrix ran {} cases, all identical", tables.len());
}
