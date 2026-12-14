//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential test (bisect inputs): the port runs both `bisect_attach`
//! and `bisect_attach_counted` over the unit corpus and a deterministic
//! matrix of group sizes, poison placements and failure kinds, and every
//! outcome (live links, refused sites, halt outcome, closed leaves, and
//! the exact attempt sequence) must equal the pinned base behavior in
//! `tests/data/bisect.txt`. Pure logic, no syscalls: fully
//! deterministic. Re-record with `SCOPEKIT_RECORD_GOLDEN=1` and review
//! the diff.

#[path = "support/golden.rs"]
mod golden;

use scopekit_uprobe_multi as ported;
use std::io;

/// `io::Error` rendered structurally: kind, errno and message text.
fn error_shape(error: &io::Error) -> (io::ErrorKind, Option<i32>, String) {
    (error.kind(), error.raw_os_error(), error.to_string())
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

type Links = Vec<Vec<(u64, u64)>>;
type Attempts = Vec<Vec<(u64, u64)>>;

/// Run one failure table through both bisect entry points. `failures[i]`
/// is site `i`'s failure, or `None` when site `i` attaches. Sites are
/// `(offset=i, cookie=1000+i)`. Returns the golden (label, outcome)
/// pairs, counted first, then plain.
fn ported_cases(failures: &[Option<Fail>]) -> Vec<(String, String)> {
    let spec = failures
        .iter()
        .map(|slot| slot.as_ref().map_or(".".to_string(), Fail::spec))
        .collect::<Vec<_>>()
        .join(",");
    let sites: Vec<(u64, u64)> = failures
        .iter()
        .enumerate()
        .map(|(index, _)| (index as u64, 1000 + index as u64))
        .collect();
    let decide = |attempts: &mut Attempts, slice: &[(u64, u64)]| {
        attempts.push(slice.to_vec());
        for &(offset, _) in slice {
            if let Some(fail) = &failures[offset as usize] {
                return Err(fail.raise());
            }
        }
        Ok(slice.to_vec())
    };
    let mut out = Vec::with_capacity(2);
    let mut attempts: Attempts = Vec::new();
    let counted = ported::bisect_attach_counted(&mut |slice| decide(&mut attempts, slice), &sites);
    check_bound(&spec, failures.len(), &attempts);
    out.push((
        format!("counted:{spec}"),
        render_counted(counted, &attempts),
    ));
    attempts.clear();
    let plain = ported::bisect_attach(&mut |slice| decide(&mut attempts, slice), &sites);
    check_bound(&spec, failures.len(), &attempts);
    out.push((format!("plain:{spec}"), render_plain(plain, &attempts)));
    out
}

/// The documented bound (<= 2n-1 attempts): pinned on the port here.
fn check_bound(spec: &str, sites: usize, attempts: &[Vec<(u64, u64)>]) {
    let bound = 2 * sites.saturating_sub(1) + 1;
    assert!(attempts.len() <= bound.max(1), "spec {spec}");
    if sites == 0 {
        assert!(attempts.is_empty(), "spec {spec}");
    }
}

fn render_counted(
    outcome: Result<(Links, Vec<ported::RefusedSite>), ported::BisectHalt>,
    attempts: &Attempts,
) -> String {
    match outcome {
        Ok((links, refused)) => {
            let refused = shape_refused(&refused);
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
    }
}

fn render_plain(
    outcome: Result<(Links, Vec<ported::RefusedSite>), ported::GroupHalt>,
    attempts: &Attempts,
) -> String {
    match outcome {
        Ok((links, refused)) => {
            let refused = shape_refused(&refused);
            format!("OK {:?}", (links, refused, attempts))
        }
        Err(halt) => {
            let (unsupported, kind, errno, text) = match &halt {
                ported::GroupHalt::Unsupported(error) => {
                    let (kind, errno, text) = error_shape(error);
                    (true, kind, errno, text)
                }
                ported::GroupHalt::Exhausted(error) => {
                    let (kind, errno, text) = error_shape(error);
                    (false, kind, errno, text)
                }
            };
            format!("HALT {:?}", (unsupported, kind, errno, text))
        }
    }
}

fn shape_refused(
    refused: &[ported::RefusedSite],
) -> Vec<(usize, io::ErrorKind, Option<i32>, String)> {
    refused
        .iter()
        .map(|site| {
            let (kind, errno, text) = error_shape(&site.error);
            (site.index, kind, errno, text)
        })
        .collect()
}

fn check_batch(tables: &[Vec<Option<Fail>>]) -> (Vec<String>, Vec<String>) {
    let mut labels = Vec::with_capacity(2 * tables.len());
    let mut lines = Vec::with_capacity(2 * tables.len());
    for failures in tables {
        for (label, line) in ported_cases(failures) {
            labels.push(label);
            lines.push(line);
        }
    }
    (labels, lines)
}

#[test]
fn bisect_unit_corpus_matches_golden() {
    // The existing unit-test scenarios, as failure tables: all good,
    // empty, one EINVAL poison at site 3 of 8, whole-slice EPERM,
    // EMFILE and ENOTSUP halts, and the halt-after-leaf shape (site 0
    // EINVAL, site 3 EMFILE).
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
    let (labels, lines) = check_batch(&[
        all_good,
        empty,
        one_poison,
        perm_fail,
        emfile,
        enotsup,
        halt_after_leaf,
    ]);
    // Unit corpus and generated matrix share one golden file; the matrix
    // test below owns it, so this test compares its own slice through the
    // same helper against a second file.
    golden::check_or_record("bisect-corpus", &labels, &lines);
}

#[test]
fn bisect_generated_matrix_matches_golden() {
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
    let (labels, lines) = check_batch(&tables);
    golden::check_or_record("bisect", &labels, &lines);
    eprintln!("bisect golden compared {} lines", labels.len());
}
