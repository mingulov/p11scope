//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Revision reads: the file set from `git diff --name-status`, contents
//! from `git show`, and whole-revision module graphs from `git ls-tree`
//! plus one batched `git cat-file`.
//!
//! The file set is every `.rs` file the revision range touches, with
//! rename detection off: roots always exist on both sides and children
//! are always new, so a rename entry would only mislabel a heavy split.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::process::{Command, Stdio};

use crate::MoveError;
use crate::moves::FileContent;
use crate::resolve::{GraphInput, ModuleGraph, build_graph};

/// Base and head contents of one revision range.
#[derive(Debug, Default)]
pub struct RevisionFiles {
    /// (path, content) at the base revision.
    pub base: Vec<FileContent>,
    /// (path, content) at the head revision.
    pub head: Vec<FileContent>,
}

/// Read every `.rs` file that differs between `base_rev` and `head_rev`.
/// All git queries run at `top` (see [`repo_toplevel`]), so the file set
/// never depends on the caller's working directory.
pub fn read_revision_files(
    top: &std::path::Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<RevisionFiles, MoveError> {
    let entries = diff_rs_files(top, base_rev, head_rev)?;
    let mut out = RevisionFiles::default();
    for (status, path) in &entries {
        if *status != 'A' {
            let text = show_file(top, base_rev, path)?;
            out.base.push(FileContent {
                rel: path.clone(),
                text,
            });
        }
        if *status != 'D' {
            let text = show_file(top, head_rev, path)?;
            out.head.push(FileContent {
                rel: path.clone(),
                text,
            });
        }
    }
    Ok(out)
}

/// Every `.rs` file of `git diff --name-status --no-renames`, as
/// (status, path). Only added, modified, deleted and type-changed files
/// occur; anything else refuses.
fn diff_rs_files(
    top: &std::path::Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<Vec<(char, String)>, MoveError> {
    // From the top level the `*.rs` pathspec is tree-wide and the
    // reported paths are top-relative, whatever the caller's cwd is.
    let output = run_git_at(
        top,
        &[
            "diff",
            "--name-status",
            "--no-renames",
            "-z",
            base_rev,
            head_rev,
            "--",
            "*.rs",
        ],
    )?;
    // `-z` separates every field with NUL: `<STATUS>\0<path>\0…`.
    // (Rename detection is off, so no record carries a second path.)
    let fields: Vec<&str> = output.split('\0').collect();
    let mut entries = Vec::new();
    let mut index = 0;
    while index < fields.len() {
        if fields[index].is_empty() {
            index += 1;
            continue;
        }
        let status = fields[index];
        let path = fields.get(index + 1).copied().unwrap_or("");
        if path.is_empty() {
            return Err(MoveError::Git {
                command: "diff --name-status".to_owned(),
                message: format!("status {status:?} without a path"),
            });
        }
        let status = status.chars().next().ok_or_else(|| MoveError::Git {
            command: "diff --name-status".to_owned(),
            message: "empty status".to_owned(),
        })?;
        if !matches!(status, 'A' | 'M' | 'D' | 'T') {
            return Err(MoveError::Git {
                command: "diff --name-status".to_owned(),
                message: format!("unexpected status {status:?} for {path}"),
            });
        }
        if path.ends_with(".rs") {
            entries.push((status, path.to_owned()));
        }
        index += 2;
    }
    Ok(entries)
}

/// The content of `path` at `rev`.
fn show_file(top: &std::path::Path, rev: &str, path: &str) -> Result<String, MoveError> {
    let spec = format!("{rev}:{path}");
    run_git_at(top, &["show", spec.as_str()])
}

/// The module graph of one revision: every `.rs` source plus every
/// `Cargo.toml` manifest (symlinks contribute occupancy only, never
/// parsed as their link text). Error sites are named `rev:path`.
pub fn revision_graph(top: &std::path::Path, rev: &str) -> Result<ModuleGraph, MoveError> {
    let mut sources = Vec::new();
    let mut extra = Vec::new();
    let mut symlinks = HashSet::new();
    let mut want = Vec::new();
    for (mode, rel) in ls_tree(top, rev)? {
        let is_rs = rel.ends_with(".rs");
        let is_manifest = rel == "Cargo.toml" || rel.ends_with("/Cargo.toml");
        if !is_rs && !is_manifest {
            extra.push(rel);
            continue;
        }
        if mode == "120000" {
            symlinks.insert(rel.clone());
            extra.push(rel);
            continue;
        }
        want.push(rel);
    }
    for (rel, text) in batch_show(top, rev, &want)? {
        sources.push((rel, text));
    }
    let empty = HashSet::new();
    build_graph(&GraphInput {
        sources: &sources,
        extra_paths: &extra,
        symlinks: &symlinks,
        explicit_roots: &empty,
        explicit_test_roots: &empty,
        rev,
    })
}

/// Every tree entry at `rev` as (mode, path), NUL-separated
/// (colon/space/newline-safe). No pathspec: filtering happens
/// in-process so no name shape can hide.
fn ls_tree(top: &std::path::Path, rev: &str) -> Result<Vec<(String, String)>, MoveError> {
    let output = run_git_at(top, &["ls-tree", "-r", "-z", rev])?;
    let mut entries = Vec::new();
    for record in output.split('\0') {
        if record.is_empty() {
            continue;
        }
        let (meta, rel) = record.split_once('\t').ok_or_else(|| MoveError::Git {
            command: "ls-tree".to_owned(),
            message: format!("malformed entry {record:?}"),
        })?;
        let mode = meta.split(' ').next().unwrap_or("");
        entries.push((mode.to_owned(), rel.to_owned()));
    }
    Ok(entries)
}

/// The contents of `paths` at `rev`, in request order, through one
/// `git cat-file --batch` call. Paths holding a newline cannot frame
/// the batch input, so those fall back to one `git show` each (rare).
fn batch_show(
    top: &std::path::Path,
    rev: &str,
    paths: &[String],
) -> Result<Vec<(String, String)>, MoveError> {
    let mut out: HashMap<String, String> = HashMap::new();
    let mut batched = Vec::new();
    for path in paths {
        if path.contains('\n') {
            out.insert(path.clone(), show_file(top, rev, path)?);
        } else {
            batched.push(path.clone());
        }
    }
    if !batched.is_empty() {
        let mut child = Command::new("git")
            .current_dir(top)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| MoveError::Git {
                command: "cat-file --batch".to_owned(),
                message: error.to_string(),
            })?;
        // The query input and the blob responses both exceed the
        // pipe buffers on real trees, so stdin pumps from a scoped
        // thread while the caller drains stdout: writing the whole
        // input before reading deadlocks (M1 hang: 1120 files).
        let mut stdin = child.stdin.take().ok_or_else(|| MoveError::Git {
            command: "cat-file --batch".to_owned(),
            message: "batch stdin unavailable".to_owned(),
        })?;
        let (output, wrote) = std::thread::scope(
            |scope| -> Result<(std::process::Output, std::io::Result<()>), MoveError> {
                // `move`: the `ChildStdin` must drop in the writer
                // (a borrow would keep git's stdin open past git's
                // exit wait, deadlocking every batch). The path list
                // crosses as a shared reference (still borrowed).
                let query: &Vec<String> = &batched;
                let writer = scope.spawn(move || {
                    let mut input = String::new();
                    for path in query {
                        input.push_str(rev);
                        input.push(':');
                        input.push_str(path);
                        input.push('\n');
                    }
                    stdin.write_all(input.as_bytes())
                });
                let output = child.wait_with_output().map_err(|error| MoveError::Git {
                    command: "cat-file --batch".to_owned(),
                    message: error.to_string(),
                })?;
                let wrote = writer.join().map_err(|_| MoveError::Git {
                    command: "cat-file --batch".to_owned(),
                    message: "batch stdin writer failed".to_owned(),
                })?;
                Ok((output, wrote))
            },
        )?;
        // Git's own failure reports first (a writer EPIPE then is just
        // its echo); a writer failure behind a successful git is real.
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(MoveError::Git {
                command: "cat-file --batch".to_owned(),
                message: format!(
                    "exit {}: {}",
                    output.status,
                    truncate_text(&stderr, 500).trim()
                ),
            });
        }
        wrote.map_err(|error| MoveError::Git {
            command: "cat-file --batch".to_owned(),
            message: error.to_string(),
        })?;
        let mut cursor = output.stdout.as_slice();
        for path in &batched {
            let header_end = cursor
                .iter()
                .position(|byte| *byte == b'\n')
                .ok_or_else(|| MoveError::Git {
                    command: "cat-file --batch".to_owned(),
                    message: format!("truncated batch header for {path}"),
                })?;
            let header = String::from_utf8_lossy(&cursor[..header_end]);
            cursor = &cursor[header_end + 1..];
            let mut fields = header.split(' ');
            let size: usize = match (fields.next(), fields.next(), fields.next()) {
                (Some(_), Some(kind), Some(size)) if kind != "missing" => {
                    size.parse().map_err(|_| MoveError::Git {
                        command: "cat-file --batch".to_owned(),
                        message: format!("malformed batch header for {path}: {header}"),
                    })?
                }
                _ => {
                    return Err(MoveError::Git {
                        command: "cat-file --batch".to_owned(),
                        message: format!("{path} vanished at {rev}"),
                    });
                }
            };
            if cursor.len() < size + 1 || cursor[size] != b'\n' {
                return Err(MoveError::Git {
                    command: "cat-file --batch".to_owned(),
                    message: format!("truncated batch body for {path}"),
                });
            }
            let text =
                String::from_utf8(cursor[..size].to_vec()).map_err(|error| MoveError::Git {
                    command: "cat-file --batch".to_owned(),
                    message: format!("non-UTF-8 blob for {path}: {error}"),
                })?;
            cursor = &cursor[size + 1..];
            out.insert(path.clone(), text);
        }
    }
    let mut ordered = Vec::new();
    for path in paths {
        if let Some(text) = out.remove(path) {
            ordered.push((path.clone(), text));
        }
    }
    Ok(ordered)
}

/// Truncate text to `limit` bytes, backing off to a character boundary.
fn truncate_text(text: &str, limit: usize) -> String {
    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Run a git command, returning stdout or a typed error.
fn run_git(args: &[&str]) -> Result<String, MoveError> {
    run_command(Command::new("git").args(args), &args.join(" "))
}

/// Run a git command at `top`, returning stdout or a typed error.
/// Every repository query goes through here so pathspecs, reported
/// paths and `rev:path` lookups never depend on the caller's cwd.
fn run_git_at(top: &std::path::Path, args: &[&str]) -> Result<String, MoveError> {
    run_command(
        Command::new("git").current_dir(top).args(args),
        &args.join(" "),
    )
}

fn run_command(command: &mut Command, display: &str) -> Result<String, MoveError> {
    let output = command.output().map_err(|error| MoveError::Git {
        command: display.to_owned(),
        message: error.to_string(),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = truncate_text(&stderr, 500);
        return Err(MoveError::Git {
            command: display.to_owned(),
            message: format!("exit {}: {}", output.status, stderr.trim()),
        });
    }
    String::from_utf8(output.stdout).map_err(|error| MoveError::Git {
        command: display.to_owned(),
        message: format!("non-UTF-8 output: {error}"),
    })
}

/// The repository top level for the current directory. Outside a
/// worktree `rev-parse` fails and the typed error names it.
pub fn repo_toplevel() -> Result<std::path::PathBuf, MoveError> {
    Ok(std::path::PathBuf::from(
        run_git(&["rev-parse", "--show-toplevel"])?
            .trim()
            .to_owned(),
    ))
}

/// True when `path` exists at `rev`.
pub fn exists_at(top: &std::path::Path, rev: &str, path: &str) -> Result<bool, MoveError> {
    let output = Command::new("git")
        .current_dir(top)
        .args(["cat-file", "-e"])
        .arg(format!("{rev}:{path}"))
        .output()
        .map_err(|error| MoveError::Git {
            command: "cat-file -e".to_owned(),
            message: error.to_string(),
        })?;
    Ok(output.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_text_respects_length_and_boundaries() {
        assert_eq!(truncate_text("", 500), "");
        assert_eq!(truncate_text("abc", 500), "abc");
        assert_eq!(truncate_text(&"x".repeat(500), 500), "x".repeat(500));
        assert_eq!(truncate_text(&"x".repeat(501), 500), "x".repeat(500));
        let wide = format!("{}éy", "x".repeat(499));
        assert_eq!(truncate_text(&wide, 500), "x".repeat(499));
    }

    /// The batch pumps both pipes past any host's buffers: queries
    /// and responses each exceed twice the host's pipe capacity cap,
    /// so writing all queries before reading deadlocks on every host
    /// (M1 hang), not just 64 KiB-pipe ones (savant 8). A regression
    /// fails on a timeout instead of hanging the suite.
    #[test]
    fn batch_show_round_trips_past_pipe_buffers() {
        // Pipes this process spawns never exceed the cap (only a
        // privileged `F_SETPIPE_SZ` grows past it); default 1 MiB off
        // Linux or when unreadable.
        let cap: usize = std::fs::read_to_string("/proc/sys/fs/pipe-max-size")
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .filter(|size| *size > 0)
            .unwrap_or(1_048_576);
        // Queries of `HEAD:<rel>\n` past twice the cap: pad the
        // rels (200-byte components stay under NAME_MAX), clamped so
        // the rel stays well under PATH_MAX on any host; the file
        // count scales up instead when the clamp binds.
        let per_query = (2 * cap / 4000 + 16).min(2900);
        let pad_len = per_query.saturating_sub("HEAD:src//f0000.rs\n".len());
        let mut pad = String::new();
        let mut rest = pad_len;
        while rest > 0 {
            let take = rest.min(200);
            pad.push_str(&"e".repeat(take));
            pad.push('/');
            rest -= take;
        }
        // One query runs about `per_query` bytes, so this many files
        // push the batch past twice the cap (4000 on ordinary hosts).
        let count = (2 * cap / per_query + 128).max(4000);
        let body_len = (2 * cap / count).max(1024);
        let top = std::env::temp_dir().join(format!(
            "movecheck-batch-scale-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&top).unwrap();
        let git = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(&top)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-q", "-b", "main", "."]);
        git(&["config", "user.name", "movecheck-test"]);
        git(&["config", "user.email", "movecheck@example.com"]);
        git(&["config", "commit.gpgsign", "false"]);
        let mut paths = Vec::new();
        for index in 0..count {
            let rel = format!("src/{pad}f{index:04}.rs");
            let body = format!("// {index}\n{}\n", "x".repeat(body_len));
            let path = top.join(&rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &body).unwrap();
            paths.push(rel);
        }
        git(&["add", "-A"]);
        git(&["commit", "-qm", "scale"]);
        let queries: usize = paths.iter().map(|rel| "HEAD:".len() + rel.len() + 1).sum();
        assert!(
            queries >= 2 * cap,
            "queries {queries} do not exceed twice the pipe cap {cap}"
        );
        let (send, recv) = std::sync::mpsc::channel();
        let worker_top = top.clone();
        let worker_paths = paths.clone();
        std::thread::spawn(move || {
            let _ = send.send(batch_show(&worker_top, "HEAD", &worker_paths));
        });
        let shown = match recv.recv_timeout(std::time::Duration::from_secs(300)) {
            Ok(result) => result.unwrap(),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("batch_show timed out (stdin pump regressed?)")
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                panic!("batch_show worker died")
            }
        };
        assert_eq!(shown.len(), paths.len());
        for (index, (rel, text)) in shown.iter().enumerate() {
            assert_eq!(rel, &paths[index]);
            let expect = format!("// {index}\n{}\n", "x".repeat(body_len));
            assert_eq!(text, &expect, "{rel}");
        }
        std::fs::remove_dir_all(&top).ok();
    }
}
