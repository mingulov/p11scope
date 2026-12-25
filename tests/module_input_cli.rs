//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What `--module` says when the named file is not the one in use: two
//! copies of a small provider with one file name in two folders, and a
//! path through a symlink. Scan-only capture of an owned process, so no
//! privilege is needed.

#[allow(dead_code)]
mod support;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use support::DieWithParent as _;

const NAME: &str = "libmoved-provider.so";

/// Loads its argument and every path it reads, then stays.
const APP_SOURCE: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char line[4096];
    if (argc != 2 || !dlopen(argv[1], RTLD_NOW)) return 2;
    puts("ready");
    fflush(stdout);
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        if (!dlopen(line, RTLD_NOW)) return 3;
    }
    pause();
    return 0;
}
"#;

fn gcc(out: &Path, source: &Path, args: &[&str], libs: &[&str]) {
    let mut cmd = Command::new("gcc");
    cmd.args(args).arg("-o").arg(out).arg(source).args(libs);
    assert!(cmd.status().unwrap().success(), "{cmd:?}");
}

/// `old/` and `new/` hold two different providers under one file name.
struct Folders {
    dir: tempfile::TempDir,
    old: PathBuf,
    new: PathBuf,
}

fn folders() -> Folders {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let copy = |folder: &str, minor: &str| {
        std::fs::create_dir(root.join(folder)).unwrap();
        let out = root.join(folder).join(NAME);
        gcc(
            &out,
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("crates/discover/tests/fixture/version_matrix.c"),
            &["-shared", "-fPIC", minor],
            &[],
        );
        out
    };
    let old = copy("old", "-DLEGACY_MINOR=40");
    let new = copy("new", "-DLEGACY_MINOR=41");
    std::fs::write(root.join("app.c"), APP_SOURCE).unwrap();
    gcc(&root.join("app"), &root.join("app.c"), &["-O2"], &["-ldl"]);
    Folders { dir, old, new }
}

/// The application, holding its providers until it is dropped.
struct App {
    child: Child,
    stdin: ChildStdin,
}

impl App {
    fn start(folders: &Folders, provider: &Path) -> Self {
        let mut child = Command::new(folders.dir.path().join("app"))
            .arg(provider)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n");
        Self { child, stdin }
    }

    fn load(&mut self, provider: &Path) {
        writeln!(self.stdin, "{}", provider.display()).unwrap();
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn inventory(app: &App, module: &Path, duration: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_p11scope"));
    command
        .args(["inventory", "--capture", "scan", "--pid"])
        .arg(app.child.id().to_string())
        .arg("--module")
        .arg(module)
        .args(["--duration", duration])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn lines_naming<'a>(text: &'a str, module: &Path) -> Vec<&'a str> {
    let start = format!("--module {}:", module.display());
    text.lines().filter(|line| line.contains(&start)).collect()
}

#[test]
fn a_file_nobody_uses_is_named_early_and_first_in_the_summary() {
    let folders = folders();
    let app = App::start(&folders, &folders.new);
    let output = inventory(&app, &folders.old, "3s").output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stderr}");

    let waiting = lines_naming(&stderr, &folders.old);
    assert_eq!(waiting.len(), 1, "said once: {stderr}");
    let expected = format!(
        "p11scope: --module {}: no process that p11scope read uses this file yet; waiting; in use is {} (app)",
        folders.old.display(),
        folders.new.display()
    );
    assert_eq!(waiting[0], expected);

    let first = stdout.lines().next().unwrap_or_default();
    let expected = format!(
        "--module {}: no process that p11scope read used this file; in use is {} (app)",
        folders.old.display(),
        folders.new.display()
    );
    assert_eq!(first, expected, "{stdout}");
}

#[test]
fn a_path_through_a_symlink_names_the_file_it_leads_to() {
    let folders = folders();
    let current = folders.old.parent().unwrap().with_file_name("current");
    std::os::unix::fs::symlink("new", &current).unwrap();
    let app = App::start(&folders, &folders.new);
    let module = current.join(NAME);
    let output = inventory(&app, &module, "3s").output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stderr}");
    assert!(lines_naming(&stderr, &module).is_empty(), "{stderr}");
    assert!(lines_naming(&stdout, &module).is_empty(), "{stdout}");
    assert!(!stdout.contains("Unmatched --module"), "{stdout}");
    assert!(stdout.contains("1 provider file"), "{stdout}");
}

#[test]
fn a_named_file_loaded_after_the_line_is_picked_up() {
    let folders = folders();
    let mut app = App::start(&folders, &folders.new);
    let mut child = inventory(&app, &folders.old, "8s").spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut seen = Vec::new();
    let start = format!("p11scope: --module {}:", folders.old.display());
    for line in BufReader::new(stderr).lines() {
        let line = line.unwrap();
        if line.starts_with(&start) {
            app.load(&folders.old);
        }
        seen.push(line);
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{seen:?}");
    assert_eq!(
        seen.iter().filter(|line| line.starts_with(&start)).count(),
        1,
        "said once: {seen:?}"
    );
    assert!(stdout.starts_with("inventory "), "{stdout}");
    assert!(stdout.contains("1 provider file"), "{stdout}");
    assert!(!stdout.contains("Unmatched --module"), "{stdout}");
}
