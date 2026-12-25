//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;

/// A folder that stands for the host's root, holding
/// `p11scope-test-host/9322/lib.so` with a relative and an absolute
/// symlink to its folder. The paths exist nowhere else, as a host path
/// seen from a container.
fn host() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let base = root.join("p11scope-test-host");
    std::fs::create_dir_all(base.join("9322")).unwrap();
    std::fs::write(base.join("9322/lib.so"), b"provider").unwrap();
    std::os::unix::fs::symlink("9322", base.join("current")).unwrap();
    std::os::unix::fs::symlink("/p11scope-test-host/9322", base.join("absolute")).unwrap();
    (dir, root)
}

fn found(lead: Lead) -> (u64, PathBuf) {
    match lead {
        Lead::File { file, path } => (file.metadata().unwrap().ino(), path),
        Lead::Missing => panic!("missing"),
        Lead::Unfollowed => panic!("unfollowed"),
    }
}

#[test]
fn a_path_that_is_only_on_the_host_leads_to_the_hosts_file() {
    let (_dir, root) = host();
    let file = std::fs::metadata(root.join("p11scope-test-host/9322/lib.so")).unwrap();
    for input in [
        "/p11scope-test-host/9322/lib.so",
        "/p11scope-test-host/current/lib.so",
        "/p11scope-test-host/absolute/lib.so",
    ] {
        let (inode, path) = found(follow_from(Path::new(input), &root));
        assert_eq!(inode, file.ino(), "{input}");
        assert_eq!(
            path,
            Path::new("/p11scope-test-host/9322/lib.so"),
            "{input}"
        );
    }
}

#[test]
fn a_symlink_here_leads_to_its_file_without_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(root.join("lib.so.1"), b"provider").unwrap();
    std::os::unix::fs::symlink("lib.so.1", root.join("lib.so")).unwrap();
    let (_, path) = found(follow_from(&root.join("lib.so"), Path::new("/nonexistent")));
    assert_eq!(path, root.join("lib.so.1"));
}

#[test]
fn a_file_nowhere_and_a_host_that_cannot_be_read_differ() {
    let (_dir, root) = host();
    let absent = Path::new("/p11scope-test-host/9057/lib.so");
    assert!(matches!(follow_from(absent, &root), Lead::Missing));
    let no_root = root.join("p11scope-test-host/9322/lib.so");
    assert!(matches!(follow_from(absent, &no_root), Lead::Unfollowed));
}

fn unused(input: &str, lead: Lead, in_use: &[(&str, &str)], partial: bool) -> Unused {
    Unused {
        input: input.into(),
        lead,
        in_use: in_use
            .iter()
            .map(|(path, name)| (PathBuf::from(path), (*name).to_string()))
            .collect(),
        partial,
    }
}

#[test]
fn the_lines_name_the_input_and_the_file_in_use() {
    let old = "/snap/firefox/9057/libsoftokn3.so";
    let new = "/snap/firefox/9322/libsoftokn3.so";
    let one = unused(old, Lead::Missing, &[(new, "firefox")], false);
    assert_eq!(
        one.waiting_line(),
        format!(
            "p11scope: --module {old}: no process uses this file yet (there is no such file); \
             waiting; in use is {new} (firefox)"
        )
    );
    assert_eq!(
        one.summary_line(),
        format!(
            "--module {old}: no process used this file (there is no such file); \
             in use is {new} (firefox)"
        )
    );
    assert_eq!(
        next_step(&[one]),
        format!("no process used the --module file, next: run again with --module {new}")
    );
}

#[test]
fn the_lines_say_when_a_path_is_not_followed_or_not_all_was_read() {
    let one = unused("/a/lib.so", Lead::Unfollowed, &[], false);
    assert_eq!(
        one.waiting_line(),
        "p11scope: --module /a/lib.so: no process uses this file yet \
         (p11scope cannot follow this path from here); waiting"
    );
    assert!(next_step(&[one]).contains("check the path"));
    let one = unused("/a/lib.so", Lead::Missing, &[], true);
    assert!(
        one.summary_line()
            .starts_with("--module /a/lib.so: no process that p11scope read used this file"),
        "{}",
        one.summary_line()
    );
}

#[test]
fn a_line_names_two_files_and_counts_the_rest_and_hides_controls() {
    let files = [
        ("/1/lib.so", "a\u{1b}b"),
        ("/2/lib.so", "c"),
        ("/3/lib.so", "d"),
    ];
    let line = unused("/a/lib.so", Lead::Missing, &files, false).summary_line();
    assert!(line.contains("/1/lib.so (a"), "{line}");
    assert!(!line.contains('\u{1b}'), "{line}");
    assert!(line.ends_with("and /2/lib.so (c) and 1 more"), "{line}");
}

#[test]
fn only_inputs_no_process_has_are_unused() {
    let inputs = [PathBuf::from("/a/lib.so"), PathBuf::from("/b/lib.so")];
    let sightings = Sightings::default();
    let from_a_scan = sightings.clone();
    from_a_scan.used(&inputs[0]);
    from_a_scan.same_name(&inputs[1], &inputs[0], std::process::id());
    let unused = sightings.unused(&inputs);
    assert_eq!(unused.len(), 1);
    assert_eq!(unused[0].input, inputs[1]);
    assert!(
        unused[0].summary_line().contains("; in use is /a/lib.so ("),
        "{}",
        unused[0].summary_line()
    );
}
