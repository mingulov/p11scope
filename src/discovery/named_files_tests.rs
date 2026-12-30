//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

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

fn unused(input: &str, lead: Lead, in_use: &[(&str, &str)]) -> Unused {
    Unused {
        input: input.into(),
        lead,
        in_use: in_use
            .iter()
            .map(|(path, name)| (PathBuf::from(path), (*name).to_string()))
            .collect(),
    }
}

#[test]
fn the_lines_name_the_input_and_the_file_in_use() {
    let old = "/snap/firefox/9057/libsoftokn3.so";
    let new = "/snap/firefox/9322/libsoftokn3.so";
    let one = unused(old, Lead::Missing, &[(new, "firefox")]);
    assert_eq!(
        one.waiting_line(),
        format!(
            "p11scope: --module {old}: no process that p11scope read uses this file yet (there is no such file); \
             waiting; in use is {new} (firefox)"
        )
    );
    assert_eq!(
        one.summary_line(),
        format!(
            "--module {old}: no process that p11scope read used this file (there is no such file); \
             in use is {new} (firefox)"
        )
    );
    assert_eq!(
        next_step(&[one]),
        format!(
            "no process that p11scope read used the --module file, next: run again with --module {new}"
        )
    );
}

#[test]
fn the_lines_say_when_a_path_is_not_followed() {
    let one = unused("/a/lib.so", Lead::Unfollowed, &[]);
    assert_eq!(
        one.waiting_line(),
        "p11scope: --module /a/lib.so: no process that p11scope read uses this file yet \
         (p11scope cannot follow this path from here); waiting"
    );
    assert!(next_step(&[one]).contains("check the path"));
}

#[test]
fn a_line_names_two_files_and_counts_the_rest_and_hides_controls() {
    let files = [
        ("/1/lib.so", "a\u{1b}b"),
        ("/2/lib.so", "c"),
        ("/3/lib.so", "d"),
    ];
    let line = unused("/a/lib.so", Lead::Missing, &files).summary_line();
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

/// `unmatched` for listed modules, with nothing seen by a scan.
fn listed_against(hints: &[PathBuf], modules: &[(u32, String, (u64, u64), u64)]) -> Vec<String> {
    let listed = modules.iter().map(|(_, path, _, inode)| {
        (
            path.as_str(),
            crate::discovery::named_files::ListedFile::Ino(*inode),
        )
    });
    unmatched(&Sightings::default(), hints, listed)
}

/// The O-Module case: a typo'd `--module` path matches no mapped file
/// and is reported back verbatim, in operator order.
#[test]
fn module_match_typo_reports_the_input() {
    use std::path::PathBuf;
    let dir = tempfile::tempdir().unwrap();
    let unrelated = dir.path().join("libunrelated.so.1");
    std::fs::write(&unrelated, b"fake-other").unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let other_ino = std::fs::metadata(&unrelated).unwrap().ino();
    let modules = vec![(
        7u32,
        "/opt/libreal.so".to_string(),
        (8, 1),
        other_ino.wrapping_add(1),
    )];
    let unmatched = listed_against(
        &[
            PathBuf::from("/nonexistent/pkcs11.so"),
            PathBuf::from("/opt/libreal.so"),
            unrelated.clone(),
        ],
        &modules,
    );
    assert_eq!(
        unmatched,
        vec![
            "/nonexistent/pkcs11.so".to_string(),
            unrelated.display().to_string()
        ]
    );
}

/// Inode numbers repeat between file systems: a watched library elsewhere that
/// has the number of the named file is not the named file.
#[test]
fn module_match_needs_more_than_the_inode_number() {
    let dir = tempfile::tempdir().unwrap();
    let named = dir.path().join("libnamed.so");
    std::fs::write(&named, b"named").unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let inode = std::fs::metadata(&named).unwrap().ino();
    let modules = vec![(7u32, "/opt/libother.so".to_string(), (4000, 4000), inode)];
    assert_eq!(
        listed_against(std::slice::from_ref(&named), &modules),
        vec![named.display().to_string()]
    );
}

/// `--module` hints stay usable for
/// container targets the observer cannot open: a verbatim target-view
/// path match counts even when the input resolves to nothing here.
#[test]
fn module_match_verbatim_path_matches_without_observer_open() {
    use std::path::PathBuf;
    let spelling = "/proc/123/root/usr/lib/libcontainer-only.so".to_string();
    assert!(
        std::fs::metadata(&spelling).is_err(),
        "the fixture spelling must stay unopenable"
    );
    let modules = vec![(7u32, spelling.clone(), (8, 1), 100u64)];
    let unmatched = listed_against(&[PathBuf::from(&spelling)], &modules);
    assert!(
        unmatched.is_empty(),
        "verbatim path match counts: {unmatched:?}"
    );
}

/// A `--module` input naming the discovered file through another
/// spelling (versioned `.so` link) matches by inode, like the scan's
/// narrowing.
#[test]
fn module_match_inode_alias_matches() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("libalias.so.1");
    std::fs::write(&target, b"fake-provider").unwrap();
    let link = dir.path().join("libalias.so");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let ino = std::fs::metadata(&target).unwrap().ino();
    let modules = vec![(7u32, target.display().to_string(), (8, 1), ino)];
    let unmatched = listed_against(std::slice::from_ref(&link), &modules);
    assert!(unmatched.is_empty(), "inode alias matches: {unmatched:?}");
}

/// Verbatim spelling wins over a rotated inode: scan-time narrowing
/// admits by target-view path equality, so an input that named the
/// discovered path matched even when the observer's current inode
/// differs (rotation is an identity concern, not a match concern).
#[test]
fn module_match_same_spelling_matches_despite_rotation() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("librotated.so.1");
    std::fs::write(&target, b"fake-new-bytes").unwrap();
    let ino = std::fs::metadata(&target).unwrap().ino();
    let modules = vec![(
        7u32,
        target.display().to_string(),
        (8, 1),
        ino.wrapping_add(1),
    )];
    let unmatched = listed_against(std::slice::from_ref(&target), &modules);
    assert!(
        unmatched.is_empty(),
        "verbatim path match counts: {unmatched:?}"
    );
}
#[test]
fn module_match_nothing_declared_matches_nothing() {
    let modules = vec![(7u32, "/opt/liba.so".to_string(), (8, 1), 100u64)];
    let unmatched = listed_against(&[], &modules);
    assert!(unmatched.is_empty());
}

/// A `--module` hint naming a provider the scan published with the
/// kernel's ` (deleted)` suffix (replaced mid-capture, still-mapped
/// copy admitted) matches at evidence time: the suffix strips on
/// the module side, mirroring the scan's narrowing. The replacement
/// file carries a new inode (the common case), so the stripped
/// path leg alone must match.
#[test]
fn deleted_mapping_module_matches_its_hint() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let hint = dir.path().join("libreplaced.so.1");
    std::fs::write(&hint, b"fake-replacement").unwrap();
    let ino = std::fs::metadata(&hint).unwrap().ino();
    let modules = vec![(
        7u32,
        format!("{} (deleted)", hint.display()),
        (8, 1),
        ino.wrapping_add(1),
    )];
    let unmatched = listed_against(std::slice::from_ref(&hint), &modules);
    assert!(
        unmatched.is_empty(),
        "the scan matched this hint (deleted leg); evidence must agree: {unmatched:?}"
    );
}

/// The strip is module-side and exact: a ` (deleted)` published
/// path for another file never matches this hint.
#[test]
fn deleted_mapping_module_rejects_another_files_hint() {
    use std::path::PathBuf;
    let modules = vec![(
        7u32,
        "/opt/libother.so.1 (deleted)".to_string(),
        (8, 1),
        100u64,
    )];
    let unmatched = listed_against(&[PathBuf::from("/opt/liba.so")], &modules);
    assert_eq!(unmatched, vec!["/opt/liba.so".to_string()]);
}
