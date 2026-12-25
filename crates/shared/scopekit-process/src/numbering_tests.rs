//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether process numbers mean the same here as for the kernel.

use super::*;

#[test]
fn the_initial_inode_is_the_kernel_abi_constant() {
    // include/linux/proc_ns.h: PROC_PID_INIT_INO = 0xEFFFFFFCU.
    assert_eq!(INIT_PID_NS_INODE, 4_026_531_836);
}

fn link(inode: u64) -> std::io::Result<String> {
    Ok(format!("pid:[{inode}]"))
}

#[test]
fn only_the_initial_inode_classifies_initial() {
    assert_eq!(classify(link(INIT_PID_NS_INODE)), ObserverPidNs::Initial);
    for inode in [
        0,
        1,
        INIT_PID_NS_INODE - 1,
        INIT_PID_NS_INODE + 1,
        4_026_532_196,
        u64::MAX,
    ] {
        assert_eq!(classify(link(inode)), ObserverPidNs::Nested, "{inode}");
    }
}

#[test]
fn an_unreadable_namespace_is_unknown_never_initial() {
    let error = std::io::Error::from_raw_os_error(libc::EACCES);
    let observed = classify(Err(error));
    assert!(matches!(&observed, ObserverPidNs::Unknown(why) if why.contains("/proc/self/ns/pid")));
    assert!(!observed.numbering_agrees());
    assert_eq!(observed.label(), "unknown");
}

/// Only the exact `pid:[<decimal>]` shape is a PID namespace; another
/// namespace type, a bare inode, or a padded/garbled form is unknown,
/// even when it carries the initial inode.
#[test]
fn a_link_that_is_not_a_pid_namespace_is_unknown() {
    for text in [
        "",
        "4026531836",
        "net:[4026531836]",
        "pid_for_children:[4026531836]",
        "pid:[]",
        "pid:[4026531836",
        "pid:4026531836]",
        "pid:[ 4026531836]",
        "pid:[4026531836] ",
        "pid:[+4026531836]",
        "pid:[0x4026531836]",
        "pid:[18446744073709551616]",
        "pid:[4026531836]\n",
    ] {
        let observed = classify(Ok(text.to_string()));
        assert!(
            matches!(&observed, ObserverPidNs::Unknown(why) if why.contains("unexpected link")),
            "{text:?} -> {observed:?}"
        );
    }
}

#[test]
fn labels_are_the_published_closed_set() {
    assert_eq!(ObserverPidNs::Initial.label(), "initial");
    assert_eq!(ObserverPidNs::Nested.label(), "nested");
    assert_eq!(ObserverPidNs::Unknown(String::new()).label(), "unknown");
    assert!(ObserverPidNs::Initial.numbering_agrees());
    assert!(!ObserverPidNs::Nested.numbering_agrees());
}

/// M1 (review): `/proc` must be this namespace's own instance. Only
/// `/proc/self` = `getpid()` with `NSpid` exactly `getpid()` is own.
#[test]
fn only_this_namespaces_own_proc_classifies_own() {
    let own = |link: &str, nspid: &str| classify_proc_view(42, Ok(link.into()), status(nspid));
    assert_eq!(own("42", "\t42"), ProcView::Own);
    assert_eq!(own("42", " 42 "), ProcView::Own);
    for (link, nspid, why) in [
        // nsenter -m without -p: our PID in a container's /proc names
        // some other process; /proc/self resolves elsewhere or nowhere.
        ("7", "\t7", "/proc/self names pid"),
        // unshare --pid without --mount-proc: the host's /proc numbers
        // us from an ancestor namespace.
        ("42", "\t3026492\t42", "NSpid is"),
        ("42", "\t42\t1", "NSpid is"),
        ("42", "\t43", "NSpid is"),
        ("42", "", "NSpid is"),
        ("042", "\t42", "/proc/self names pid"),
        ("", "\t42", "/proc/self names pid"),
    ] {
        let view = own(link, nspid);
        assert!(
            matches!(&view, ProcView::Foreign(text) if text.contains(why)),
            "{link:?}/{nspid:?} -> {view:?}"
        );
    }
    let missing = classify_proc_view(
        42,
        Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        status("\t42"),
    );
    assert!(matches!(&missing, ProcView::Unserved(text) if text.starts_with("/proc/self:")));
    assert_eq!(missing.label(), "foreign");
    let gone = classify_proc_view(
        42,
        Ok("42".into()),
        Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
    );
    assert!(matches!(&gone, ProcView::Foreign(text) if text.starts_with("/proc/42/status:")));
    let no_nspid = classify_proc_view(42, Ok("42".into()), Ok("Name:\tx\nPid:\t42\n".into()));
    assert!(matches!(&no_nspid, ProcView::Foreign(text) if text.contains("no NSpid")));
    assert_eq!(ProcView::Own.label(), "observer");
    assert_eq!(ProcView::Foreign(String::new()).label(), "foreign");
}

/// DR-RETRO-PIDNS-1 (review P5): the composed numbering reads the
/// mounted procfs; a `/proc` that numbers this process elsewhere makes
/// it foreign even under an initial observer.
#[test]
fn the_numbering_composes_the_mounted_procs_view() {
    let own = std::process::id().to_string();
    let root = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(&own, root.path().join("self")).unwrap();
    std::fs::create_dir(root.path().join(&own)).unwrap();
    std::fs::write(
        root.path().join(&own).join("status"),
        format!("Name:\tp11scope\nNSpid:\t{own}\n"),
    )
    .unwrap();
    assert!(numbering_from(ObserverPidNs::Initial, root.path()).agrees());
    // The host's /proc under `unshare --pid` without `--mount-proc`.
    std::fs::write(
        root.path().join(&own).join("status"),
        format!("Name:\tp11scope\nNSpid:\t3026492\t{own}\n"),
    )
    .unwrap();
    let foreign = numbering_from(ObserverPidNs::Initial, root.path());
    assert!(matches!(&foreign.proc_view, ProcView::Foreign(why) if why.contains("NSpid")));
    assert!(!foreign.agrees());
    // A procfs with no entry for this process.
    let empty = tempfile::tempdir().unwrap();
    let unserved = numbering_from(ObserverPidNs::Initial, empty.path());
    assert!(matches!(&unserved.proc_view, ProcView::Unserved(_)));
    // `numbering()` is that composition over the real mount.
    assert_eq!(
        numbering(),
        &numbering_from(observer().clone(), std::path::Path::new("/proc"))
    );
}

/// The seam is per thread and restores the real answer.
#[test]
fn the_test_seam_injects_on_this_thread_only() {
    let real = numbering().clone();
    test_seam::with_numbering(test_seam::nested(), || {
        assert_eq!(numbering(), &test_seam::nested());
        let other = real.clone();
        std::thread::spawn(move || assert_eq!(numbering(), &other))
            .join()
            .unwrap();
    });
    assert_eq!(numbering(), &real);
}

/// The live read: the test runner's own link is a PID namespace link,
/// and, where PID 1's link is readable (root), it is the same namespace.
#[test]
fn the_live_read_is_a_pid_namespace_link() {
    let ours = read_own_pidns_link().expect("own pid namespace link is readable");
    assert!(parse_pid_ns_link(&ours).is_some(), "{ours}");
    assert_eq!(observer(), &classify(Ok(ours.clone())));
    // The test runner reads its own /proc (no nsenter -m, no stale mount).
    assert_eq!(
        read_proc_view_at(std::path::Path::new("/proc")),
        ProcView::Own
    );
    // Unprivileged, the denied magic link reads back as an empty string
    // on 7.0 (measured), which is exactly why only a parsed link counts.
    if let Ok(init) = std::fs::read_link("/proc/1/ns/pid")
        && parse_pid_ns_link(&init.to_string_lossy()).is_some()
    {
        assert_eq!(
            ours,
            init.to_string_lossy(),
            "/proc/1 shares this namespace"
        );
    }
}

fn status(nspid: &str) -> std::io::Result<String> {
    Ok(format!(
        "Name:\tp11scope\nTgid:\t42\nPid:\t42\nNSpid:{nspid}\n"
    ))
}
