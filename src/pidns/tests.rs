//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/pidns.rs

use super::*;
use scopekit_procfs::status::{nspid_is_container_init, parse_nspid};

fn with(observer: ObserverPidNs) -> PidNumbering {
    PidNumbering {
        observer,
        proc_view: ProcView::Own,
    }
}

fn foreign_proc() -> PidNumbering {
    PidNumbering {
        observer: ObserverPidNs::Initial,
        proc_view: ProcView::Foreign("/proc/self: No such file or directory".into()),
    }
}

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

/// DR-K8S-5: a nested observer with its own `/proc` that found zero
/// modules refuses by name — host processes are not visible, so the
/// empty result cannot mean "nothing uses PKCS#11" — instead of
/// exiting 0 over an empty view. Modules found proceed (they are
/// in-namespace data, already warned about); so does every
/// numbering where host invisibility cannot be named.
#[test]
fn a_nested_observer_without_host_view_refuses_an_empty_capture_by_name() {
    let nested_own = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    };
    let error = refuse_nested_empty_capture(&nested_own, "a --system capture", true, None)
        .expect_err("nested observer, own /proc, zero modules must refuse");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing a --system capture:"),
        "{text}"
    );
    assert!(text.contains("host processes are not visible"), "{text}");
    assert!(text.contains("hostPID"), "{text}");
    // Modules found: in-namespace data proceeds.
    refuse_nested_empty_capture(&nested_own, "a --system capture", false, None)
        .expect("modules found proceed");
    // Every other numbering proceeds: nothing to name.
    for (name, numbering) in [
        ("agreeing", PidNumbering::agreeing()),
        (
            "nested with a foreign /proc",
            PidNumbering {
                observer: ObserverPidNs::Nested,
                proc_view: ProcView::Foreign("/proc/self: gone".into()),
            },
        ),
        (
            "unknown observer",
            PidNumbering {
                observer: ObserverPidNs::Unknown("gone".into()),
                proc_view: ProcView::Own,
            },
        ),
        (
            "initial observer with a foreign /proc",
            PidNumbering {
                observer: ObserverPidNs::Initial,
                proc_view: ProcView::Foreign("/proc/self: gone".into()),
            },
        ),
    ] {
        refuse_nested_empty_capture(&numbering, "a --system capture", true, None)
            .unwrap_or_else(|error| panic!("{name} with zero modules proceeds: {error:#}"));
    }
}

/// The nested refusal returns before the found-but-refused line
/// runs, so nothing is named below it; it still must not claim
/// nothing was found. It refuses on countable modules, not found ones.
#[test]
fn nested_empty_refusal_says_countable_not_missing() {
    let nested_own = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    };
    let error = refuse_nested_empty_capture(&nested_own, "a --system capture", true, None)
        .expect_err("nested observer, own /proc, zero modules must refuse");
    let text = format!("{error:#}");
    assert!(text.contains("no countable modules"), "{text}");
    assert!(!text.contains("found no PKCS#11 modules"), "{text}");
}

#[test]
fn nested_empty_refusal_names_nested_node_and_cgroup_remedy() {
    let nested_own = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    };
    let error = refuse_nested_empty_capture(&nested_own, "a --system capture", true, None)
        .expect_err("nested observer, own /proc, zero modules must refuse");
    let text = format!("{error:#}");
    assert!(text.contains("--cgroup"), "{text}");
    assert!(text.contains("workload pod"), "{text}");
    assert!(text.contains("kind"), "{text}");
    assert!(text.contains("hostPID"), "{text}");
    assert!(text.contains("host processes are not visible"), "{text}");
    assert!(!text.contains('\n'), "the refusal stays one line: {text}");
}

/// Twin 1: the refusal names the scan-unavailable reason it holds,
/// on the same single line.
#[test]
fn nested_empty_refusal_names_the_scan_unavailable_reason() {
    let nested_own = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    };
    let error = refuse_nested_empty_capture(
        &nested_own,
        "a --cgroup capture",
        true,
        Some(NestedEmptyGap::ScanUnavailable("ptrace")),
    )
    .expect_err("nested observer, own /proc, zero modules must refuse");
    let text = format!("{error:#}");
    assert!(
        text.contains("; gap: memory scan unavailable: ptrace"),
        "{text}"
    );
    assert!(!text.contains('\n'), "the refusal stays one line: {text}");
}

/// Twin 2: the refusal names one classified plan gap — subject and
/// reason — on the same single line.
#[test]
fn nested_empty_refusal_names_the_plan_gap() {
    let nested_own = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    };
    let error = refuse_nested_empty_capture(
        &nested_own,
        "a --cgroup capture",
        true,
        Some(NestedEmptyGap::PlanGap {
            subject: "leaf.scope",
            reason: "cgroup.procs could not be read (EACCES)",
        }),
    )
    .expect_err("nested observer, own /proc, zero modules must refuse");
    let text = format!("{error:#}");
    assert!(
        text.contains("; gap: leaf.scope: cgroup.procs could not be read (EACCES)"),
        "{text}"
    );
    assert!(!text.contains('\n'), "the refusal stays one line: {text}");
}

/// No gap held, no gap named: scopes the emptiness proof never
/// covers keep the unnamed refusal byte for byte.
#[test]
fn nested_empty_refusal_without_a_gap_names_nothing() {
    let nested_own = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    };
    let error = refuse_nested_empty_capture(&nested_own, "a --cgroup capture", true, None)
        .expect_err("nested observer, own /proc, zero modules must refuse");
    let text = format!("{error:#}");
    assert!(!text.contains("; gap:"), "{text}");
}

/// Gap bytes are target-controlled: controls escape so the
/// refusal cannot break its single line.
#[test]
fn nested_empty_refusal_escapes_gap_controls_to_one_line() {
    let nested_own = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    };
    let error = refuse_nested_empty_capture(
        &nested_own,
        "a --cgroup capture",
        true,
        Some(NestedEmptyGap::PlanGap {
            subject: "a\nb",
            reason: "x\ty",
        }),
    )
    .expect_err("nested observer, own /proc, zero modules must refuse");
    let text = format!("{error:#}");
    assert!(!text.contains('\n'), "the refusal stays one line: {text}");
    assert!(!text.contains('\t'), "no raw tab survives: {text}");
    assert!(text.contains("; gap: a\\nb: x\\ty"), "{text}");
}

#[test]
fn pid_scope_is_allowed_only_in_the_initial_namespace() {
    assert!(require_numbering_agrees(&with(ObserverPidNs::Initial), "--pid 7").is_ok());
    for observed in [
        ObserverPidNs::Nested,
        ObserverPidNs::Unknown("/proc/self/ns/pid: gone".into()),
    ] {
        let error = require_numbering_agrees(&with(observed), "--pid 7")
            .expect_err("a PID scope outside the initial namespace is refused");
        let text = format!("{error:#}");
        assert!(
            text.starts_with("pid-namespace-mismatch: refusing --pid 7: "),
            "{text}"
        );
        assert!(text.contains("--cgroup"), "{text}");
        assert!(text.contains("initial PID namespace"), "{text}");
    }
    let unknown = require_numbering_agrees(
        &with(ObserverPidNs::Unknown("/proc/self/ns/pid: gone".into())),
        "run",
    )
    .unwrap_err();
    assert!(format!("{unknown:#}").contains("(/proc/self/ns/pid: gone)"));
}

#[test]
fn evidence_names_both_numberings() {
    let nested = PidNamespaceEvidence::of(&with(ObserverPidNs::Nested));
    assert_eq!(
        serde_json::to_value(nested).unwrap(),
        serde_json::json!({"observer": "nested", "kernel_pids": "initial", "proc_pids": "observer"})
    );
    assert!(!nested.numbering_agrees());
    assert!(PidNamespaceEvidence::of(&with(ObserverPidNs::Initial)).numbering_agrees());
    assert!(
        !PidNamespaceEvidence::of(&with(ObserverPidNs::Unknown(String::new()))).numbering_agrees()
    );
}

#[test]
fn only_a_mismatched_observer_warns() {
    assert_eq!(nested_warning(&with(ObserverPidNs::Initial)), None);
    let warning = nested_warning(&with(ObserverPidNs::Nested)).unwrap();
    assert!(warning.contains("PID namespace is nested"), "{warning}");
    assert!(warning.contains("pid_namespace"), "{warning}");
    assert!(nested_warning(&with(ObserverPidNs::Unknown("x".into()))).is_some());
    // DR-RETRO-PIDNS-2 (review 4): the blind spot is stated whole, and
    // the warning does not promise inventory an `exact` it never has.
    assert!(
        warning.contains("host's, for a nested observer) are invisible"),
        "{warning}"
    );
    assert!(
        warning.contains("an inventory carries a pid namespace gap"),
        "{warning}"
    );
    assert!(
        !warning.contains("a capture's observation is never exact"),
        "{warning}"
    );
    assert!(
        nested_warning(&foreign_proc())
            .unwrap()
            .contains("/proc numbers processes as foreign")
    );
}

fn status(nspid: &str) -> std::io::Result<String> {
    Ok(format!(
        "Name:\tp11scope\nTgid:\t42\nPid:\t42\nNSpid:{nspid}\n"
    ))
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

#[test]
fn nspid_parses_levels_and_detects_container_init() {
    assert_eq!(
        parse_nspid("Name:\ttini\nNSpid:\t5000\t1\n"),
        Some(vec![5000, 1])
    );
    assert_eq!(parse_nspid("Name:\tsh\nNSpid:\t900\n"), Some(vec![900]));
    assert_eq!(
        parse_nspid("Name:\tsh\nNSpid:\t900\t42\n"),
        Some(vec![900, 42])
    );
    assert_eq!(parse_nspid("Name:\tsh\n"), None);
    assert_eq!(parse_nspid("Name:\tsh\nNSpid:\n"), None);
    assert_eq!(parse_nspid("Name:\tsh\nNSpid:\tnope\n"), None);
    assert!(
        nspid_is_container_init(&[5000, 1]),
        "innermost NSpid 1 is a container init"
    );
    assert!(!nspid_is_container_init(&[900]));
    assert!(!nspid_is_container_init(&[900, 42]));
    assert!(
        !nspid_is_container_init(&[1]),
        "the observer's own pid 1 is caught by number"
    );
}

/// A foreign `/proc` under an initial observer is a mismatch: refused
/// for a PID scope by name, never agreeing, published as `foreign`, and
/// a scope-level inventory gap.
#[test]
fn a_foreign_proc_under_an_initial_observer_is_a_mismatch() {
    let numbering = foreign_proc();
    assert!(!numbering.agrees());
    assert!(PidNumbering::agreeing().agrees());
    let error = require_numbering_agrees(&numbering, "--pid 7").unwrap_err();
    let text = format!("{error:#}");
    assert!(
        text.starts_with("pid-namespace-mismatch: refusing --pid 7: the mounted /proc"),
        "{text}"
    );
    assert!(text.contains("nsenter -m"), "{text}");
    // nsenter -m without -p, measured: /proc/self/ns/pid is ENOENT too,
    // so the observer reads unknown; the message still names /proc.
    let both = PidNumbering {
        observer: ObserverPidNs::Unknown("/proc/self/ns/pid: ENOENT".into()),
        proc_view: ProcView::Foreign("/proc/self: ENOENT".into()),
    };
    let text = format!(
        "{:#}",
        require_numbering_agrees(&both, "--pid 7").unwrap_err()
    );
    assert!(
        text.contains("refusing --pid 7: the mounted /proc"),
        "{text}"
    );
    let evidence = PidNamespaceEvidence::of(&numbering);
    assert_eq!(
        serde_json::to_value(evidence).unwrap(),
        serde_json::json!({"observer": "initial", "kernel_pids": "initial", "proc_pids": "foreign"})
    );
    assert!(evidence.observer_is_initial());
    assert!(!evidence.proc_is_own());
    assert!(!evidence.numbering_agrees());
    assert_eq!(numbering_gap(&PidNumbering::agreeing()), None);
    let (subject, reason) = numbering_gap(&numbering).unwrap();
    assert_eq!(subject, "pid namespace");
    assert!(reason.contains("/proc numbering foreign"), "{reason}");
    let (_, nested_reason) = numbering_gap(&with(ObserverPidNs::Nested)).unwrap();
    assert!(
        nested_reason
            .contains("(the host's, for a nested observer) are invisible to the /proc scan"),
        "{nested_reason}"
    );
    assert!(
        nested_reason.contains("never discovered"),
        "{nested_reason}"
    );
}

/// DR-RETRO-PIDNS-2: a `/proc` with no entry for this observer refuses
/// every scope by name; a foreign but serving `/proc` refuses none here.
#[test]
fn an_unserved_proc_refuses_every_capture_by_name() {
    let unserved = PidNumbering {
        observer: ObserverPidNs::Unknown("/proc/self/ns/pid: ENOENT".into()),
        proc_view: ProcView::Unserved("/proc/self: ENOENT".into()),
    };
    let error = require_self_served(&unserved, "a --system capture").unwrap_err();
    assert!(error.is::<NumberingMismatch>());
    let text = format!("{error:#}");
    assert!(
        text.starts_with(
            "pid-namespace-mismatch: refusing a --system capture: the mounted /proc has no \
                 entry for this observer (/proc/self: ENOENT;"
        ),
        "{text}"
    );
    assert!(text.contains("uretprobe self-probe"), "{text}");
    assert!(!text.contains("--allow-uretprobe"), "{text}");
    assert!(!unserved.agrees());
    assert!(require_self_served(&foreign_proc(), "a --system capture").is_ok());
    assert!(require_self_served(&PidNumbering::agreeing(), "a --system capture").is_ok());
    assert!(require_self_served(&with(ObserverPidNs::Nested), "a --system capture").is_ok());
    // A PID scope names the /proc mismatch either way.
    let text = format!(
        "{:#}",
        require_numbering_agrees(&unserved, "--pid 7").unwrap_err()
    );
    assert!(
        text.contains("refusing --pid 7: the mounted /proc"),
        "{text}"
    );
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
    let source = crate::test_support::split_sources::read("src/pidns.rs");
    let body = source
        .split_once("pub fn numbering() -> &'static PidNumbering {")
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    assert!(
            body.contains(
                "NUMBERING.get_or_init(|| numbering_from(observer().clone(), std::path::Path::new(\"/proc\")))"
            ),
            "{body}"
        );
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

/// The visible-PID lister reads directory names only: digits that
/// parse become PIDs, everything else is skipped, and an unreadable
/// directory is `None` (never a partial count).
#[test]
fn visible_pids_list_exactly_the_numeric_entries() {
    let dir = tempfile::tempdir().expect("a scope directory");
    for name in ["1", "42", "007", "self", "sys", "1x", "4294967296"] {
        std::fs::create_dir(dir.path().join(name)).expect("a fixture entry");
    }
    let mut pids = visible_pids_at(dir.path()).expect("a listable fixture");
    pids.sort_unstable();
    assert_eq!(pids, vec![1, 7, 42]);
    assert_eq!(visible_pids_at(&dir.path().join("missing")), None);
}

fn nested_own() -> PidNumbering {
    PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Own,
    }
}

/// `docker run` without `--pid=host`, observer plus init: only the
/// container is visible, so the start warning names `--pid=host`.
#[test]
fn a_nested_observer_seeing_only_itself_and_init_warns_container_only() {
    let warning =
        container_only_warning(&nested_own(), &[1, 999], 999).expect("observer plus init warns");
    assert!(
        warning.contains("only this container is visible"),
        "{warning}"
    );
    assert!(warning.contains("--pid=host"), "{warning}");
}

/// `docker run` without `--pid=host`, observer as the only process
/// (or its own init): nothing else visible still warns.
#[test]
fn a_nested_observer_seeing_only_itself_warns_container_only() {
    for (visible, own) in [(vec![7], 7), (vec![1], 1)] {
        let warning =
            container_only_warning(&nested_own(), &visible, own).expect("a lone observer warns");
        assert!(
            warning.contains("only this container is visible"),
            "{warning}"
        );
        assert!(warning.contains("--pid=host"), "{warning}");
    }
}

/// A kind node shows other processes: its guidance stays the nested
/// warning and the kept refusals, never the container-only line.
/// An initial observer, a foreign `/proc`, an unreadable namespace
/// and a view that hides the observer itself stay silent too.
#[test]
fn other_processes_visible_or_no_proven_nesting_stays_silent() {
    let foreign = PidNumbering {
        observer: ObserverPidNs::Nested,
        proc_view: ProcView::Foreign("/proc/self: gone".into()),
    };
    let unknown = PidNumbering {
        observer: ObserverPidNs::Unknown("gone".into()),
        proc_view: ProcView::Own,
    };
    for (name, numbering, visible, own) in [
        ("kind-like", nested_own(), vec![1, 42, 999], 999),
        ("initial", PidNumbering::agreeing(), vec![1, 999], 999),
        ("foreign proc", foreign, vec![1, 999], 999),
        ("unknown observer", unknown, vec![1, 999], 999),
        ("self not listed", nested_own(), vec![1], 999),
        ("empty view", nested_own(), vec![], 999),
    ] {
        assert_eq!(
            container_only_warning(&numbering, &visible, own),
            None,
            "{name} stays silent"
        );
    }
    // The live read on a test host (initial, many processes) is silent.
    assert_eq!(container_only_warning_live(numbering()), None);
}
