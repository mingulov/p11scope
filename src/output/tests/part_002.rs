
#[test]
fn both_sinks_reject_parent_components_without_touching_target() {
    let dir = private_tempdir();
    let safe = dir.path().join("safe");
    let protected = dir.path().join("protected");
    std::fs::create_dir(&safe).unwrap();
    std::fs::create_dir(&protected).unwrap();
    let target = protected.join("trace.log");
    std::fs::write(&target, b"do not touch").unwrap();
    let path = safe.join("../protected/trace.log");

    assert!(AtomicFile::create(&path).is_err());
    assert!(create_private_stream(&path).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"do not touch");
}

#[test]
fn output_refuses_a_group_or_world_writable_ancestor() {
    let dir = private_tempdir();
    let ancestor = dir.path().join("ancestor");
    std::fs::create_dir(&ancestor).unwrap();
    let path = ancestor.join("observed.json");

    for mode in [0o775, 0o707] {
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = AtomicFile::create(&path)
            .err()
            .expect("writable ancestor must refuse");
        assert!(error.contains("ancestor"), "{error}");
        assert!(error.contains("untrusted"), "{error}");
        let error = create_private_stream(&path).unwrap_err();
        assert!(error.contains("ancestor"), "{error}");
        assert!(error.contains("untrusted"), "{error}");
    }

    std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(AtomicFile::create(&path).unwrap());
    drop(create_private_stream(&ancestor.join("trace.log")).unwrap());

    std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o1707)).unwrap();
    drop(AtomicFile::create(&ancestor.join("sticky.json")).unwrap());
    drop(create_private_stream(&ancestor.join("sticky.log")).unwrap());
}

/// M-4 (hint text only; the policy is unchanged): Ubuntu's default
/// umask 0002 makes every user directory 0775, so `sudo p11scope ...
/// -o ~/captures/p.json` is refused. The refusal must say why (group-
/// writable without the sticky bit: another user could swap the report)
/// and how to fix it, not just "untrusted: writable".
#[test]
fn a_writable_ancestor_refusal_says_why_and_how_to_fix_it() {
    let dir = private_tempdir();
    let captures = dir.path().join("captures");
    std::fs::create_dir(&captures).unwrap();
    for (mode, who) in [
        (0o775, "writable by its group"),
        (0o757, "writable by other users"),
        (0o777, "writable by its group and other users"),
    ] {
        std::fs::set_permissions(&captures, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = AtomicFile::create(&captures.join("p.json"))
            .err()
            .expect("a writable ancestor must refuse");
        assert!(error.contains("untrusted"), "{error}");
        assert!(error.contains(who), "{mode:o}: {error}");
        assert!(error.contains(&format!("mode {mode:04o}")), "{error}");
        assert!(error.contains("sticky"), "{error}");
        assert!(
            error.contains(&format!("chmod g-w,o-w {}", captures.display())),
            "{error}"
        );
    }
}

#[test]
fn root_owner_is_accepted_but_unrelated_owner_is_rejected() {
    let dir = private_tempdir();
    let root_owned = dir.path().join("root-owned");
    std::fs::create_dir(&root_owned).unwrap();
    std::fs::set_permissions(&root_owned, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = root_owned.join("root.json");

    if unsafe { libc::geteuid() } == 0 {
        let root_path = std::ffi::CString::new(root_owned.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(root_path.as_ptr(), 0, u32::MAX) }, 0);
        drop(AtomicFile::create(&path).unwrap());

        std::fs::set_permissions(&root_owned, std::fs::Permissions::from_mode(0o775)).unwrap();
        let error = AtomicFile::create(&root_owned.join("mode.json"))
            .err()
            .expect("root ownership must not waive the mode rule");
        assert!(error.contains("untrusted"), "{error}");
        std::fs::set_permissions(&root_owned, std::fs::Permissions::from_mode(0o700)).unwrap();

        let foreign = dir.path().join("foreign-owned");
        std::fs::create_dir(&foreign).unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sudo_uid = std::env::var_os("SUDO_UID")
            .and_then(|value| value.to_str().and_then(|value| value.parse::<u32>().ok()))
            .filter(|uid| *uid != 0 && *uid != u32::MAX);
        let foreign_uid = [1, 2, 3]
            .into_iter()
            .find(|uid| Some(*uid) != sudo_uid)
            .expect("a foreign fixture uid must be available");
        let foreign_path = std::ffi::CString::new(foreign.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            unsafe { libc::chown(foreign_path.as_ptr(), foreign_uid, u32::MAX) },
            0
        );
        let error = AtomicFile::create(&foreign.join("foreign.json"))
            .err()
            .expect("unrelated ownership must refuse");
        assert!(error.contains("untrusted"), "{error}");

        if let Some(sudo_uid) = sudo_uid.filter(|uid| uid_has_account(*uid)) {
            let sudo_owned = dir.path().join("sudo-owned");
            std::fs::create_dir(&sudo_owned).unwrap();
            std::fs::set_permissions(&sudo_owned, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let sudo_path = std::ffi::CString::new(sudo_owned.as_os_str().as_bytes()).unwrap();
            assert_eq!(
                unsafe { libc::chown(sudo_path.as_ptr(), sudo_uid, u32::MAX) },
                0
            );
            assert!(
                open_output_directory(&sudo_owned).is_ok(),
                "validated SUDO_UID owner must be accepted"
            );
            drop(AtomicFile::create(&sudo_owned.join("sudo.json")).unwrap());
        }
    } else {
        drop(AtomicFile::create(&path).unwrap());
    }
}

#[test]
fn sudo_output_target_hands_new_files_to_the_invoker_only_as_root_with_sudo_and_an_owned_parent()
 {
    // Healthy: root + a validated sudo pair + a parent the invoker owns.
    assert_eq!(
        sudo_output_target(0, Some((1000, 1000)), 1000),
        Some((1000, 1000))
    );
    // Failure twins: any missing condition hands nothing over.
    assert_eq!(sudo_output_target(1000, Some((1000, 1000)), 1000), None);
    assert_eq!(sudo_output_target(0, None, 1000), None);
    assert_eq!(sudo_output_target(0, Some((1000, 1000)), 0), None);
    assert_eq!(sudo_output_target(0, Some((1000, 1000)), 1001), None);
}

#[test]
fn output_owner_parsing_accepts_uid_with_optional_gid() {
    assert_eq!(parse_output_owner("1000"), Ok((1000, 1000)));
    assert_eq!(parse_output_owner("1000:1001"), Ok((1000, 1001)));
    assert_eq!(parse_output_owner("1:2"), Ok((1, 2)));
    for bad in [
        "",
        "0",
        "1000:0",
        "0:1000",
        "4294967295",
        "1000:4294967295",
        "4294967296",
        "abc",
        "10x",
        "-1",
        " 1000",
        "1000 ",
        "1000:",
        ":1000",
        ":",
        "1000:1001:5",
    ] {
        assert!(parse_output_owner(bad).is_err(), "{bad:?} must not parse");
    }
    let error = parse_output_owner("abc").unwrap_err();
    assert!(error.contains("--output-owner"), "{error}");
    assert!(error.contains("UID[:GID]"), "{error}");
}

#[test]
fn directory_owner_trust_adds_only_the_named_owner_for_root() {
    // Status-quo legs, unchanged: self, root, and the validated sudo uid.
    assert!(directory_owner_trusted(1000, 1000, None, None));
    assert!(directory_owner_trusted(0, 1000, None, None));
    assert!(directory_owner_trusted(1000, 0, Some(1000), None));
    assert!(!directory_owner_trusted(1001, 0, Some(1000), None));
    assert!(!directory_owner_trusted(1001, 1000, None, None));
    // The named leg: root only, the exact uid, the gid plays no role.
    assert!(directory_owner_trusted(1001, 0, None, Some((1001, 1001))));
    assert!(directory_owner_trusted(1001, 0, None, Some((1001, 9999))));
    assert!(!directory_owner_trusted(
        1001,
        1000,
        None,
        Some((1001, 1001))
    ));
    assert!(!directory_owner_trusted(1002, 0, None, Some((1001, 1001))));
    // Sudo and named compose: either leg trusts its own owner.
    assert!(directory_owner_trusted(
        1001,
        0,
        Some(1002),
        Some((1001, 1001))
    ));
    assert!(directory_owner_trusted(
        1002,
        0,
        Some(1002),
        Some((1001, 1001))
    ));
}

#[test]
fn handover_target_prefers_the_explicit_owner_over_sudo() {
    // The explicit flag wins over ambient sudo, root only, with no
    // parent-ownership tie: the operator named this handover.
    assert_eq!(
        handover_target(0, Some((1000, 1000)), 1000, Some((1001, 1001))),
        Some((1001, 1001))
    );
    assert_eq!(
        handover_target(0, Some((1000, 1000)), 0, Some((1001, 1001))),
        Some((1001, 1001))
    );
    assert_eq!(
        handover_target(0, None, 0, Some((1001, 1001))),
        Some((1001, 1001))
    );
    assert_eq!(
        handover_target(1000, Some((1000, 1000)), 1000, Some((1001, 1001))),
        None
    );
    // Without the flag the sudo rule is exactly as before.
    assert_eq!(
        handover_target(0, Some((1000, 1000)), 1000, None),
        Some((1000, 1000))
    );
    assert_eq!(handover_target(0, Some((1000, 1000)), 0, None), None);
    assert_eq!(handover_target(0, None, 1000, None), None);
    assert_eq!(handover_target(1000, Some((1000, 1000)), 1000, None), None);
}

/// An existing stream file under an armed handover reuses only
/// for its target owner with no aliases: a root-owned file must
/// not truncate-and-hand-over, and a hard-linked file must not
/// truncate shared bytes. Zero links is the sink's own unnamed
/// create, which must pass.
#[test]
fn handover_stream_reuse_needs_the_target_owner_and_one_link() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = private_tempdir();
    let target = 424242u32;
    // Owned by someone else: refused even though the caller owns it.
    let other = dir.path().join("other.log");
    std::fs::write(&other, b"do not touch\n").unwrap();
    let file = std::fs::File::open(&other).unwrap();
    assert_eq!(file.metadata().unwrap().uid(), unsafe { libc::geteuid() });
    let Err(refusal) = check_stream_file(&file, &other, Some(target)) else {
        panic!("a non-target-owned file must be refused under handover");
    };
    assert!(
        refusal.contains(&format!("not the handover target uid {target}")),
        "got: {refusal}"
    );
    assert_eq!(
        std::fs::read(&other).unwrap(),
        b"do not touch\n",
        "a refused file keeps its bytes"
    );
    // Owned by the target but hard-linked: refused.
    let linked = dir.path().join("linked.log");
    std::fs::write(&linked, b"do not touch\n").unwrap();
    std::fs::hard_link(&linked, dir.path().join("alias.log")).unwrap();
    let file = std::fs::File::open(&linked).unwrap();
    let owner = file.metadata().unwrap().uid();
    assert_eq!(file.metadata().unwrap().nlink(), 2);
    let Err(refusal) = check_stream_file(&file, &linked, Some(owner)) else {
        panic!("a hard-linked file must be refused under handover");
    };
    assert!(
        refusal.contains("hard links"),
        "a linked file must be refused, got: {refusal}"
    );
    // Owned by the target with one link: reused.
    let solo = dir.path().join("solo.log");
    std::fs::write(&solo, b"reuse me\n").unwrap();
    let file = std::fs::File::open(&solo).unwrap();
    let owner = file.metadata().unwrap().uid();
    assert_eq!(file.metadata().unwrap().nlink(), 1);
    assert!(check_stream_file(&file, &solo, Some(owner)).is_ok());
    // Unnamed (O_TMPFILE) sink files have no links yet: the create
    // path hands over before linking, so zero links must pass.
    let dir_raw = std::ffi::CString::new(dir.path().as_os_str().as_bytes()).unwrap();
    let raw = unsafe { libc::open(dir_raw.as_ptr(), libc::O_TMPFILE | libc::O_RDWR, 0o600) };
    assert!(raw >= 0, "O_TMPFILE unavailable for the unnamed case");
    let unnamed = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(raw) };
    assert_eq!(unnamed.metadata().unwrap().nlink(), 0);
    let owner = unnamed.metadata().unwrap().uid();
    assert!(check_stream_file(&unnamed, &solo, Some(owner)).is_ok());
}

/// The overflow uid is never suggested: handing a report to uid
/// 65534 fails, so the refusal names the real remedy instead.
/// Other owners keep the exact `--output-owner <uid>` fix.
#[test]
fn owner_refusal_never_suggests_the_overflow_uid() {
    let path = Path::new("/out");
    let hint = owner_refusal_message(path, 65534, 0);
    assert!(!hint.contains("--output-owner 65534"), "{hint}");
    assert!(hint.contains("overflow"), "{hint}");
    let hint = owner_refusal_message(path, 1000, 0);
    assert!(hint.contains("--output-owner 1000"), "{hint}");
}

#[test]
fn owner_refusal_names_the_flag_and_fix_only_for_root() {
    let path = Path::new("/out");
    let root = owner_refusal_message(path, 1000, 0);
    assert!(root.contains("untrusted"), "{root}");
    assert!(root.contains("--output-owner 1000"), "{root}");
    // Away from root the message is byte-identical to the legacy
    // shape: the flag cannot help there, so it is not offered.
    assert_eq!(
        owner_refusal_message(path, 1000, 1000),
        "output directory ancestor /out is untrusted: owned by uid 1000"
    );
}

#[test]
fn output_owner_without_root_is_refused_by_name() {
    assert_eq!(output_owner_root_refusal(None), None);
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(output_owner_root_refusal(Some((1000, 1000))), None);
    } else {
        let refusal =
            output_owner_root_refusal(Some((1000, 1000))).expect("non-root must refuse");
        assert!(refusal.contains("--output-owner 1000:1000"), "{refusal}");
        assert!(refusal.contains("needs root"), "{refusal}");
    }
}

#[test]
fn sudo_id_parsing_accepts_only_non_root_ids() {
    assert_eq!(parse_sudo_id(OsStr::new("1000")), Some(1000));
    for bad in [
        "",
        "0",
        "4294967295",
        "4294967296",
        "abc",
        "10x",
        "-1",
        " 1000",
        "1000 ",
    ] {
        assert_eq!(
            parse_sudo_id(OsStr::new(bad)),
            None,
            "{bad:?} must not parse"
        );
    }
}

/// Independent `SUDO_UID`/`SUDO_GID` reading for the privileged cell:
/// digits, non-root, and the pair names one existing account
/// (`getpwuid` uid has primary gid gid). Mirrors the product rule
/// without calling it, so the cell's expectation stays independent.
fn sudo_pair_from_environment() -> Option<(u32, u32)> {
    let parse = |name: &str| {
        let value = std::env::var_os(name)?;
        let bytes = value.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let id: u32 = value.to_str()?.parse().ok()?;
        if id == 0 || id == u32::MAX {
            return None;
        }
        Some(id)
    };
    let uid = parse("SUDO_UID")?;
    let gid = parse("SUDO_GID")?;
    let mut account = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0; 16 * 1024];
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut account,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() || account.pw_gid != gid {
        return None;
    }
    Some((uid, gid))
}

/// Runs the ownership cell again in an isolated child that carries the
/// `SUDO_UID` and `SUDO_GID` sudo would have set for `daemon`; `nobody` is
/// the cell's third party, so it cannot also be the invoker.
fn rerun_privileged_sudo_cell_as_daemon() {
    use crate::test_support::isolation;
    const TEST: &str = "output::tests::privileged_sudo_output_reports_are_owned_by_the_invoker";
    const KEY: &str = "sudo-invoker";
    assert!(
        !isolation::in_child(TEST, KEY),
        "the child run carries no valid SUDO_UID/SUDO_GID pair"
    );
    // SAFETY: a single-shot lookup of a static name; the record is read at once.
    let daemon = unsafe { libc::getpwnam(c"daemon".as_ptr()) };
    assert!(!daemon.is_null(), "the host has a daemon account");
    // SAFETY: non-null, checked above.
    let (uid, gid) = unsafe { ((*daemon).pw_uid, (*daemon).pw_gid) };
    // Fails unless the child selected this one test and it passed.
    isolation::run_child_with_timeout(TEST, KEY, std::time::Duration::from_secs(120), |child| {
        child
            .arg("--ignored")
            .env("SUDO_UID", uid.to_string())
            .env("SUDO_GID", gid.to_string());
    });
}

#[test]
#[ignore = "privileged: sudo -o ownership cell (root via sudo; invoker-owned reports in an invoker-owned dir, root-owned elsewhere)"]
fn privileged_sudo_output_reports_are_owned_by_the_invoker() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let euid = unsafe { libc::geteuid() };
    assert_eq!(
        euid, 0,
        "this cell must run as root (the privileged campaign runs it via sudo -n)"
    );
    let Some((uid, gid)) = sudo_pair_from_environment() else {
        // Root without sudo (a guest, a root shell) has no invoker to check.
        rerun_privileged_sudo_cell_as_daemon();
        return;
    };

    let dir = private_tempdir();
    // Negative twin, always: a root-owned parent never hands files over.
    let root_report = dir.path().join("root.json");
    let mut report = AtomicFile::create(&root_report).unwrap();
    std::io::Write::write_all(report.file(), b"{\"root\":true}").unwrap();
    report.commit().unwrap();
    let metadata = std::fs::metadata(&root_report).unwrap();
    assert_eq!(
        metadata.uid(),
        0,
        "a root-owned parent keeps root ownership"
    );
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        0o600,
        "a root-owned report stays private"
    );

    // Positive: an invoker-owned parent hands every new sink file over.
    let user_dir = dir.path().join("user");
    std::fs::create_dir(&user_dir).unwrap();
    std::fs::set_permissions(&user_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = CString::new(user_dir.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::chown(path.as_ptr(), uid, gid) }, 0);

    let assert_handed = |path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        assert_eq!(metadata.uid(), uid, "{} owner", path.display());
        assert_eq!(metadata.gid(), gid, "{} group", path.display());
        assert_eq!(
            metadata.permissions().mode() & 0o777,
            0o600,
            "{} mode",
            path.display()
        );
    };

    let report_path = user_dir.join("report.json");
    let mut report = AtomicFile::create(&report_path).unwrap();
    std::io::Write::write_all(report.file(), b"{\"ok\":true}").unwrap();
    // The live temp stays root-owned 0600 for the whole capture;
    // the invoker gains it only at commit. A temp already owned by
    // the invoker here is the at-create handover window: the
    // recipient could append bytes the commit-time checks accept.
    let live_temps: Vec<PathBuf> = std::fs::read_dir(&user_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".p11scope.")
        })
        .collect();
    assert_eq!(
        live_temps.len(),
        1,
        "one live temp beside the final name during the capture"
    );
    let live_metadata = std::fs::symlink_metadata(&live_temps[0]).unwrap();
    assert!(live_metadata.is_file(), "the live temp is a regular file");
    assert_eq!(
        live_metadata.uid(),
        0,
        "the live temp stays root-owned until commit"
    );
    assert_eq!(
        live_metadata.permissions().mode() & 0o777,
        0o600,
        "the live temp stays private until commit"
    );
    // The future owner must not be able to write the live temp: fork
    // a child that becomes the invoker and tries to append to it.
    // The open must fail EACCES; an appended INJECTED would pass the
    // commit checks. (Under fakeroot ownership is faked while DAC is
    // real, so only the ownership assertion above runs there.)
    if std::env::var_os("FAKEROOTKEY").is_none() {
        // The temporary folders above belong to root or to another account,
        // so by its full path the invoker could reach no file at all and
        // every open would fail. The probe opens both names from its own
        // folder, and a file of its own there proves that it gets that far.
        let user_dir_fd = std::fs::File::open(&user_dir).unwrap();
        let temp_name = CString::new(live_temps[0].file_name().unwrap().as_bytes()).unwrap();
        let own_path = user_dir.join("own.txt");
        std::fs::write(&own_path, b"").unwrap();
        let own = CString::new(own_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(own.as_ptr(), uid, gid) }, 0);
        // SAFETY: the child only calls async-signal-safe libc, then
        // _exit on every path; all inputs were built before forking.
        // The parent reaps it below.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork for the invoker write probe");
        if pid == 0 {
            unsafe {
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    libc::_exit(41);
                }
                if libc::setgid(gid) != 0 {
                    libc::_exit(42);
                }
                if libc::setuid(uid) != 0 {
                    libc::_exit(43);
                }
                let folder = std::os::fd::AsRawFd::as_raw_fd(&user_dir_fd);
                let flags = libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC;
                if libc::openat(folder, c"own.txt".as_ptr(), flags) < 0 {
                    libc::_exit(44);
                }
                let fd = libc::openat(folder, temp_name.as_ptr(), flags);
                if fd < 0 {
                    libc::_exit(std::io::Error::last_os_error().raw_os_error().unwrap_or(99));
                }
                let injected = b"INJECTED";
                let mut written = 0;
                while written < injected.len() {
                    let done = libc::write(
                        fd,
                        injected[written..].as_ptr().cast(),
                        (injected.len() - written) as _,
                    );
                    if done <= 0 {
                        libc::_exit(
                            std::io::Error::last_os_error().raw_os_error().unwrap_or(99),
                        );
                    }
                    written += done as usize;
                }
                libc::close(fd);
                libc::_exit(10);
            }
        }
        let mut status = 0;
        loop {
            // SAFETY: waiting for our own forked child; retry on EINTR.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited == pid {
                break;
            }
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINTR),
                "waitpid for the invoker write probe"
            );
        }
        assert!(
            libc::WIFEXITED(status),
            "the invoker write probe exited, status {status}"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            libc::EACCES,
            "the live report refuses the invoker's write with EACCES (10: it was written, 41 to 44: the probe itself failed)"
        );
        std::fs::remove_file(&own_path).unwrap();
    } else {
        let _ = crate::sink::try_stderr_line(
            "fakeroot: skipping the invoker EACCES probe (DAC is real, ownership faked)",
        );
    }
    report.commit().unwrap();
    assert_eq!(std::fs::read(&report_path).unwrap(), b"{\"ok\":true}");
    assert_handed(&report_path);

    let stream_path = user_dir.join("trace.log");
    let mut stream = create_private_stream(&stream_path)
        .unwrap()
        .begin()
        .unwrap();
    std::io::Write::write_all(&mut stream, b"line\n").unwrap();
    drop(stream);
    assert_eq!(std::fs::read(&stream_path).unwrap(), b"line\n");
    assert_handed(&stream_path);

    // Second run: the handed-over stream file is the invoker's own,
    // so re-creating the stream over it truncates and reuses it
    // (still handed over, still private) instead of refusing.
    let mut second = create_private_stream(&stream_path)
        .unwrap()
        .begin()
        .unwrap();
    std::io::Write::write_all(&mut second, b"second\n").unwrap();
    drop(second);
    assert_eq!(
        std::fs::read(&stream_path).unwrap(),
        b"second\n",
        "a second run replaces the handed-over stream content"
    );
    assert_handed(&stream_path);

    // Negative twin: a third party's file in the same trusted
    // directory is still refused, byte for byte.
    assert_ne!(uid, 65534, "the test needs an invoker distinct from nobody");
    let foreign_path = user_dir.join("foreign.log");
    std::fs::write(&foreign_path, b"do not touch\n").unwrap();
    let foreign = CString::new(foreign_path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::chown(foreign.as_ptr(), 65534, 65534) }, 0);
    let refusal = create_private_stream(&foreign_path).unwrap_err();
    assert!(
        refusal.contains("refusing to overwrite"),
        "a foreign-owned stream file must be refused, got: {refusal}"
    );
    assert_eq!(
        std::fs::read(&foreign_path).unwrap(),
        b"do not touch\n",
        "a refused foreign file keeps its bytes"
    );
    assert_eq!(
        std::fs::metadata(&foreign_path).unwrap().uid(),
        65534,
        "a refused foreign file keeps its owner"
    );

    // Event-log sibling: create, rotate past max_files, evict. Every
    // file is handed over, and eviction of handed-over rotations is
    // accepted.
    let events_path = user_dir.join("events.jsonl");
    let mut writer =
        crate::inventory_events::EventWriter::create(&events_path, 512, 2).unwrap();
    for seq in 0..10u64 {
        writer
            .append("test", serde_json::json!({"seq": seq}), seq)
            .unwrap();
    }
    assert!(
        writer.rotations() >= 2,
        "expected rotations, got {}",
        writer.rotations()
    );
    assert!(
        writer.evicted_events() > 0,
        "expected a retention eviction to be accepted"
    );
    assert_handed(&events_path);
    for entry in std::fs::read_dir(&user_dir).unwrap() {
        let entry = entry.unwrap();
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("events.jsonl.")
        {
            assert_handed(&entry.path());
        }
    }
}

#[test]
fn the_nofollow_walk_fallback_matches_openat2_and_refuses_the_same_symlinks() {
    let dir = private_tempdir();
    let real = dir.path().join("real");
    let nested = real.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    let openat2 = open_output_directory(&nested).unwrap();
    let walk = open_directory_nofollow_walk(&nested).unwrap();
    assert_eq!(
        (
            openat2.metadata().unwrap().dev(),
            openat2.metadata().unwrap().ino()
        ),
        (
            walk.metadata().unwrap().dev(),
            walk.metadata().unwrap().ino()
        )
    );

    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(open_directory_nofollow_walk(&link.join("nested")).is_err());
    assert!(open_directory_nofollow_walk(Path::new("/proc/self/fd/1")).is_err());

    for errno in [libc::EPERM, libc::ENOSYS] {
        let fallback = open_output_directory_with(&nested, |_| {
            Err(std::io::Error::from_raw_os_error(errno))
        })
        .unwrap();
        assert_eq!(
            (
                fallback.metadata().unwrap().dev(),
                fallback.metadata().unwrap().ino()
            ),
            (
                walk.metadata().unwrap().dev(),
                walk.metadata().unwrap().ino()
            )
        );
        assert!(
            open_output_directory_with(&link.join("nested"), |_| {
                Err(std::io::Error::from_raw_os_error(errno))
            })
            .is_err()
        );
    }
}

#[test]
fn temp_is_private_and_removed_when_not_committed() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    {
        let mut a = AtomicFile::create(&path).unwrap();
        let temp = std::fs::read_dir(dir.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(temp.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        std::io::Write::write_all(a.file(), b"partial").unwrap();
    }
    assert!(!path.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn atomic_file_names_its_report_path() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let a = AtomicFile::create(&path).unwrap();
    assert_eq!(a.path(), path.as_path());
}

#[test]
fn commit_fails_and_cleans_up_when_the_temp_was_replaced() {
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let mut a = AtomicFile::create(&path).unwrap();
    std::io::Write::write_all(a.file(), b"x").unwrap();
    let temp = std::fs::read_dir(dir.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::remove_file(&temp).unwrap();
    std::fs::write(&temp, b"impostor").unwrap(); // different inode at the temp name
    assert!(a.commit().is_err());
    assert_eq!(
        std::fs::read(&temp).unwrap(),
        b"impostor",
        "Drop must not unlink a file it did not create"
    );
    assert!(!path.exists());
}

/// A handover that fails at commit — the create-time probe passed
/// but the filesystem refused the real file (a vfat/exfat gid,
/// FUSE/NFS, a quota move) — saves the finished capture to the
/// recovery dir instead of publishing an unhanded report or
/// unlinking an hours-long capture, and fails (exit 1: the
/// requested `-o` does not exist). Runs unprivileged: handing to
/// a foreign uid fails EPERM without root, which is exactly the
/// probe-passed/commit-refused race this covers (the fixture sets
/// the handover directly, past the create-time probe).
#[test]
fn commit_handover_failure_falls_back_to_recovered_dir() {
    use std::os::unix::fs::MetadataExt as _;
    if unsafe { libc::geteuid() } == 0 {
        let _ =
            crate::sink::try_stderr_line("skipped: needs a non-root caller (fchown must fail)");
        return;
    }
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let recovered_parent = private_tempdir();
    let recovered_base = recovered_parent.path().join("p11scope-recovered");
    let mut a = atomic_file_test_fixture(&path);
    // A uid that is never the caller; fchown needs no passwd entry.
    let foreign = if unsafe { libc::geteuid() } == 65534 {
        65533
    } else {
        65534
    };
    a.handover = Some((foreign, foreign));
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    let _override = hold_recovered_override(&recovered_base);
    let error = a.commit().unwrap_err();
    assert!(
        error.contains("handing output"),
        "the error keeps the handover refusal, got: {error}"
    );
    assert!(
        error.contains("capture saved to"),
        "the error names the fallback, got: {error}"
    );
    assert!(!path.exists(), "the requested -o does not exist");
    let files = recovered_files(&recovered_base);
    assert_eq!(files.len(), 1, "one fallback file: {files:?}");
    assert_recovered_name(&files[0], "json");
    let saved = recovered_base.join(&files[0]);
    assert_eq!(std::fs::read(&saved).unwrap(), b"{\"ok\":true}");
    let metadata = std::fs::metadata(&saved).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(temp_litter(dir.path()), Vec::<String>::new());
}

/// Post-handover durability pin: the commit-time `fchown`/`fchmod`
/// must be followed by a file sync before publication, or an OS crash
/// could persist the rename with pre-handover ownership. A refusal
/// falls back to publishing with a warning, never silently ignored.
/// Structural: `fsync` success is invisible, so the ordering and the
/// named error are pinned on the source; the healthy twin below proves
/// the pinned path executes.
#[test]
fn commit_handover_syncs_the_handed_over_file_before_publish() {
    let production = crate::test_support::split_sources::production("src/output.rs");
    let handover = production
        .split_once("fn hand_over_at_commit(")
        .unwrap()
        .1
        .split_once("fn verify_temp_identity(")
        .unwrap()
        .0;
    let fchown = handover
        .find("handover_new_file")
        .expect("hand_over_at_commit must fchown the finished file");
    let chmod = handover
        .find("set_permissions")
        .expect("hand_over_at_commit must chmod the finished file private");
    let sync = handover
        .find("sync_all")
        .expect("hand_over_at_commit must sync the handed-over file");
    assert!(
        fchown < sync && chmod < sync,
        "the post-handover sync must run after fchown/fchmod"
    );
    assert!(
        handover.contains("syncing output"),
        "the post-handover sync failure must carry a named error"
    );
    assert!(
        !handover.contains("let _"),
        "the post-handover sync failure must be reported, never `let _`-ignored"
    );
}

/// Healthy twin of the handover-failure test above: handing to the
/// caller's own uid/gid succeeds unprivileged, so the full handover
/// path — fchown, chmod, post-handover sync, publish — runs here and
/// must publish a private, owner-correct final with no leftover.
#[test]
fn commit_handover_to_self_publishes_a_private_final() {
    if unsafe { libc::geteuid() } == 0 {
        let _ = crate::sink::try_stderr_line(
            "skipped: needs a non-root caller (root hands over for real)",
        );
        return;
    }
    let dir = private_tempdir();
    let path = dir.path().join("observed.json");
    let mut a = atomic_file_test_fixture(&path);
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    a.handover = Some((uid, gid));
    std::io::Write::write_all(a.file(), b"{\"ok\":true}").unwrap();
    a.commit().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"{\"ok\":true}");
    let metadata = std::fs::metadata(&path).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), uid);
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "only the final remains, no temp leftover"
    );
}
