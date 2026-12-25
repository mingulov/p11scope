//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/output.rs
//! What needs the program: its option, its names, its event log. The rest is
//! tested in `scopekit-resultfile`.

use super::*;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;

fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// The names on disk that users and cleanup scripts know.
#[test]
fn result_files_carry_the_program_name() {
    assert_eq!(
        recovered_base_dir().parent(),
        Some(Path::new("/var/tmp")),
        "the production recovery folder is under /var/tmp"
    );
    let euid = unsafe { libc::geteuid() };
    assert_eq!(
        recovered_base_dir(),
        PathBuf::from(format!("/var/tmp/p11scope-recovered-{euid}"))
    );
    let dir = private_tempdir();
    let _sink = atomic_file_test_fixture(&dir.path().join("report.json"));
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names,
        [format!(".p11scope.{}.fixture.tmp", std::process::id())]
    );
}

/// The streamed report's recovery writes through the bounded serializer.
#[test]
fn the_streamed_report_recovery_does_not_render_whole() {
    let recover = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn recover_failed_streamed_write",
    );
    assert!(
        recover.contains("save_serialized_report"),
        "the streamed routine saves through the bounded serializer"
    );
    for banned in ["to_vec_pretty", "to_vec("] {
        assert!(
            !recover.contains(banned),
            "the streamed routine must not render whole: found {banned}"
        );
    }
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
fn output_owner_without_root_is_refused_by_name() {
    assert_eq!(output_owner_root_refusal(None), None);
    if unsafe { libc::geteuid() } == 0 {
        assert_eq!(output_owner_root_refusal(Some((1000, 1000))), None);
    } else {
        let refusal = output_owner_root_refusal(Some((1000, 1000))).expect("non-root must refuse");
        assert!(refusal.contains("--output-owner 1000:1000"), "{refusal}");
        assert!(refusal.contains("needs root"), "{refusal}");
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
                        libc::_exit(std::io::Error::last_os_error().raw_os_error().unwrap_or(99));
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
    let mut writer = crate::inventory_events::EventWriter::create(&events_path, 512, 2).unwrap();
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
