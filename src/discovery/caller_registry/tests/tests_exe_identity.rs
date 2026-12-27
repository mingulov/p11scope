//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

/// The maps-domain reader takes its `(dev, ino)` from the mapping
/// probe, not from stat: the scripted probe stands in for a
/// split-device host, and the link text still names the target.
/// The probe opens `/proc/<pid>/exe` itself, never the readlink
/// target.
#[test]
pub(super) fn maps_exe_reader_takes_identity_from_the_probe() {
    let pid = std::process::id();
    let proc_exe = format!("/proc/{pid}/exe");
    let link = std::fs::read_link(&proc_exe).unwrap();
    let link_text = link.to_string_lossy().into_owned();
    let seen = std::cell::RefCell::new(Vec::new());
    let exe = read_exe_maps_identity_with(pid, |path| {
        seen.borrow_mut().push(path.to_string());
        (path == proc_exe).then_some(scopekit_identity::KernelExeId::from_record(
            0x0bad_1abe,
            0xc0ffee,
        ))
    })
    .expect("our own exe reads");
    assert_eq!((exe.dev, exe.ino), (0x0bad_1abe, 0xc0ffee));
    assert_eq!(exe.path.as_deref(), Some(link_text.as_str()));
    assert_eq!(
        seen.borrow().as_slice(),
        &[proc_exe],
        "the probe opens the /proc exe link itself, exactly once"
    );
}

/// The real maps-domain reader agrees with the mapping probe on
/// our own process, on every filesystem.
#[test]
pub(super) fn maps_exe_reader_agrees_with_the_probe_on_self() {
    let pid = std::process::id();
    let exe = read_exe_maps_identity(pid).expect("our own exe reads");
    let link = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    let link_text = link.to_string_lossy().into_owned();
    assert_eq!(exe.path.as_deref(), Some(link_text.as_str()));
    let probed =
        crate::discovery::unbound_exe::real_maps_identity(&link_text).expect("our own exe maps");
    assert_eq!((exe.dev, exe.ino), probed.words());
}

/// A symlink's own metadata is never an exe identity: the
/// constructor refuses it, so a magic link that refused the
/// follow can never claim an observed image. A regular file
/// still builds.
#[test]
pub(super) fn exe_identity_refuses_symlink_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("tool");
    std::fs::write(&target, b"tool").unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let link_meta = std::fs::symlink_metadata(&link).unwrap();
    assert!(link_meta.file_type().is_symlink());
    assert_eq!(
        exe_identity_from_followed_metadata(&link_meta, None),
        None,
        "link metadata is never an identity"
    );
    let file_meta = std::fs::metadata(&target).unwrap();
    assert!(file_meta.is_file());
    let exe = exe_identity_from_followed_metadata(&file_meta, Some("/bin/tool".to_string()))
        .expect("a regular file builds an identity");
    assert_eq!(exe.path.as_deref(), Some("/bin/tool"));
}

/// B1 consumer contract: a scoped mint with no exe identity must not
/// claim to observe exec. Production gates currently forbid `None` at
/// the mint site; this pins the decision seam so a literal `true` can
/// never publish `exec_observed` with no observation.
#[test]
pub(super) fn scoped_mint_leaves_unreadable_exe_unobserved() {
    let denied = crate::inspect_system::MemberGeneration {
        start_time: Some(7),
        exe: None,
    };
    assert!(
        !scoped_mint_exec_observed(&denied),
        "no exe identity means no exec observation"
    );
    let seen = crate::inspect_system::MemberGeneration {
        start_time: Some(7),
        exe: Some(ExeIdentity {
            dev: 1,
            ino: 2,
            mtime_secs: 3,
            mtime_nanos: 0,
            path: Some("/bin/tool".into()),
        }),
    };
    assert!(
        scoped_mint_exec_observed(&seen),
        "a carried exe identity still observes exec"
    );
}

/// Deliver only decisions produced by the real registry, in an adversarial
/// order or more than once. This utility manufactures no outcome/handle.
pub(crate) fn deliver_pending_decisions(
    registry: &mut CallerRegistry,
    decisions: &[PendingCountDecision],
) {
    registry
        .witness
        .pending_count_decisions
        .extend_from_slice(decisions);
}

/// Start `command`, riding out the `ETXTBSY` another test's fork can cause
/// while it still holds a copy of the program's write descriptor.
fn spawn_copied(command: &mut std::process::Command) -> std::process::Child {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match command.spawn() {
            Ok(child) => return child,
            Err(error)
                if error.raw_os_error() == Some(libc::ETXTBSY)
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(error) => panic!("the copied program does not start: {error}"),
        }
    }
}

/// An upgrade deletes or replaces the file of a running program, and a
/// folder can be renamed: the `/proc/<pid>/exe` text changes, the image
/// does not. One process stays one caller, under the path first read.
#[test]
pub(super) fn a_deleted_replaced_or_moved_program_file_keeps_its_one_caller() {
    for change in ["deleted", "replaced", "folder renamed"] {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap().join("app");
        std::fs::create_dir(&home).unwrap();
        // A shell that waits for input: some systems' `sleep` ends when its
        // file is replaced while it still starts.
        let program = home.join("program");
        std::fs::copy("/bin/sh", &program).unwrap();
        let mut child = spawn_copied(
            std::process::Command::new(&program)
                .args(["-c", "read line"])
                .stdin(std::process::Stdio::piped()),
        );
        let pid = child.id();
        let mut adapter = CallerAdapter::new(
            OsProcessSource,
            CallerRegistry::new(RegistryLimits::default_limits()).semantic_storage_reserver(),
        );
        let id = adapter.admit(pid, AUTHORITY, 10).unwrap();
        let first = program.to_string_lossy().into_owned();
        let later = match change {
            "deleted" => {
                std::fs::remove_file(&program).unwrap();
                first.clone()
            }
            "replaced" => {
                let next = home.join("next");
                std::fs::copy("/bin/sh", &next).unwrap();
                std::fs::rename(&next, &program).unwrap();
                first.clone()
            }
            _ => {
                let moved = home.with_file_name("moved");
                std::fs::rename(&home, &moved).unwrap();
                moved.join("program").to_string_lossy().into_owned()
            }
        };
        let events = adapter.reconcile(&BTreeSet::from([pid]), &mut |_| AUTHORITY, 20);
        let record = adapter.record(id).unwrap();
        let kept = record.exe.as_ref().and_then(|exe| exe.path.clone());
        let retired = record.retired;
        let fresh = read_exe_identity(pid).and_then(|exe| exe.path);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(events.is_empty(), "{change}: {events:?}");
        assert!(!retired, "{change}");
        assert_eq!(adapter.records().count(), 1, "{change}");
        assert_eq!(kept, Some(first), "{change}");
        // A first read after the change carries no kernel marker either.
        assert_eq!(fresh, Some(later), "{change}");
    }
}

/// The twin: an exec of another file under the same pid is a new image.
#[test]
pub(super) fn an_exec_of_another_file_still_makes_a_second_caller() {
    use std::io::Write as _;
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "read line; exec /bin/sleep 60"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut adapter = CallerAdapter::new(
        OsProcessSource,
        CallerRegistry::new(RegistryLimits::default_limits()).semantic_storage_reserver(),
    );
    let old = adapter.admit(pid, AUTHORITY, 10).unwrap();
    let shell = read_exe_identity(pid).unwrap();
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while read_exe_identity(pid).is_none_or(|now| now.ino == shell.ino) {
        assert!(
            std::time::Instant::now() < deadline,
            "the exec never showed"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let events = adapter.reconcile(&BTreeSet::from([pid]), &mut |_| AUTHORITY, 20);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        matches!(events.as_slice(), [CallerEvent::ExecRetired { old: was, .. }] if *was == old),
        "{events:?}"
    );
    assert_eq!(adapter.records().count(), 2);
}

/// The walk up the parents stops at a kernel thread, so the OS source must
/// not call a user process one.
#[test]
fn the_os_source_does_not_call_a_user_process_a_kernel_thread() {
    assert!(!OsProcessSource.is_kthread(std::process::id()));
}
