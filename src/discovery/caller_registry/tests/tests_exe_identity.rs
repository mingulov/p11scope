//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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
        (path == proc_exe).then_some((0x0bad_1abe, 0xc0ffee))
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
    assert_eq!((exe.dev, exe.ino), probed);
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
