
/// An unknown invoker (a `--user` that resolves nowhere leaves
/// none) hides the interpreter token of a snap-starting script
/// refusal (fail-closed) while still naming the snap application.
#[test]
fn runnable_check_without_an_invoker_hides_the_token() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("firefox");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    // An unresolvable `--user` leaves no invoker identity; the
    // snap-starting shape keeps the token-hiding rule under test.
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        None,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains("is a script that starts the snap application firefox"),
        "{text}"
    );
    assert!(!text.contains("/bin/sh"), "{text}");
}

/// The invoker mapping behind the runnable pre-check is fail-closed:
/// a `--user` that resolves nowhere leaves no invoker, so the
/// snap-starting refusal hides the interpreter token. Deterministic
/// under any credentials: an unknown account errors both as root
/// (unknown account) and without root (`--user` needs root).
#[test]
fn runnable_check_invoker_mapping_hides_the_token_for_an_unknown_user() {
    assert_eq!(
        invoker_for_runnable_check(Some(OsStr::new("p11scope-definitely-no-such-user"))),
        None
    );
}

fn snap_probes<'a>(
    exists: &'a dyn Fn(&Path) -> bool,
    is_runnable: &'a dyn Fn(&Path) -> bool,
    resolve: &'a dyn Fn(&Path) -> Option<PathBuf>,
) -> SnapProbes<'a> {
    SnapProbes {
        exists,
        is_runnable,
        resolve,
    }
}

/// Snap commands start through snap-confine, whose file capabilities
/// no_new_privs withholds: refuse by name before the fork with the
/// working alternatives instead of letting snap-confine fail later.
/// The attach path is recommended first; naming the in-snap binary
/// comes second with its confinement cost, since it weakens the
/// application's own sandbox under no_new_privs.
#[test]
fn snap_launchers_are_refused_by_name_with_the_attach_alternative() {
    for (program, path) in [
        ("/snap/bin/firefox", None),
        ("firefox", Some("/nonexistent-dir:/snap/bin")),
    ] {
        let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
        let is_runnable = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
        let resolve_none = |_: &Path| None;
        let probes = snap_probes(&exists, &is_runnable, &resolve_none);
        let error = snap_launcher_refusal(
            std::ffi::OsStr::new(program),
            &[],
            path.map(std::ffi::OsStr::new),
            Path::new("/"),
            &probes,
        )
        .unwrap_or_else(|| panic!("{program} must be refused"));
        let text = error.to_string();
        assert!(text.contains("firefox is a snap application"), "{text}");
        assert!(text.contains("no_new_privs"), "{text}");
        assert!(text.contains("p11scope profile --pid <pid>"), "{text}");
        assert!(text.contains("p11scope inspect --system"), "{text}");
        let attach = text.find("Recommended:").expect("attach first: {text}");
        let direct = text
            .find("Alternatively, name the program inside the snap directly")
            .expect("direct binary second: {text}");
        assert!(attach < direct, "{text}");
        assert!(text.contains("outside snap confinement"), "{text}");
        assert!(
            text.contains("browser sandboxes are weaker under no_new_privs"),
            "{text}"
        );
        assert!(text.contains("throwaway profile"), "{text}");
        assert!(
            text.contains("/snap/firefox/current/usr/lib/firefox/firefox"),
            "{text}"
        );
    }
    // Not a snap: an ordinary binary, a PATH hit before /snap/bin, a
    // /snap/bin name that does not exist, or an ELF binary that merely
    // lives under /snap (the refusal is for /snap/bin launchers only,
    // never a /snap prefix).
    for (program, path) in [
        ("/usr/bin/true", None),
        ("firefox", Some("/usr/bin:/snap/bin")),
        ("/snap/bin/absent", None),
        ("/snap/firefox/current/usr/lib/firefox/firefox", None),
    ] {
        let exists = |candidate: &Path| {
            candidate == Path::new("/snap/bin/firefox")
                || candidate == Path::new("/usr/bin/firefox")
                || candidate == Path::new("/usr/bin/true")
                || candidate == Path::new("/snap/firefox/current/usr/lib/firefox/firefox")
        };
        let is_runnable = |candidate: &Path| {
            candidate == Path::new("/snap/bin/firefox")
                || candidate == Path::new("/usr/bin/firefox")
                || candidate == Path::new("/usr/bin/true")
                || candidate == Path::new("/snap/firefox/current/usr/lib/firefox/firefox")
        };
        let resolve_none = |_: &Path| None;
        let probes = snap_probes(&exists, &is_runnable, &resolve_none);
        assert!(
            snap_launcher_refusal(
                std::ffi::OsStr::new(program),
                &[],
                path.map(std::ffi::OsStr::new),
                Path::new("/"),
                &probes,
            )
            .is_none(),
            "{program} {path:?}"
        );
    }
}

/// Other snaps get the generic in-snap path; only Firefox names its
/// exact binary.
#[test]
fn snap_refusal_uses_a_generic_example_for_other_snaps() {
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/spotify");
    let is_runnable = |candidate: &Path| candidate == Path::new("/snap/bin/spotify");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = snap_launcher_refusal(
        std::ffi::OsStr::new("/snap/bin/spotify"),
        &[],
        None,
        Path::new("/"),
        &probes,
    )
    .expect("spotify must be refused")
    .to_string();
    assert!(text.contains("spotify is a snap application"), "{text}");
    assert!(text.contains("/snap/<snap>/current/<program>"), "{text}");
    assert!(!text.contains("/snap/firefox/"), "{text}");
}

/// The pre-check is not fooled by the system launcher directory or
/// by `.`/`..`/relative spellings of a launcher path.
#[test]
fn snap_precheck_covers_system_dir_and_dotdot_and_relative_spellings() {
    let exists = |candidate: &Path| {
        [
            "/var/lib/snapd/snap/bin/firefox",
            "/snap/bin/../bin/firefox",
            "/snap/./bin/firefox",
            "bin/firefox",
        ]
        .iter()
        .any(|hit| candidate == Path::new(hit))
    };
    let is_runnable = |candidate: &Path| candidate == Path::new("bin/firefox");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    for (program, path, cwd) in [
        ("/var/lib/snapd/snap/bin/firefox", None, "/"),
        ("/snap/bin/../bin/firefox", None, "/"),
        ("/snap/./bin/firefox", None, "/"),
        ("bin/firefox", None, "/snap"),
        ("firefox", Some("bin"), "/snap"),
    ] {
        assert!(
            snap_launcher_refusal(
                std::ffi::OsStr::new(program),
                &[],
                path.map(std::ffi::OsStr::new),
                Path::new(cwd),
                &probes,
            )
            .is_some(),
            "{program} {path:?} from {cwd} must be refused"
        );
    }
    // A `..` spelling that escapes the launcher directory is not a
    // launcher.
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("/snap/bin/../usr/bin/firefox"),
            &[],
            None,
            Path::new("/"),
            &probes,
        )
        .is_none(),
        "a spelling outside the launcher directories must not refuse"
    );
}

/// Whatever the spelling, a target resolving to the snap binary is a
/// snap launch — except `snap` itself, which only `snap run` turns
/// into a confined launch.
#[test]
fn snap_precheck_follows_resolution_to_the_snap_binary_and_snap_run() {
    let exists = |_: &Path| false;
    let is_runnable = |candidate: &Path| {
        candidate == Path::new("/usr/bin/snap") || candidate == Path::new("/opt/alias/spotify")
    };
    let resolve = |candidate: &Path| -> Option<PathBuf> {
        if candidate == Path::new("/opt/alias/spotify") || candidate == Path::new("/usr/bin/snap") {
            Some(PathBuf::from("/usr/bin/snap"))
        } else if candidate == Path::new("/opt/alias/tool") {
            Some(PathBuf::from("/opt/alias/tool"))
        } else {
            None
        }
    };
    let probes = snap_probes(&exists, &is_runnable, &resolve);
    let run_firefox = [OsString::from("run"), OsString::from("firefox")];
    let text = snap_launcher_refusal(
        std::ffi::OsStr::new("/opt/alias/spotify"),
        &[],
        None,
        Path::new("/"),
        &probes,
    )
    .expect("a name resolving to the snap binary must be refused")
    .to_string();
    assert!(text.contains("spotify is a snap application"), "{text}");
    let text = snap_launcher_refusal(
        std::ffi::OsStr::new("snap"),
        &run_firefox,
        Some(std::ffi::OsStr::new("/usr/bin")),
        Path::new("/"),
        &probes,
    )
    .expect("snap run must be refused")
    .to_string();
    assert!(text.contains("firefox is a snap application"), "{text}");
    assert!(text.contains("`snap run firefox`"), "{text}");
    // `snap` without `run` is not a confined launch.
    for args in [
        vec![OsString::from("list")],
        vec![],
        vec![OsString::from("run"), OsString::from("--help")],
    ] {
        // `snap run --help` names no application: still a snap
        // invocation, refused without an application name.
        let refusal = snap_launcher_refusal(
            std::ffi::OsStr::new("snap"),
            &args,
            Some(std::ffi::OsStr::new("/usr/bin")),
            Path::new("/"),
            &probes,
        );
        if args.first().is_some_and(|arg| arg == "run") {
            let text = refusal.expect("snap run must be refused").to_string();
            assert!(
                text.contains("`snap run` starts a snap application"),
                "{text}"
            );
        } else {
            assert!(refusal.is_none(), "snap {args:?} must not be refused");
        }
    }
    // A name resolving to itself is not a snap launch.
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("/opt/alias/tool"),
            &[],
            None,
            Path::new("/"),
            &probes,
        )
        .is_none(),
        "a name resolving to itself must not be refused"
    );
}

/// Ubuntu's `/usr/bin/firefox` wrapper shape: a script whose basename
/// is a snap launcher gets the snap reason, not the interpreter
/// detour that would fail later inside snap-confine.
#[test]
fn script_starting_a_snap_application_gets_the_snap_reason() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("firefox");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let invoker = ChildIdentity::for_invoker()
        .ok()
        .map(|identity| (identity.uid, identity.gid));
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        invoker,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains(
            "is a script for /bin/sh that starts the snap application firefox \
                 (/snap/bin/firefox)"
        ),
        "{text}"
    );
    assert!(text.contains("snap-confine"), "{text}");
    assert!(text.contains("Recommended:"), "{text}");
    assert!(
        !text.contains("p11scope run -- /bin/sh"),
        "the failing interpreter detour must not be suggested: {text}"
    );
}

/// The snap-starting script refusal is printed to a terminal:
/// control bytes in the `#!` token and in the resolved path render
/// escaped, never raw.
#[test]
fn snap_script_refusal_escapes_control_bytes_in_token_and_path() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("we\x11ird");
    std::fs::write(&script, "#!bad\x07interp --flag\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let invoker = ChildIdentity::for_invoker()
        .ok()
        .map(|identity| (identity.uid, identity.gid));
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/we\x11ird");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        invoker,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains("bad\\u{7}interp"),
        "the token must render escaped: {text}"
    );
    assert!(
        !text.contains("bad\x07interp"),
        "no raw control byte from the token: {text}"
    );
    assert!(
        text.contains("we\\u{11}ird"),
        "the path must render escaped: {text}"
    );
    assert!(
        !text.contains("we\x11ird"),
        "no raw control byte from the path: {text}"
    );
}

/// The snap-starting script refusal runs as the observer (possibly
/// root via sudo) but the `#!` token is only shown when the invoker
/// could read the file itself: owner, primary group, or other read
/// bits decide.
#[test]
fn snap_script_token_is_hidden_from_an_invoker_who_cannot_read_it() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("guarded");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/guarded \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let meta = std::fs::metadata(&script).unwrap();
    let (owner, group) = (meta.uid(), meta.gid());
    let other = owner.wrapping_add(1);
    let other_group = group.wrapping_add(1);
    assert_ne!(other, owner);
    assert_ne!(other_group, group);
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/guarded");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let refusal = |invoker: Option<(u32, u32)>| {
        check_owned_target_runnable_with(
            script.as_os_str(),
            &[],
            Some(std::ffi::OsStr::new("")),
            Path::new("/"),
            invoker,
            &probes,
        )
        .unwrap_err()
        .to_string()
    };
    // Owner-readable: the owner sees the token, anyone else does not.
    let text = refusal(Some((owner, group)));
    assert!(text.contains("is a script for /bin/sh"), "{text}");
    let text = refusal(Some((other, other_group)));
    assert!(
        text.contains("is a script that starts the snap application guarded"),
        "{text}"
    );
    assert!(!text.contains("is a script for"), "{text}");
    // Group-readable: the primary group sees the token.
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o750)).unwrap();
    let text = refusal(Some((other, group)));
    assert!(text.contains("is a script for /bin/sh"), "{text}");
    let text = refusal(Some((other, other_group)));
    assert!(
        text.contains("is a script that starts the snap application guarded"),
        "{text}"
    );
    // Other-readable: everyone sees the token.
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o705)).unwrap();
    let text = refusal(Some((other, other_group)));
    assert!(text.contains("is a script for /bin/sh"), "{text}");
}

/// The readability check behind the token drop: owner bits, else
/// the primary group's, else other's; root reads anything. Write
/// and execute bits never grant a read.
#[test]
fn invoker_read_check_follows_owner_group_other_bits() {
    for (meta_uid, meta_gid, mode, uid, gid, expected) in [
        (1000, 100, 0o600, 1000, 100, true),
        (1000, 100, 0o000, 1000, 100, false),
        (1000, 100, 0o100, 1000, 100, false),
        (1000, 100, 0o040, 2000, 100, true),
        (1000, 100, 0o040, 2000, 200, false),
        (1000, 100, 0o400, 2000, 100, false),
        (1000, 100, 0o004, 2000, 200, true),
        (1000, 100, 0o006, 2000, 200, true),
        (1000, 100, 0o002, 2000, 200, false),
        (1000, 100, 0o000, 0, 0, true),
    ] {
        assert_eq!(
            invoker_can_read_file(meta_uid, meta_gid, mode, uid, gid),
            expected,
            "meta {meta_uid}:{meta_gid} {mode:o} invoker {uid}:{gid}"
        );
    }
}

/// The snap-starting script refusal hides the token the same way when
/// the invoker could not read the file.
#[test]
fn snap_script_refusal_hides_an_unreadable_token() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("firefox");
    std::fs::write(&script, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let meta = std::fs::metadata(&script).unwrap();
    let invoker = Some((meta.uid().wrapping_add(1), meta.gid().wrapping_add(1)));
    let exists = |candidate: &Path| candidate == Path::new("/snap/bin/firefox");
    let is_runnable = |_: &Path| false;
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    let text = check_owned_target_runnable_with(
        script.as_os_str(),
        &[],
        Some(std::ffi::OsStr::new("")),
        Path::new("/"),
        invoker,
        &probes,
    )
    .unwrap_err()
    .to_string();
    assert!(
        text.contains("is a script that starts the snap application firefox (/snap/bin/firefox)"),
        "{text}"
    );
    assert!(!text.contains("is a script for"), "{text}");
    assert!(text.contains("snap-confine"), "{text}");
}

/// Over-refusal: a dangling `/snap/bin/tool` (lstat hit, not runnable)
/// with a later runnable `/usr/bin/tool` must not refuse — resolution
/// runs the later binary. `exists` simulates lstat (true for the
/// dangling link), `is_runnable` simulates stat+file+exec (false for
/// it), mirroring production.
#[test]
fn snap_precheck_skips_a_dangling_snap_shadow_for_the_later_runnable() {
    let exists = |candidate: &Path| {
        candidate == Path::new("/snap/bin/tool") || candidate == Path::new("/usr/bin/tool")
    };
    let is_runnable = |candidate: &Path| candidate == Path::new("/usr/bin/tool");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("tool"),
            &[],
            Some(std::ffi::OsStr::new("/snap/bin:/usr/bin")),
            Path::new("/"),
            &probes,
        )
        .is_none(),
        "a dangling /snap/bin shadow must be skipped for the later runnable"
    );
}

/// Under-refusal: a non-executable earlier shadow (lstat hit, not
/// runnable) with a real `/snap/bin/tool` must refuse — resolution
/// lands on the snap launcher.
#[test]
fn snap_precheck_skips_an_earlier_shadow_for_the_snap_launcher() {
    let exists = |candidate: &Path| {
        candidate == Path::new("/tmp/shadow/tool") || candidate == Path::new("/snap/bin/tool")
    };
    let is_runnable = |candidate: &Path| candidate == Path::new("/snap/bin/tool");
    let resolve_none = |_: &Path| None;
    let probes = snap_probes(&exists, &is_runnable, &resolve_none);
    assert!(
        snap_launcher_refusal(
            std::ffi::OsStr::new("tool"),
            &[],
            Some(std::ffi::OsStr::new("/tmp/shadow:/snap/bin")),
            Path::new("/"),
            &probes,
        )
        .is_some(),
        "a non-runnable earlier shadow must be skipped for /snap/bin"
    );
}

/// The PATH predicate uses stat semantics (follows symlinks) plus
/// file+exec, exactly like [`resolve_program_in_path`]: a dangling
/// symlink (lstat hit, stat miss), a non-executable file and a
/// directory are not runnable; an executable file and a symlink to one
/// are. No `/snap/bin` writes needed.
#[test]
fn snap_path_candidate_uses_stat_file_and_exec_semantics() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink(dir.path().join("absent-target"), &dangling).unwrap();
    assert!(
        std::fs::symlink_metadata(&dangling).is_ok(),
        "the dangling link is an lstat hit"
    );
    assert!(
        !snap_path_candidate_is_runnable(&dangling),
        "a dangling symlink is not runnable (stat miss)"
    );
    let shadow = dir.path().join("shadow");
    std::fs::write(&shadow, "not executable\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!snap_path_candidate_is_runnable(&shadow));
    assert!(!snap_path_candidate_is_runnable(dir.path()));
    let tool = dir.path().join("tool");
    std::fs::copy("/bin/true", &tool).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(snap_path_candidate_is_runnable(&tool));
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&tool, &link).unwrap();
    assert!(snap_path_candidate_is_runnable(&link));
}

/// Sol-full F8: an earlier PATH directory's readable but
/// non-executable shadow must not stop the search — resolution finds
/// the later executable (`execvp` semantics), and the ELF guard still
/// applies to the found candidate.
#[test]
fn path_search_skips_a_non_executable_shadow_for_the_later_executable() {
    let shadow_dir = tempfile::tempdir().unwrap();
    let shadow = shadow_dir.path().join("p11scope-shadowed-tool");
    std::fs::write(&shadow, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o644)).unwrap();
    let bin_dir = tempfile::tempdir().unwrap();
    let tool = bin_dir.path().join("p11scope-shadowed-tool");
    std::fs::copy("/bin/true", &tool).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::join_paths([shadow_dir.path(), bin_dir.path()]).unwrap();
    let resolved =
        resolve_program_in_path(shadow.file_name().unwrap(), Some(path.as_os_str())).unwrap();
    assert_eq!(resolved, std::fs::canonicalize(&tool).unwrap());
    // Descriptor pinning and the launch-file guard are unchanged:
    // the found candidate still opens and classifies as ELF.
    let (kind, _) = classify_launch_file(&std::fs::File::open(&resolved).unwrap()).unwrap();
    assert_eq!(kind, LaunchKind::Elf);
}

/// Sol-full F8 twin: with no executable candidate anywhere, a
/// shadowed name keeps the permission refusal (`execvp` reports
/// EACCES, not ENOENT), while a name found nowhere is `NotFound`.
#[test]
fn path_search_without_an_executable_candidate_keeps_the_permission_refusal() {
    let shadow_dir = tempfile::tempdir().unwrap();
    let shadow = shadow_dir.path().join("p11scope-shadow-only-tool");
    std::fs::write(&shadow, "not executable\n").unwrap();
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o644)).unwrap();
    let path = std::env::join_paths([shadow_dir.path()]).unwrap();
    let error =
        resolve_program_in_path(shadow.file_name().unwrap(), Some(path.as_os_str())).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let error = resolve_program_in_path(
        std::ffi::OsStr::new("p11scope-definitely-absent-tool"),
        Some(path.as_os_str()),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn prearm_end_cause_maps_ends() {
    use render::PrearmWatchEnd;
    assert_eq!(
        CaptureEnd::DurationExpired.prearm_end_cause(),
        PrearmWatchEnd::ScopeEnd
    );
    assert_eq!(
        CaptureEnd::TargetExit.prearm_end_cause(),
        PrearmWatchEnd::ScopeEnd
    );
    assert_eq!(
        CaptureEnd::LimitReached.prearm_end_cause(),
        PrearmWatchEnd::ScopeEnd
    );
    assert_eq!(CaptureEnd::Signal.prearm_end_cause(), PrearmWatchEnd::Stop);
    assert_eq!(CaptureEnd::Error.prearm_end_cause(), PrearmWatchEnd::Stop);
}

fn prearm_test_report(
    module: Option<crate::plan::ModuleId>,
    calls: u64,
    errors: u64,
    in_flight: u64,
) -> metrics::SlotReport {
    metrics::SlotReport {
        names: vec!["C_Sign".into()],
        aliased: false,
        semantic_authorized: true,
        argument_reads: crate::metrics::ArgumentReads::Always,
        module,
        module_ambiguous: false,
        module_unresolved: module.is_none(),
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls,
        errors,
        in_flight,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: std::collections::BTreeMap::new(),
        file_offset: 0x1000,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        internal_calls: 0,
    }
}

fn prearm_test_plan(modules: &[u32]) -> crate::plan::AttachPlan {
    let mut plan = crate::plan::AttachPlan::from_slots(Vec::new());
    plan.modules = modules
        .iter()
        .map(|id| crate::plan::ModuleSummary {
            id: crate::plan::ModuleId(*id),
            object: crate::discovery::identity::PinnedObjectId(*id),
            key: crate::plan::TEST_OBJECT,
            path: format!("/prearm/{id}.so"),
            tables: Vec::new(),
            interfaces: 0,
            source: "prearm",
            corroborated: false,
            skipped: Vec::new(),
            admission_class: None,
        })
        .collect();
    plan
}

#[test]
fn prearm_used_modules_counts_attributed_and_inflight() {
    use crate::plan::ModuleId;
    let plan = prearm_test_plan(&[3, 7]);
    let pins = crate::discovery::identity::PinnedObjects::empty();
    let reports = vec![
        prearm_test_report(Some(ModuleId(3)), 5, 0, 0),
        // All-zero rows are silence, not use.
        prearm_test_report(Some(ModuleId(7)), 0, 0, 0),
    ];
    assert_eq!(
        prearm_used_modules(Some(&reports), &plan, &pins).unwrap(),
        BTreeSet::from([ModuleId(3)]),
    );
    // Entered-but-unreturned calls still count as observed use.
    let reports = vec![prearm_test_report(Some(ModuleId(7)), 0, 0, 2)];
    assert_eq!(
        prearm_used_modules(Some(&reports), &plan, &pins).unwrap(),
        BTreeSet::from([ModuleId(7)]),
    );
    // Error rows count too: the endpoint was reached.
    let reports = vec![prearm_test_report(Some(ModuleId(7)), 0, 1, 0)];
    assert_eq!(
        prearm_used_modules(Some(&reports), &plan, &pins).unwrap(),
        BTreeSet::from([ModuleId(7)]),
    );
}

#[test]
fn prearm_used_modules_fails_closed_on_unattributable() {
    use crate::plan::ModuleId;
    let plan = prearm_test_plan(&[3, 7]);
    let pins = crate::discovery::identity::PinnedObjects::empty();
    // An ownerless report no pin resolves marks every module used: a
    // quiet claim needs proven no-use, and unknown association never
    // proves it.
    let mut report = prearm_test_report(None, 4, 0, 0);
    report.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 42,
        identity: crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 42),
        sha256: None,
    });
    assert_eq!(
        prearm_used_modules(Some(&[report]), &plan, &pins).unwrap(),
        BTreeSet::from([ModuleId(3), ModuleId(7)]),
    );
    let report = prearm_test_report(None, 4, 0, 0);
    assert_eq!(
        prearm_used_modules(Some(&[report]), &plan, &pins).unwrap(),
        BTreeSet::from([ModuleId(3), ModuleId(7)]),
    );
    assert!(prearm_report_owners(&prearm_test_report(None, 4, 0, 0), &plan, &pins).is_empty());
}

/// An ownerless report recorded under one pass's identity resolves against
/// a plan lowered from another pass that saw the same file through two
/// containers in the opposite order: two identities would leave the use
/// unattributed and mark every module used.
#[test]
fn ownerless_report_resolves_across_opposite_first_sights() {
    use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
    use crate::discovery::identity::test_fixture::folded_two_views_in_order;
    use crate::discovery::inventory_attach_set::tests as fx;
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let dir = tempfile::tempdir().unwrap();
    let lib = fx::provider(&dir, "lib.so", "provider-bytes");
    let budget = crate::capacity::InventoryBudget::new(4096, 4096 * 8).unwrap();
    let policy = crate::plan::AdmissionPolicy::Inventory(budget);
    let earlier = folded_two_views_in_order(&lib, [102, 104], "sha-a");
    let identity = earlier
        .identity(earlier.pinned().next().unwrap().id)
        .unwrap();
    let later = folded_two_views_in_order(&lib, [104, 102], "sha-a");
    let plan = fx::lower(&[fx::module(&later, &lib, &fx::offsets(2))], &later, policy);
    let mut report = prearm_test_report(None, 5, 0, 0);
    report.target_object = Some(crate::plan::TargetObject {
        dev: (0, 0),
        ino: 0,
        identity,
        sha256: Some("sha-a".into()),
    });
    assert_eq!(
        prearm_report_owners(&report, &plan, &later),
        BTreeSet::from([plan.modules[0].id]),
    );
    // A container wrote its copy, which has the numbers of the original on an
    // overlay without `xino`: use of the one is no use of the other.
    report.target_object.as_mut().unwrap().sha256 = Some("sha-original".into());
    assert_eq!(prearm_report_owners(&report, &plan, &later), BTreeSet::new());
}

#[test]
fn prearm_terminal_freezes_watches_at_stop_not_publication() {
    use crate::attach::BackendSelection;
    use crate::discovery::engine::session_fixture::ScriptedSession;
    use crate::discovery::hooks::HookRegistry;
    // A trivial provider with no standard exports: the watch waits
    // unarmed — the close boundary is what this test pins, not coverage.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("stop-freeze.c");
    std::fs::write(&src, "int stop_freeze_marker;\n").unwrap();
    let provider = dir.path().join("stop-freeze.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&provider)
            .arg(&src)
            .status()
            .unwrap()
            .success()
    );
    let pid = std::process::id();
    // Stop long ago, publication now: duration, signal and error ends
    // all close at the frozen stop, excluding the blind tail.
    for (end, cause) in [
        (
            CaptureEnd::DurationExpired,
            crate::render::PrearmWatchEnd::ScopeEnd,
        ),
        (CaptureEnd::Signal, crate::render::PrearmWatchEnd::Stop),
        (CaptureEnd::Error, crate::render::PrearmWatchEnd::Stop),
    ] {
        let args = CaptureArgs {
            kind: Kind::Profile,
            modules: Vec::new(),
            exclude_modules: vec![],
            manifests: Vec::new(),
            prearm_modules: vec![provider.clone()],
            module_only: vec![],
            hooks: HookRegistry::builtin(),
            scope: ScopeArg::Pid(pid),
            metrics: false,
            counter_mode: None,
            select_endpoint: None,
            track_short_lived: false,
            verbose: false,
            quiet: false,
            duration: None,
            out: None,
            output_owner: None,
            out_is_stdout: false,
            max_events: None,
            max_scan_pids: None,
            ring_bytes: None,
            drain_interval: None,
            unsafe_requested: false,
            allow_confined_uretprobe: false,
            attach_backend: BackendSelection::default(),
            count_internal_calls: false,
        };
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).expect("retain the self view");
        let mut engine =
            Engine::discover(&args, &Scope::Pid(pid), Some(view)).expect("pre-arm discover");
        assert!(engine.has_prearm_watches());
        let session = ScriptedSession::default();
        let reports: Vec<metrics::SlotReport> = Vec::new();
        finish_prearm_terminal(
            &mut engine,
            &session,
            &[],
            end,
            metrics::PrearmRead::scripted(Some(&reports), metrics::KernelEvidence::default()),
            0,
            Some(1000),
            None,
            false,
            None,
        );
        let watch = engine.discovery().modules[0]
            .watch
            .as_ref()
            .expect("finish renders every watch");
        assert_eq!(watch.until_ns, Some(1000));
        assert_eq!(watch.ended_by, Some(cause));
    }
}

#[test]
fn owned_prearm_hold_without_owned_child_threads_no_claim() {
    // A non-`run` scope has no owned child: no hold and no owned-run
    // claim, so the terminal builder keeps every window.
    assert_eq!(owned_prearm_hold(None), (None, false, None));
}

#[test]
fn compose_prearm_hold_pins_every_claim_shape() {
    use crate::discovery::pause::PauseGateHold;

    let held = || PauseGateHold {
        start_ns: Some(5),
        end_ns: Some(900),
        continuous: true,
    };
    // Owned run with a proven hold: the run's pre-spawn scope start
    // replaces the coordinator's arm bound, and the release bound
    // travels alongside for the builder's pre-release check.
    assert_eq!(
        compose_prearm_hold(Some(held()), Some(50), Some(1000), true),
        (
            Some(PauseGateHold {
                start_ns: Some(50),
                end_ns: Some(900),
                continuous: true,
            }),
            true,
            Some(1000),
        )
    );
    // Owned run without a scope start: the unboundable claim start
    // fails closed downstream, never silently armed.
    assert_eq!(
        compose_prearm_hold(Some(held()), None, Some(1000), true),
        (
            Some(PauseGateHold {
                start_ns: None,
                end_ns: Some(900),
                continuous: true,
            }),
            true,
            Some(1000),
        )
    );
    // Owned run without a release bound: the builder withholds every
    // proof, never silently barrier-covered.
    assert_eq!(
        compose_prearm_hold(Some(held()), Some(50), None, true),
        (
            Some(PauseGateHold {
                start_ns: Some(50),
                end_ns: Some(900),
                continuous: true,
            }),
            true,
            None,
        )
    );
    // Passive owned run: no hold, but the owned-run scope and release
    // bound stand.
    assert_eq!(
        compose_prearm_hold(None, Some(50), Some(1000), true),
        (None, true, Some(1000))
    );
    // Non-`run` scope: any hold-shaped input is dropped entirely.
    assert_eq!(
        compose_prearm_hold(Some(held()), Some(50), Some(1000), false),
        (None, false, None)
    );
}
