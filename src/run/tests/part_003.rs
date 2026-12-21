
#[test]
fn sudo_drop_refuses_an_unresolvable_account() {
    let resolve = |passwd: Option<PasswdRecord>, groups: Option<Vec<libc::gid_t>>| {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| passwd.clone(),
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                panic!("the sudo path resolves by uid, never by name");
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| groups.clone(),
            dir_owner: &|_: &Path| Some((true, 1000)),
        };
        ChildIdentity::for_invoker_with(
            [0; 3],
            [0; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1001")),
            &probes,
        )
    };
    let missing = resolve(None, Some(vec![1001])).unwrap_err();
    assert_eq!(
        missing.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
    let empty_name = resolve(
        Some(fake_passwd("", "/home/x", "/bin/sh", 1000, 1001)),
        Some(vec![1001]),
    )
    .unwrap_err();
    assert_eq!(
        empty_name.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
    let gid_mismatch = resolve(
        Some(fake_passwd(
            "testuser",
            "/home/testuser",
            "/bin/bash",
            1000,
            9999,
        )),
        Some(vec![9999]),
    )
    .unwrap_err();
    assert_eq!(
        gid_mismatch.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
    let no_groups = resolve(
        Some(fake_passwd(
            "testuser",
            "/home/testuser",
            "/bin/bash",
            1000,
            1001,
        )),
        None,
    )
    .unwrap_err();
    assert_eq!(
        no_groups.to_string(),
        "cannot resolve supplementary groups for the sudo invoker"
    );
    let empty_groups = resolve(
        Some(fake_passwd(
            "testuser",
            "/home/testuser",
            "/bin/bash",
            1000,
            1001,
        )),
        Some(Vec::new()),
    )
    .unwrap_err();
    assert_eq!(
        empty_groups.to_string(),
        "cannot resolve supplementary groups for the sudo invoker"
    );
}

#[test]
fn sudo_drop_skips_a_runtime_dir_it_cannot_prove() {
    for dir_owner in [None, Some((false, 1000)), Some((true, 0))] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| {
                Some(fake_passwd(
                    "testuser",
                    "/home/testuser",
                    "/bin/bash",
                    1000,
                    1001,
                ))
            },
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                panic!("the sudo path resolves by uid, never by name");
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1001]),
            dir_owner: &|_: &Path| dir_owner,
        };
        let identity = ChildIdentity::for_invoker_with(
            [0; 3],
            [0; 3],
            Some(OsStr::new("1000")),
            Some(OsStr::new("1001")),
            &probes,
        )
        .unwrap();
        let restored = identity.sudo_drop.as_ref().expect("account resolves");
        assert_eq!(restored.xdg_runtime_dir, None, "{dir_owner:?}");
    }
}

#[test]
fn production_dir_owner_rejects_symlink_runtime_dir() {
    // M1: a symlink at /run/user/<uid> is not a provable dir, even when
    // it points at a dir owned by the uid (lstat, not stat).
    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let owner = production_dir_owner(&link);
    assert!(
        !matches!(owner, Some((true, _))),
        "symlink must not prove as a runtime dir: {owner:?}"
    );
}

#[test]
fn sudo_drop_refuses_passwd_row_with_mismatched_uid() {
    // M2: the sudo-path row must name the requested uid, not just a
    // non-empty name with a matching gid.
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
            assert_eq!(uid, 1000);
            Some(fake_passwd(
                "testuser",
                "/home/testuser",
                "/bin/bash",
                9999,
                1001,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("the sudo path resolves by uid, never by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1001]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_invoker_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "SUDO_UID/SUDO_GID do not name one existing account"
    );
}

#[test]
fn run_user_refuses_gid_max_as_unknown() {
    // M3: a passwd row with gid 2^32-1 is no account on the --user path,
    // by name and by uid alike.
    for user in ["alice", "1001"] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
                Some(fake_passwd(
                    "alice",
                    "/home/alice",
                    "/bin/bash",
                    1001,
                    u32::MAX,
                ))
            },
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                Some(fake_passwd(
                    "alice",
                    "/home/alice",
                    "/bin/bash",
                    1001,
                    u32::MAX,
                ))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
            dir_owner: &|_: &Path| None,
        };
        let error = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new(user)),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("--user {user}: unknown account"),
            "user {user}"
        );
    }
}

#[test]
fn run_user_refuses_non_root_name_with_uid_zero() {
    // M4: only "root" and "0" may resolve to uid 0; any other spelling
    // (including a numeric alias like "00") refuses as unknown.
    for user in ["alice", "00", "000"] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
                Some(fake_passwd("alice", "/root", "/bin/bash", 0, 0))
            },
            passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
                Some(fake_passwd("alice", "/root", "/bin/bash", 0, 0))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![0]),
            dir_owner: &|_: &Path| Some((true, 0)),
        };
        let error = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new(user)),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("--user {user}: unknown account"),
            "user {user}"
        );
    }
}

#[test]
fn production_probes_resolve_the_current_user() {
    // SAFETY: getuid/getgid have no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let record = production_passwd_lookup(uid).expect("the test user has a passwd entry");
    assert!(!record.name.is_empty());
    // The by-name lookup agrees with the by-uid row (the `--user` path).
    let by_name = production_passwd_by_name(&record.name).expect("the test user resolves by name");
    assert_eq!((by_name.uid, by_name.gid), (record.uid, record.gid));
    assert_eq!((by_name.home, by_name.shell), (record.home, record.shell));
    let groups =
        production_group_lookup(&record.name, record.gid).expect("the test user has a group list");
    assert!(
        groups.contains(&record.gid),
        "initgroups list carries the primary group: {groups:?}"
    );
    let probes = InvokerProbes {
        passwd: &production_passwd_lookup,
        passwd_by_name: &production_passwd_by_name,
        grouplist: &production_group_lookup,
        dir_owner: &production_dir_owner,
    };
    let account = resolve_invoker_account_with(uid, gid, &probes);
    // The full resolution agrees with the passwd row: it succeeds for
    // the test user's own primary group and refuses any other.
    assert_eq!(account.is_ok(), record.gid == gid, "{account:?}");
    if record.gid == gid {
        let account = account.unwrap();
        assert_eq!(account.user, record.name);
        assert!(account.groups.contains(&gid), "{:?}", account.groups);
    }
}

#[test]
fn child_env_overrides_rewrite_only_the_account_variables() {
    let account = InvokerAccount {
        user: OsString::from("testuser"),
        home: OsString::from("/home/testuser"),
        shell: OsString::from("/bin/bash"),
        groups: vec![1001],
        xdg_runtime_dir: Some(OsString::from("/run/user/1000")),
    };
    let mut environment = child_environment([
        (OsString::from("HOME"), OsString::from("/root")),
        (OsString::from("USER"), OsString::from("root")),
        (OsString::from("LOGNAME"), OsString::from("root")),
        (OsString::from("SHELL"), OsString::from("/bin/sh")),
        (
            OsString::from("XDG_RUNTIME_DIR"),
            OsString::from("/run/user/0"),
        ),
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (OsString::from("SUDO_UID"), OsString::from("1000")),
        (
            OsString::from("SOFTHSM2_CONF"),
            OsString::from("/tmp/x.conf"),
        ),
    ])
    .unwrap();
    // I1: the drop path strips before overrides; a provable dir is re-added.
    strip_drop_mail(&mut environment);
    strip_drop_xdg_runtime_dir(&mut environment);
    apply_env_overrides(&mut environment, &drop_env_overrides(&account)).unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "PATH=/usr/bin:/bin",
            "SOFTHSM2_CONF=/tmp/x.conf",
            "USER=testuser",
            "LOGNAME=testuser",
            "HOME=/home/testuser",
            "SHELL=/bin/bash",
            "XDG_RUNTIME_DIR=/run/user/1000",
        ]
    );
}

#[test]
fn child_env_overrides_leave_empty_passwd_fields_alone() {
    let account = InvokerAccount {
        user: OsString::from("testuser"),
        home: OsString::new(),
        shell: OsString::new(),
        groups: vec![1001],
        xdg_runtime_dir: None,
    };
    assert_eq!(
        drop_env_overrides(&account),
        [
            (OsString::from("USER"), OsString::from("testuser")),
            (OsString::from("LOGNAME"), OsString::from("testuser")),
        ]
    );
    // I1: an unprovable runtime dir strips the inherited value (root's
    // /run/user/0 must not leak to the target); empty HOME/SHELL still
    // leave the inherited values alone. The strips mirror spawn_prepared's
    // drop path (strip before overrides, re-add only when provable).
    let mut environment = child_environment([
        (OsString::from("HOME"), OsString::from("/root")),
        (OsString::from("SHELL"), OsString::from("/bin/sh")),
        (
            OsString::from("XDG_RUNTIME_DIR"),
            OsString::from("/run/user/0"),
        ),
    ])
    .unwrap();
    strip_drop_mail(&mut environment);
    strip_drop_xdg_runtime_dir(&mut environment);
    apply_env_overrides(&mut environment, &drop_env_overrides(&account)).unwrap();
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "HOME=/root",
            "SHELL=/bin/sh",
            "USER=testuser",
            "LOGNAME=testuser",
        ]
    );
}

#[test]
fn child_env_overrides_with_no_drop_change_nothing() {
    let mut environment = child_environment([
        (OsString::from("HOME"), OsString::from("/home/user")),
        (OsString::from("PATH"), OsString::from("/bin")),
    ])
    .unwrap();
    let before = environment.clone();
    apply_env_overrides(&mut environment, &[]).unwrap();
    assert_eq!(environment, before);
}

#[test]
fn sudo_drop_notice_is_one_plain_line() {
    // M4: the -v notice names the uid alongside the account.
    assert_eq!(
        sudo_drop_notice(OsStr::new("/usr/bin/id"), OsStr::new("testuser"), 1000),
        "running /usr/bin/id as testuser (uid 1000) (groups and home restored)"
    );
    let notice = sudo_drop_notice(OsStr::new("id"), OsStr::new("testuser"), 1000);
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
}

#[test]
fn run_user_resolves_a_named_account_with_groups_and_home() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("a name selection must not resolve by uid");
        },
        passwd_by_name: &|user: &OsStr| -> Option<PasswdRecord> {
            assert_eq!(user, OsStr::new("alice"));
            Some(fake_passwd("alice", "/home/alice", "/bin/bash", 1001, 1002))
        },
        grouplist: &|user: &OsStr, gid: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            assert_eq!(user, OsStr::new("alice"));
            assert_eq!(gid, 1002);
            Some(vec![1002, 44])
        },
        dir_owner: &|path: &Path| -> Option<(bool, libc::uid_t)> {
            assert_eq!(path, Path::new("/run/user/1001"));
            Some((true, 1001))
        },
    };
    // SUDO_* names another account: the explicit selection wins.
    let identity = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        Some(OsStr::new("1000")),
        Some(OsStr::new("1000")),
        Some(OsStr::new("alice")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1001);
    assert_eq!(identity.gid, 1002);
    assert_eq!(identity.sudo_drop, None);
    let run_as = identity
        .run_as
        .as_ref()
        .expect("--user selects its own drop");
    assert_eq!(run_as.user, OsString::from("alice"));
    assert_eq!(run_as.home, OsString::from("/home/alice"));
    assert_eq!(run_as.groups, vec![44, 1002]);
    assert_eq!(
        run_as.xdg_runtime_dir.as_deref(),
        Some(OsStr::new("/run/user/1001"))
    );
}

#[test]
fn run_user_accepts_a_numeric_uid() {
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
            assert_eq!(uid, 1001);
            Some(fake_passwd("alice", "/home/alice", "/bin/bash", 1001, 1002))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("a numeric selection must not resolve by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let identity = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap();
    assert_eq!(identity.uid, 1001);
    assert_eq!(identity.gid, 1002);
    let run_as = identity.run_as.as_ref().expect("numeric --user resolves");
    assert_eq!(run_as.user, OsString::from("alice"));
    assert_eq!(run_as.xdg_runtime_dir, None);
}

#[test]
fn run_user_root_stays_root_on_purpose() {
    for value in ["root", "0"] {
        let probes = InvokerProbes {
            passwd: &|uid: libc::uid_t| -> Option<PasswdRecord> {
                assert_eq!(uid, 0);
                Some(fake_passwd("root", "/root", "/bin/bash", 0, 0))
            },
            passwd_by_name: &|user: &OsStr| -> Option<PasswdRecord> {
                assert_eq!(user, OsStr::new("root"));
                Some(fake_passwd("root", "/root", "/bin/bash", 0, 0))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![0]),
            dir_owner: &|_: &Path| Some((true, 0)),
        };
        let identity = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new(value)),
            &probes,
        )
        .unwrap();
        assert_eq!((identity.uid, identity.gid), (0, 0), "{value}");
        let run_as = identity.run_as.as_ref().expect("root resolves");
        assert_eq!(run_as.user, OsString::from("root"), "{value}");
    }
}

#[test]
fn run_user_refuses_unknown_accounts() {
    let resolve = |user: &OsStr| {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| None,
            passwd_by_name: &|_: &OsStr| None,
            grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1001]),
            dir_owner: &|_: &Path| None,
        };
        ChildIdentity::for_run_selection_with([0; 3], [0; 3], None, None, Some(user), &probes)
    };
    for value in ["alice", "1001", "4294967296", "+1000", " 1000", "1000 ", ""] {
        let error = resolve(OsStr::new(value)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("--user {value}: unknown account"),
            "{value:?}"
        );
    }
    // A NUL cannot reach the by-name lookup at all.
    assert_eq!(
        production_passwd_by_name(OsStr::from_bytes(b"al\x00ice")),
        None
    );
    // A row with an empty name is no account either.
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| None,
        passwd_by_name: &|_: &OsStr| Some(fake_passwd("", "/home/x", "/bin/sh", 1001, 1002)),
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("alice")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user alice: unknown account");
    // A numeric selection whose row names another uid is refused, not trusted.
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| {
            Some(fake_passwd(
                "mallory",
                "/home/mallory",
                "/bin/sh",
                6666,
                6666,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("a numeric selection must not resolve by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![6666]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("1001")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user 1001: unknown account");
}

#[test]
fn run_user_refuses_uid_max_as_unknown() {
    // Numeric form: a passwd source serving uid 2^32-1 must refuse with
    // the plain preflight message, never reach setresuid(-1).
    let probes = InvokerProbes {
        passwd: &|uid: libc::uid_t| {
            assert_eq!(uid, u32::MAX);
            Some(fake_passwd(
                "maxuser",
                "/home/maxuser",
                "/bin/sh",
                u32::MAX,
                1002,
            ))
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("a numeric selection must not resolve by name");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("4294967295")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user 4294967295: unknown account");
    // Named form: a row naming uid 2^32-1 is no account either.
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("a name selection must not resolve by uid");
        },
        passwd_by_name: &|user: &OsStr| {
            assert_eq!(user, OsStr::new("alice"));
            Some(fake_passwd(
                "alice",
                "/home/alice",
                "/bin/sh",
                u32::MAX,
                1002,
            ))
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| Some(vec![1002]),
        dir_owner: &|_: &Path| None,
    };
    let error = ChildIdentity::for_run_selection_with(
        [0; 3],
        [0; 3],
        None,
        None,
        Some(OsStr::new("alice")),
        &probes,
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "--user alice: unknown account");
}

#[test]
fn run_user_needs_root_and_refuses_set_id_observers() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("refused before any lookup");
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("refused before any lookup");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            panic!("refused before any lookup");
        },
        dir_owner: &|_: &Path| -> Option<(bool, libc::uid_t)> {
            panic!("refused before any lookup");
        },
    };
    // Unprivileged, even with sudo variables set: euid decides, and
    // `--user` has no root-group branch.
    for gids in [[1000; 3], [0; 3]] {
        let error = ChildIdentity::for_run_selection_with(
            [1000; 3],
            gids,
            Some(OsStr::new("1000")),
            Some(OsStr::new("1000")),
            Some(OsStr::new("alice")),
            &probes,
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "--user needs root (sudo)", "{gids:?}");
    }
    // Set-id observers refuse before the root check, as root or not.
    for (uids, gids) in [
        ([1000, 0, 0], [0; 3]),
        ([0, 0, 1000], [0; 3]),
        ([0; 3], [1000, 0, 0]),
    ] {
        let error = ChildIdentity::for_run_selection_with(
            uids,
            gids,
            None,
            None,
            Some(OsStr::new("alice")),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "refusing owned child with set-id observer credentials",
            "{uids:?}/{gids:?}"
        );
    }
}

#[test]
fn run_user_group_failures_name_the_selection() {
    for groups in [None, Some(Vec::new())] {
        let probes = InvokerProbes {
            passwd: &|_: libc::uid_t| None,
            passwd_by_name: &|_: &OsStr| {
                Some(fake_passwd("alice", "/home/alice", "/bin/bash", 1001, 1002))
            },
            grouplist: &|_: &OsStr, _: libc::gid_t| groups.clone(),
            dir_owner: &|_: &Path| None,
        };
        let error = ChildIdentity::for_run_selection_with(
            [0; 3],
            [0; 3],
            None,
            None,
            Some(OsStr::new("alice")),
            &probes,
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "--user alice: cannot resolve supplementary groups",
            "{groups:?}"
        );
    }
}

#[test]
fn default_selection_without_user_is_unchanged() {
    let probes = InvokerProbes {
        passwd: &|_: libc::uid_t| -> Option<PasswdRecord> {
            panic!("no account database on these paths");
        },
        passwd_by_name: &|_: &OsStr| -> Option<PasswdRecord> {
            panic!("no account database on these paths");
        },
        grouplist: &|_: &OsStr, _: libc::gid_t| -> Option<Vec<libc::gid_t>> {
            panic!("no account database on these paths");
        },
        dir_owner: &|_: &Path| -> Option<(bool, libc::uid_t)> {
            panic!("no account database on these paths");
        },
    };
    // Unprivileged: self, no drop of either kind.
    let identity =
        ChildIdentity::for_run_selection_with([1000; 3], [1001; 3], None, None, None, &probes)
            .unwrap();
    assert_eq!((identity.uid, identity.gid), (1000, 1001));
    assert_eq!(identity.sudo_drop, None);
    assert_eq!(identity.run_as, None);
    // Root without sudo still needs its explicit target (message unchanged).
    let error = ChildIdentity::for_run_selection_with([0; 3], [0; 3], None, None, None, &probes)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "root observer requires a valid non-root SUDO_UID"
    );
}

#[test]
fn run_as_notice_is_one_plain_line() {
    // M4: the -v notice names the uid alongside the account.
    assert_eq!(
        run_as_notice(OsStr::new("/usr/bin/id"), OsStr::new("alice"), 1001),
        "running /usr/bin/id as alice (uid 1001)"
    );
    let notice = run_as_notice(OsStr::new("id"), OsStr::new("alice"), 1001);
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
}

#[test]
fn identity_notices_escape_hostile_names() {
    for notice in [
        sudo_drop_notice(OsStr::new("/bin/x\nINJECTED"), OsStr::new("a\x1blb"), 1000),
        run_as_notice(OsStr::new("/bin/x\nINJECTED"), OsStr::new("a\x1blb"), 1001),
    ] {
        assert_eq!(notice.lines().count(), 1, "{notice:?}");
        assert!(notice.contains(r"/bin/x\nINJECTED"), "{notice:?}");
        assert!(notice.contains(r"a\u{1b}lb"), "{notice:?}");
    }
}

#[test]
fn child_env_removal_notice_escapes_control_characters() {
    let notice = child_env_removal_notice([
        (
            OsString::from("SUDO_EVIL\nINJECTED"),
            OsString::from("s3cret"),
        ),
        (
            OsString::from("P11SCOPE_X\x1b[2J"),
            OsString::from("s3cret"),
        ),
    ])
    .unwrap();
    assert_eq!(notice.lines().count(), 1, "{notice:?}");
    assert!(notice.contains(r"SUDO_EVIL\nINJECTED"), "{notice:?}");
    assert!(notice.contains(r"P11SCOPE_X\u{1b}[2J"), "{notice:?}");
    assert!(!notice.contains("s3cret"), "{notice:?}");
}

#[test]
fn drop_mail_strips_only_the_mailbox_name() {
    let mut environment = child_environment([
        (
            OsString::from("MAIL"),
            OsString::from("/var/spool/mail/root"),
        ),
        (OsString::from("MAILMAN"), OsString::from("kept")),
        (OsString::from("XMAIL"), OsString::from("kept")),
        (OsString::from("PATH"), OsString::from("/bin")),
    ])
    .unwrap();
    strip_drop_mail(&mut environment);
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(environment, ["MAILMAN=kept", "XMAIL=kept", "PATH=/bin"]);
    let mut bare = child_environment([(OsString::from("PATH"), OsString::from("/bin"))]).unwrap();
    let before = bare.clone();
    strip_drop_mail(&mut bare);
    assert_eq!(bare, before);
}

#[test]
fn drop_xdg_runtime_dir_strips_only_the_runtime_name() {
    // I1: exact-name match; near-miss names and other variables stay.
    let mut environment = child_environment([
        (
            OsString::from("XDG_RUNTIME_DIR"),
            OsString::from("/run/user/0"),
        ),
        (OsString::from("XDG_RUNTIME_DIRS"), OsString::from("kept")),
        (OsString::from("XXDG_RUNTIME_DIR"), OsString::from("kept")),
        (OsString::from("PATH"), OsString::from("/bin")),
    ])
    .unwrap();
    strip_drop_xdg_runtime_dir(&mut environment);
    let environment: Vec<_> = environment
        .iter()
        .map(|entry| entry.to_str().unwrap())
        .collect();
    assert_eq!(
        environment,
        [
            "XDG_RUNTIME_DIRS=kept",
            "XXDG_RUNTIME_DIR=kept",
            "PATH=/bin"
        ]
    );
    let mut bare = child_environment([(OsString::from("PATH"), OsString::from("/bin"))]).unwrap();
    let before = bare.clone();
    strip_drop_xdg_runtime_dir(&mut bare);
    assert_eq!(bare, before);
}

#[test]
fn runtime_dir_parent_trusted_rejects_untrusted_parents() {
    // M1: root-owned and not group/other-writable, not a symlink, a dir.
    // / is the success witness (0755 root); /tmp fails on writability.
    assert!(runtime_dir_parent_trusted(Path::new("/")), "/ must trust");
    assert!(
        !runtime_dir_parent_trusted(Path::new("/tmp")),
        "/tmp is writable"
    );
    let directory = tempfile::tempdir().unwrap();
    // Ownership: a dir not owned by root never vouches. When running as
    // root (privileged lanes, containers), chown one to a non-root uid
    // first; 65534 need not name an account for the ownership check.
    let owned = directory.path().join("owned");
    std::fs::create_dir(&owned).unwrap();
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        let path =
            std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(owned.as_os_str()))
                .unwrap();
        // SAFETY: path is NUL-terminated.
        assert_eq!(unsafe { libc::chown(path.as_ptr(), 65534, 65534) }, 0);
    }
    assert!(
        !runtime_dir_parent_trusted(&owned),
        "a non-root-owned dir never vouches"
    );
    // Perms: group/other-writable never vouches, even when root-owned.
    let writable = directory.path().join("writable");
    std::fs::create_dir(&writable).unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(
        !runtime_dir_parent_trusted(&writable),
        "a writable dir never vouches"
    );
    let link = directory.path().join("link");
    std::os::unix::fs::symlink("/", &link).unwrap();
    assert!(
        !runtime_dir_parent_trusted(&link),
        "a symlink parent never vouches"
    );
    let missing = directory.path().join("missing");
    assert!(
        !runtime_dir_parent_trusted(&missing),
        "a missing parent never vouches"
    );
    // The live parent vouches on a normal host (root-owned 0755); when
    // /run/user is absent (a container without logind), the check fails
    // closed and the runtime dir is simply never re-added.
    if Path::new("/run/user").exists() {
        assert!(
            runtime_dir_parent_trusted(Path::new("/run/user")),
            "/run/user must trust when present"
        );
    }
}
