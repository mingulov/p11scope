//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/scope.rs

use super::*;
use p11scope_ebpf_common::{
    FLAG_POLICY_AGGREGATE, FLAG_POLICY_ALLOWLISTED, FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
    FLAG_SYSTEM_FILTER, valid_config,
};

#[test]
fn config_requires_exactly_one_scope_and_one_policy() {
    for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
        for policy in [
            FLAG_POLICY_ALLOWLISTED,
            FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
            FLAG_POLICY_AGGREGATE,
        ] {
            assert!(valid_config(scope | policy));
        }
    }

    for invalid in [
        0,
        FLAG_PID_FILTER,
        FLAG_SYSTEM_FILTER,
        FLAG_POLICY_ALLOWLISTED,
        FLAG_PID_FILTER | FLAG_CGROUP_FILTER | FLAG_POLICY_ALLOWLISTED,
        FLAG_PID_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
        FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
        FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_POLICY_AGGREGATE,
        FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
        FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED | (1 << 63),
    ] {
        assert!(
            !valid_config(invalid),
            "accepted invalid CONFIG {invalid:#x}"
        );
    }
}

#[test]
fn cgroup_constructor_uses_the_directory_inode() {
    let root = tempfile::tempdir().unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let expected = std::fs::metadata(root.path()).unwrap().ino();
    let Scope::Cgroup { id, .. } = cgroup(root.path()).unwrap() else {
        unreachable!()
    };
    assert_eq!(id, expected);
}

/// M-3: only a cgroup2 directory is a capture scope.
#[test]
fn capture_cgroup_refuses_a_directory_that_is_not_cgroup_v2() {
    let plain = tempfile::tempdir().unwrap();
    let error = format!("{:#}", capture_cgroup(plain.path()).unwrap_err());
    assert!(error.contains("not a cgroup v2 directory"), "{error}");
    assert!(error.contains("/sys/fs/cgroup"), "{error}");
    if filesystem_magic(&File::open("/sys/fs/cgroup").unwrap()).unwrap() == CGROUP2_SUPER_MAGIC {
        assert!(capture_cgroup(Path::new("/sys/fs/cgroup")).is_ok());
    }
}

#[test]
fn missing_cgroup_path_errors_loudly() {
    let e = cgroup(Path::new("/sys/fs/cgroup/definitely-not-here")).unwrap_err();
    assert!(e.to_string().contains("reading cgroup path"));
}

#[test]
fn cgroup_path_refuses_symlink_components() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real.slice");
    std::fs::create_dir(&real).unwrap();
    let link = root.path().join("link.slice");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let e = cgroup(&link).unwrap_err();
    assert!(
        format!("{e:?}").contains("symlink"),
        "symlinked cgroup scope must fail loudly, not follow: {e:?}"
    );
    // Intermediate components are covered too.
    let nested = link.join("real.slice");
    let e = cgroup(&nested).unwrap_err();
    assert!(
        format!("{e:?}").contains("symlink"),
        "nested symlinked cgroup scope must fail loudly: {e:?}"
    );
}

#[test]
fn publish_uses_the_retained_cgroup_fd() {
    use std::os::unix::fs::MetadataExt as _;

    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("target.scope");
    let impostor = root.path().join("impostor.scope");
    std::fs::create_dir(&real).unwrap();
    std::fs::create_dir(&impostor).unwrap();
    let scope = cgroup(&real).unwrap();
    let Scope::Cgroup { dir, .. } = &scope else {
        unreachable!()
    };
    let retained_inode = dir.metadata().unwrap().ino();
    let stash = root.path().join("moved.scope");
    std::fs::rename(&real, &stash).unwrap();
    std::fs::rename(&impostor, &real).unwrap();

    publish_cgroup_fd_with(dir, |candidate| {
        assert_eq!(candidate.metadata().unwrap().ino(), retained_inode);
        Ok(())
    })
    .unwrap();
}

#[test]
fn label_finds_a_nested_directory_by_inode() {
    use std::os::unix::fs::MetadataExt as _;
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("kubepods.slice").join("pod-123.slice");
    std::fs::create_dir_all(&nested).unwrap();
    let target = std::fs::metadata(&nested).unwrap().ino();

    let got = label(root.path(), target).expect("nested directory must be found");
    assert_eq!(got, "kubepods.slice/pod-123.slice");
}

#[test]
fn label_is_none_when_no_directory_matches() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("a")).unwrap();
    assert_eq!(label(root.path(), 0xdead_beef), None);
}

#[test]
fn label_returns_only_the_run_cgroup_leaf_for_nested_run_groups() {
    use std::os::unix::fs::MetadataExt as _;
    let root = tempfile::tempdir().unwrap();
    let nested = root
        .path()
        .join("user.slice")
        .join("user-1000.slice")
        .join("p11scope-run-0123456789abcdef");
    std::fs::create_dir_all(&nested).unwrap();
    let target = std::fs::metadata(&nested).unwrap().ino();

    let got = label(root.path(), target).expect("nested run group must be found");
    assert_eq!(got, "p11scope-run-0123456789abcdef");
    assert!(
        !got.contains('/'),
        "the published label is the leaf only, never the full path: {got:?}"
    );
}

#[test]
fn label_publishes_workload_sub_cgroups_from_the_run_component_on() {
    use std::os::unix::fs::MetadataExt as _;
    let root = tempfile::tempdir().unwrap();
    let sub = root
        .path()
        .join("user.slice")
        .join("user-1000.slice")
        .join("session-c2.scope")
        .join("p11scope-run-0123456789abcdef")
        .join("workers")
        .join("a");
    std::fs::create_dir_all(&sub).unwrap();
    let target = std::fs::metadata(&sub).unwrap().ino();

    let got = label(root.path(), target).expect("the workload sub-cgroup must be found");
    assert_eq!(got, "p11scope-run-0123456789abcdef/workers/a");
    for private in ["user.slice", "user-1000", "session-c2"] {
        assert!(
            !got.contains(private),
            "the label never carries the UID/session part {private}: {got:?}"
        );
    }

    // Healthy twin: a cgroup outside any run group keeps its path.
    let plain = root.path().join("system.slice").join("app.service");
    std::fs::create_dir_all(&plain).unwrap();
    let target = std::fs::metadata(&plain).unwrap().ino();
    assert_eq!(
        label(root.path(), target).as_deref(),
        Some("system.slice/app.service")
    );
}

#[test]
fn run_cgroup_place_uses_the_stored_cgroup_root() {
    let root = tempfile::tempdir().unwrap();
    let group = RunCgroup::create(root.path()).expect("create the run group under tmpfs");
    // Our own pid: its /proc cgroup line is always readable, and its
    // real cgroup is never the tmpfs group, so place must refuse.
    let error = format!("{:#}", group.place(std::process::id()).unwrap_err());
    assert!(
        error.contains(&root.path().display().to_string()),
        "place must join the readback with the stored root, not /sys/fs/cgroup: {error}"
    );
    assert!(
        !error.contains("/sys/fs/cgroup"),
        "place must not hardcode the production root for a tmpfs group: {error}"
    );
}

#[test]
fn run_cgroup_retention_notice_names_the_leaf_unless_verbose() {
    let root = tempfile::tempdir().unwrap();
    let nested = root.path().join("user.slice").join("user-1000.slice");
    std::fs::create_dir_all(&nested).unwrap();
    let mut group = RunCgroup::create(&nested).expect("create the run group");
    let leaf = group
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a leaf name")
        .to_string();
    let quiet = group.retention_notice();
    assert!(
        quiet.contains(&leaf) && !quiet.contains("user.slice"),
        "the default notice names the leaf only: {quiet:?}"
    );
    group.set_verbose(true);
    let loud = group.retention_notice();
    assert!(
        loud.contains(&group.path().display().to_string()),
        "the verbose notice may name the full path: {loud:?}"
    );
}

/// I4 witness publication fake: models a marker object when
/// `witness_map` is set, a marker-less object otherwise.
#[derive(Default)]
struct WitnessMaps {
    pids: BTreeMap<u32, u64>,
    starts: BTreeMap<u32, u64>,
    config: BTreeMap<u32, u64>,
    witness_map: bool,
    starts_readback: Option<BTreeMap<u32, u64>>,
}

impl ScopePublicationIo for WitnessMaps {
    fn insert_pid(&mut self, pid: u32, token: u64) -> Result<()> {
        self.pids.insert(pid, token);
        Ok(())
    }

    fn insert_pid_start(&mut self, pid: u32, tick: u64) -> Result<bool> {
        if !self.witness_map {
            return Ok(false);
        }
        self.starts.insert(pid, tick);
        Ok(true)
    }

    fn insert_cgroup(&mut self, directory: File) -> Result<()> {
        let _ = directory;
        Ok(())
    }

    fn read_pids(&mut self) -> Result<BTreeMap<u32, u64>> {
        Ok(self.pids.clone())
    }

    fn read_pid_starts(&mut self) -> Result<BTreeMap<u32, u64>> {
        if !self.witness_map {
            return Ok(BTreeMap::new());
        }
        Ok(self
            .starts_readback
            .clone()
            .unwrap_or_else(|| self.starts.clone()))
    }

    fn write_config(&mut self, index: u32, value: u64) -> Result<()> {
        self.config.insert(index, value);
        Ok(())
    }

    fn read_config(&mut self, index: u32) -> Result<u64> {
        Ok(self.config.get(&index).copied().unwrap_or(0))
    }
}

#[test]
fn pid_scope_publishes_the_start_tick_next_to_the_pid() {
    let mut maps = WitnessMaps {
        witness_map: true,
        ..WitnessMaps::default()
    };
    publish_detailed_with(
        &Scope::Pid(4242),
        CapturePolicy::Allowlisted,
        None,
        false,
        Some(777),
        None,
        &mut maps,
    )
    .unwrap();
    assert_eq!(maps.pids, BTreeMap::from([(4242, 1)]));
    assert_eq!(maps.starts, BTreeMap::from([(4242, 777)]));
    assert_eq!(
        maps.config.get(&CFG_FLAGS),
        Some(&(FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED))
    );
}

#[test]
fn pid_scope_start_tick_readback_mismatch_is_refused_never_a_fallback() {
    for actual in [
        BTreeMap::new(),
        BTreeMap::from([(4242, 778)]),
        BTreeMap::from([(4243, 777)]),
        BTreeMap::from([(4242, 777), (4243, 777)]),
    ] {
        let mut maps = WitnessMaps {
            witness_map: true,
            starts_readback: Some(actual),
            ..WitnessMaps::default()
        };
        let error = publish_detailed_with(
            &Scope::Pid(4242),
            CapturePolicy::Allowlisted,
            None,
            false,
            Some(777),
            None,
            &mut maps,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("PID_START_TICK"),
            "a witness mismatch must refuse loudly: {error:#}"
        );
    }
}

#[test]
fn pid_scope_without_a_witness_map_skips_the_witness_and_succeeds() {
    let mut maps = WitnessMaps::default();
    publish_detailed_with(
        &Scope::Pid(4242),
        CapturePolicy::Allowlisted,
        None,
        false,
        Some(777),
        None,
        &mut maps,
    )
    .unwrap();
    assert_eq!(maps.pids, BTreeMap::from([(4242, 1)]));
    assert!(maps.starts.is_empty());
}

#[test]
fn non_pid_scopes_publish_no_witness() {
    let root = tempfile::tempdir().unwrap();
    for scope in [Scope::System, cgroup(root.path()).unwrap()] {
        let mut maps = WitnessMaps {
            witness_map: true,
            ..WitnessMaps::default()
        };
        publish_detailed_with(
            &scope,
            CapturePolicy::Allowlisted,
            None,
            false,
            pid_start_tick_of(&scope, None).unwrap(),
            None,
            &mut maps,
        )
        .unwrap();
        assert!(maps.starts.is_empty());
    }
}

/// A run-tree session publishes the cgroup filter beside one
/// PID_FILTER row: the owned child's pause token. Membership is
/// proven through the retained descriptor before any map write.
#[test]
fn publish_run_cgroup_writes_owned_child_pause_row() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("cgroup.procs"), "4242\n").unwrap();
    let scope = cgroup(root.path()).unwrap();
    let mut maps = WitnessMaps::default();
    publish_detailed_with(
        &scope,
        CapturePolicy::Allowlisted,
        Some(99),
        false,
        None,
        Some(4242),
        &mut maps,
    )
    .unwrap();
    assert_eq!(maps.pids, BTreeMap::from([(4242, 99)]));
    assert_eq!(
        maps.config.get(&CFG_FLAGS),
        Some(&(FLAG_CGROUP_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED))
    );
    assert!(valid_config(maps.config[&CFG_FLAGS]));
}

/// A pause generation on a cgroup scope without the owned child
/// refuses loudly: no token source, no anonymous pause row.
#[test]
fn publish_cgroup_pause_without_owned_child_refuses() {
    let root = tempfile::tempdir().unwrap();
    let scope = cgroup(root.path()).unwrap();
    let mut maps = WitnessMaps::default();
    let error = publish_detailed_with(
        &scope,
        CapturePolicy::Allowlisted,
        Some(99),
        false,
        None,
        None,
        &mut maps,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("requires the owned child"),
        "{error:#}"
    );
    assert!(maps.pids.is_empty());
}

/// An owned child that is not the selected PID refuses: only the
/// exact child, or none, rides beside a PID scope.
#[test]
fn publish_pid_scope_rejects_foreign_owned_child() {
    let mut maps = WitnessMaps::default();
    let error = publish_detailed_with(
        &Scope::Pid(41),
        CapturePolicy::Allowlisted,
        Some(99),
        false,
        None,
        Some(42),
        &mut maps,
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("does not match"), "{error:#}");
    assert!(maps.pids.is_empty());
}

/// System scope never names one owned child; the combination is
/// a caller bug and refuses instead of publishing.
#[test]
fn publish_system_scope_rejects_owned_child() {
    let mut maps = WitnessMaps::default();
    let error = publish_detailed_with(
        &Scope::System,
        CapturePolicy::Allowlisted,
        None,
        false,
        None,
        Some(42),
        &mut maps,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("never names one owned child"),
        "{error:#}"
    );
}

/// Without a pause generation the owned child rides through
/// untouched: an unpaused run-tree session publishes the bare
/// cgroup filter, exactly like an unowned cgroup scope.
#[test]
fn publish_cgroup_without_generation_ignores_owned_child() {
    let root = tempfile::tempdir().unwrap();
    let scope = cgroup(root.path()).unwrap();
    let mut maps = WitnessMaps::default();
    publish_detailed_with(
        &scope,
        CapturePolicy::Allowlisted,
        None,
        false,
        None,
        Some(4242),
        &mut maps,
    )
    .unwrap();
    assert!(maps.pids.is_empty());
    assert_eq!(
        maps.config.get(&CFG_FLAGS),
        Some(&(FLAG_CGROUP_FILTER | FLAG_POLICY_ALLOWLISTED))
    );
}

/// A degraded exact-PID run carries its owned child beside the
/// matching PID scope: the publication is the ordinary PID row.
#[test]
fn publish_pid_scope_accepts_matching_owned_child() {
    let mut maps = WitnessMaps::default();
    publish_detailed_with(
        &Scope::Pid(42),
        CapturePolicy::Allowlisted,
        Some(99),
        false,
        None,
        Some(42),
        &mut maps,
    )
    .unwrap();
    assert_eq!(maps.pids, BTreeMap::from([(42, 99)]));
}

#[test]
fn pid_start_tick_of_reads_the_live_target_and_refuses_the_dead() {
    let live = std::process::id();
    assert_eq!(
        pid_start_tick_of(&Scope::Pid(live), None).unwrap(),
        Some(crate::process::process_start_time(live).unwrap())
    );
    assert_eq!(pid_start_tick_of(&Scope::System, None).unwrap(), None);
    let root = tempfile::tempdir().unwrap();
    assert_eq!(
        pid_start_tick_of(&cgroup(root.path()).unwrap(), None).unwrap(),
        None
    );
    let error = pid_start_tick_of(&Scope::Pid(u32::MAX), None).unwrap_err();
    assert!(
        format!("{error:#}").contains("start time"),
        "a dead target must refuse loudly: {error:#}"
    );
}

#[test]
fn pid_start_tick_with_a_matching_pin_accepts() {
    // I4: the bound witness accepts when the fresh read equals the
    // selected pin and the pin is still the same process.
    let live = std::process::id();
    let pin = crate::process::PidPin::open(live).expect("pin self");
    assert_eq!(
        pid_start_tick_of(&Scope::Pid(live), Some(&pin)).expect("matching pin accepts"),
        Some(crate::process::process_start_time(live).expect("read self tick"))
    );
}

#[test]
fn pid_start_tick_with_a_mismatched_pin_refuses() {
    // I4: a PID reused between selection and publication carries
    // another tick; the witness refuses instead of binding the reuser.
    let live = std::process::id();
    let pin = crate::process::PidPin::test_proc_only(live);
    let error =
        pid_start_tick_of(&Scope::Pid(live), Some(&pin)).expect_err("a mismatched pin must refuse");
    assert!(
        format!("{error:#}").contains("differs from the pinned"),
        "mismatch refusal names both ticks: {error:#}"
    );
}

#[test]
fn pid_start_tick_with_a_stale_pin_refuses() {
    // I4: the target exits after selection but before publication (a
    // zombie: its /proc stat still reads, with the pinned tick); the
    // witness refuses instead of binding the dead number.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();
    let pin = crate::process::PidPin::open(pid).expect("pin the child");
    let pinned = pin.start_time().expect("the pin retains a start time");
    child.kill().expect("kill the child");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while pin.still_the_same() {
        assert!(
            std::time::Instant::now() < deadline,
            "the killed child must exit promptly"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // The zombie's stat still reads with the pinned tick: only the
    // sameness check refuses, never a read failure.
    assert_eq!(
        crate::process::process_start_time(pid).expect("zombie stat reads"),
        pinned
    );
    let result = pid_start_tick_of(&Scope::Pid(pid), Some(&pin));
    child.wait().expect("reap the child");
    let error = result.expect_err("a stale pin must refuse");
    assert!(
        format!("{error:#}").contains("no longer the same"),
        "stale refusal names the cause: {error:#}"
    );
}

#[test]
fn timens_boottime_offset_reads_the_boottime_line() {
    // I4 minor: the offset detector fires on any nonzero field and
    // stays quiet on zeros; a missing or malformed boottime line
    // fails closed (None), never quiet.
    for (text, expected) in [
        (
            "monotonic           0         0\nboottime            0         0\n",
            Some(false),
        ),
        (
            "monotonic           0         0\nboottime         3600         0\n",
            Some(true),
        ),
        ("boottime            0         5\n", Some(true)),
        ("boottime           -1         0\n", Some(true)),
        ("monotonic           0         0\n", None),
        ("boottime            0         x\n", None),
        ("boottime\n", None),
        ("", None),
    ] {
        assert_eq!(timens_boottime_offset(text), expected, "{text:?}");
    }
}

#[test]
fn reader_timens_check_agrees_with_the_live_offsets_file() {
    // I4 minor: the live check parses the same file the same way;
    // self-consistent on any host, with or without an offset.
    match std::fs::read_to_string("/proc/self/timens_offsets") {
        Ok(text) => assert_eq!(
            reader_timens_skews_boottime().expect("live check reads"),
            timens_boottime_offset(&text).unwrap_or(true)
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            assert!(!reader_timens_skews_boottime().expect("absent file means no skew"))
        }
        Err(error) => panic!("unexpected offsets read failure: {error}"),
    }
}

#[test]
fn run_cgroup_name_is_hex_suffixed_unique_and_pid_free() {
    // The run cgroup name carries a random suffix: fixed prefix, 16
    // lowercase hex digits, unique across calls, and never the
    // observer's PID (a best-effort cgroup label may publish it).
    let pid = std::process::id().to_string();
    let mut names = std::collections::BTreeSet::new();
    for _ in 0..256 {
        let name = run_cgroup_name().expect("naming never fails on a live host");
        assert!(name.starts_with("p11scope-run-"), "{name}");
        let suffix = name.strip_prefix("p11scope-run-").unwrap();
        assert_eq!(suffix.len(), 16, "{name}");
        assert!(
            suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{name}"
        );
        assert!(
            names.insert(name.clone()),
            "duplicate run cgroup name: {name}"
        );
    }
    // Random hex can contain the PID's digits by chance (about 5% of
    // 256-name runs for a 4-digit PID), so count instead of failing on
    // one hit: a PID-derived name would contain it in every call. A
    // one-digit PID (a container init) appears in most random names.
    if pid.len() < 2 {
        return;
    }
    let pid_hits = names.iter().filter(|name| name.contains(&pid)).count();
    assert!(
        pid_hits < names.len() / 4,
        "the name must not leak the PID {pid}: {pid_hits} of {} names contain it",
        names.len()
    );
}

#[test]
fn run_cgroup_create_then_drop_removes_the_empty_dir() {
    let base = tempfile::tempdir().unwrap();
    let path = {
        let group = RunCgroup::create(base.path()).expect("create in a writable dir");
        assert!(group.path().starts_with(base.path()));
        assert!(group.path().is_dir());
        group.path().to_path_buf()
    };
    assert!(!path.exists(), "dropping removes the empty run cgroup");
}

#[test]
fn run_cgroup_drop_keeps_a_nonempty_dir() {
    // Handed-back survivors keep the directory alive: Drop only
    // retries the removal, never forces it.
    let base = tempfile::tempdir().unwrap();
    let group = RunCgroup::create(base.path()).expect("create in a writable dir");
    let path = group.path().to_path_buf();
    std::fs::write(path.join("cgroup.procs"), "1\n").unwrap();
    drop(group);
    assert!(path.is_dir(), "a nonempty run cgroup must survive Drop");
}

#[test]
fn run_cgroup_drop_notices_a_retained_dir() {
    // The retention notice names the leaf and counts planted
    // members (never PIDs); an empty or already-gone directory
    // stays silent. The full path appears only when verbose.
    let base = tempfile::tempdir().unwrap();
    let group = RunCgroup::create(base.path()).expect("create in a writable dir");
    assert_eq!(group.remove_best_effort(), None);
    assert!(!group.path().exists(), "the empty dir is removed");
    assert_eq!(
        group.remove_best_effort(),
        None,
        "an already-gone dir stays silent"
    );
    let group = RunCgroup::create(base.path()).expect("create in a writable dir");
    std::fs::write(group.path().join("cgroup.procs"), "11\n22\n").unwrap();
    let notice = group.remove_best_effort().expect("a retained dir notices");
    assert!(
        notice.contains("is retained: 2 members are still present"),
        "{notice}"
    );
    let leaf = group
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .expect("a leaf name");
    assert!(notice.contains(leaf), "{notice}");
    assert!(group.path().is_dir(), "retention still never forces");
}

#[test]
fn run_cgroup_create_names_its_base_on_failure() {
    let base = tempfile::tempdir().unwrap();
    let missing = base.path().join("no-such-base");
    let error = RunCgroup::create(&missing).expect_err("a missing base must fail");
    assert!(
        format!("{error:#}").contains("no-such-base"),
        "the failure names the base: {error:#}"
    );
}

#[test]
fn run_cgroup_place_reports_a_failed_landing() {
    // Placement writes the PID then proves the landing via
    // /proc/<pid>/cgroup: on a tmpfs stand-in the write lands but the
    // kernel never moves the process, so the readback must refuse loudly.
    let base = tempfile::tempdir().unwrap();
    let group = RunCgroup::create(base.path()).expect("create in a writable dir");
    let pid = std::process::id();
    let error = group.place(pid).expect_err("a tmpfs stand-in cannot place");
    let text = format!("{error:#}");
    let proc = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("own cgroup reads");
    let expected = if proc.lines().any(|line| line.starts_with("0::")) {
        "did not land"
    } else {
        "no cgroup v2 entry"
    };
    assert!(text.contains(expected), "{text}");
    assert_eq!(
        std::fs::read_to_string(group.path().join("cgroup.procs")).unwrap(),
        format!("{pid}\n"),
        "the placement write precedes the readback"
    );
}

#[test]
fn run_cgroup_placement_parser_reads_the_v2_line() {
    for (text, expected) in [
        (
            "12:memory:/user.slice\n0::/user.slice/user-1000.slice\n",
            Some("user.slice/user-1000.slice"),
        ),
        ("0::/\n", Some("")),
        ("0::/p11scope-run-abc\n", Some("p11scope-run-abc")),
        ("12:memory:/user.slice\n", None),
        ("", None),
    ] {
        assert_eq!(parse_cgroup_v2_relative(text), expected, "{text:?}");
    }
}

#[test]
fn observer_run_cgroup_base_stays_under_the_observer_cgroup() {
    // The run cgroup must be created under the observer's own cgroup;
    // that is the root only when the observer itself runs in the root
    // cgroup: that keeps ancestor limits and unit kill semantics. Pure
    // text-to-path mapping, so no cgroup rights are needed here.
    let root = Path::new("/sys/fs/cgroup");
    for (text, expected) in [
        (
            "0::/user.slice/user-1000.slice/session-c2.scope\n",
            "user.slice/user-1000.slice/session-c2.scope",
        ),
        ("0::/\n", ""),
        (
            "0::/system.slice/p11scope.service\n",
            "system.slice/p11scope.service",
        ),
    ] {
        let base = observer_run_cgroup_base_from_text(root, text).expect("v2 line resolves");
        assert_eq!(base, root.join(expected), "{text:?}");
        assert!(
            base.starts_with(root),
            "the base never escapes the cgroup root: {}",
            base.display()
        );
    }
    for text in ["12:memory:/user.slice\n", ""] {
        observer_run_cgroup_base_from_text(root, text)
            .expect_err("without a v2 line the run must degrade, not guess");
    }
}

#[test]
#[ignore = "privileged: moves a real child into a real run cgroup; run as root with --ignored --test-threads=1"]
fn privileged_run_cgroup_place_moves_a_real_child() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run as root: placement needs cgroup rights"
    );
    if filesystem_magic(&File::open("/sys/fs/cgroup").expect("cgroup root opens"))
        .expect("magic reads")
        != CGROUP2_SUPER_MAGIC
    {
        panic!("run as root on cgroup v2: placement needs a v2 mount");
    }
    let group = RunCgroup::create(Path::new("/sys/fs/cgroup")).expect("create the run cgroup");
    assert!(group.path().starts_with("/sys/fs/cgroup"));
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let placed = group.place(child.id());
    child.kill().expect("kill the child");
    child.wait().expect("reap the child");
    placed.expect("a real child lands in the run cgroup");
    let path = group.path().to_path_buf();
    drop(group);
    assert!(!path.exists(), "the emptied run cgroup is removed");
}

#[test]
#[ignore = "privileged: creates a run cgroup under the observer cgroup; run as root with --ignored --test-threads=1"]
fn privileged_run_cgroup_create_under_observer_stays_nested() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run as root: creation needs cgroup rights"
    );
    if filesystem_magic(&File::open("/sys/fs/cgroup").expect("cgroup root opens"))
        .expect("magic reads")
        != CGROUP2_SUPER_MAGIC
    {
        panic!("run as root on cgroup v2: creation needs a v2 mount");
    }
    let base =
        observer_run_cgroup_base(Path::new("/sys/fs/cgroup")).expect("observer base resolves");
    let group = RunCgroup::create_under_observer(Path::new("/sys/fs/cgroup"))
        .expect("create the run cgroup under the observer");
    assert!(
        group.path().starts_with(&base),
        "the run cgroup {} is under the observer base {}",
        group.path().display(),
        base.display()
    );
    assert!(
        group.path() != base,
        "the run cgroup is a child, not the base itself"
    );
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let placed = group.place(child.id());
    child.kill().expect("kill the child");
    child.wait().expect("reap the child");
    placed.expect("a real child lands in the nested run cgroup");
    let path = group.path().to_path_buf();
    drop(group);
    assert!(!path.exists(), "the emptied run cgroup is removed");
}

#[test]
fn scope_names_child_accepts_the_exact_pid() {
    scope_names_child(&Scope::Pid(4242), 4242).expect("the exact PID is named");
}

#[test]
fn scope_names_child_refuses_a_different_pid() {
    let error = scope_names_child(&Scope::Pid(18), 17).expect_err("another PID is not named");
    assert!(
        format!("{error:#}").contains("not the owned child"),
        "{error:#}"
    );
}

#[test]
fn scope_names_child_accepts_a_cgroup_member() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "4242\n").unwrap();
    let scope = cgroup(dir.path()).unwrap();
    scope_names_child(&scope, 4242).expect("a member is named");
}

#[test]
fn scope_names_child_refuses_a_cgroup_nonmember() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "99999999\n").unwrap();
    let scope = cgroup(dir.path()).unwrap();
    let error = scope_names_child(&scope, 4242).expect_err("a nonmember is not named");
    assert!(format!("{error:#}").contains("not a member"), "{error:#}");
}

#[test]
fn scope_names_child_refuses_an_unreadable_cgroup() {
    let dir = tempfile::tempdir().unwrap();
    let scope = cgroup(dir.path()).unwrap();
    let error = scope_names_child(&scope, 4242).expect_err("an unreadable cgroup names nothing");
    assert!(format!("{error:#}").contains("membership"), "{error:#}");
}

#[test]
fn run_cgroup_survivors_excluding_counts_other_members() {
    let base = tempfile::tempdir().unwrap();
    let group = RunCgroup::create(base.path()).unwrap();
    std::fs::write(group.path().join("cgroup.procs"), "100\n200\n300\n").unwrap();
    assert_eq!(group.survivors_excluding(100).unwrap(), 2);
    assert_eq!(group.survivors_excluding(999).unwrap(), 3);
    assert_eq!(group.survivors_excluding(200).unwrap(), 2);
}

#[test]
fn run_cgroup_survivors_excluding_ignores_malformed_lines() {
    let base = tempfile::tempdir().unwrap();
    let group = RunCgroup::create(base.path()).unwrap();
    std::fs::write(group.path().join("cgroup.procs"), "abc\n\n100\n").unwrap();
    assert_eq!(group.survivors_excluding(200).unwrap(), 1);
}

#[test]
fn run_cgroup_survivors_excluding_fails_on_an_unreadable_cgroup() {
    let base = tempfile::tempdir().unwrap();
    let group = RunCgroup::create(base.path()).unwrap();
    let error = group
        .survivors_excluding(100)
        .expect_err("a missing cgroup.procs fails the count");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn scope_names_child_refuses_system_scope() {
    let error = scope_names_child(&Scope::System, 4242).expect_err("system scope names no child");
    assert!(format!("{error:#}").contains("never names"), "{error:#}");
}

#[test]
fn witness_read_skips_scopes_and_objects_without_a_witness_map() {
    // I4: publication reads the PID witness only for PID scope on an
    // object carrying the witness map; anything else skips the read.
    let root = tempfile::tempdir().unwrap();
    let cgroup = cgroup(root.path()).unwrap();
    for has_map in [false, true] {
        assert_eq!(
            reads_pid_witness(&Scope::Pid(4242), has_map),
            has_map,
            "PID scope reads exactly when the map exists (map {has_map})"
        );
        assert!(
            !reads_pid_witness(&Scope::System, has_map),
            "system scope never reads (map {has_map})"
        );
        assert!(
            !reads_pid_witness(&cgroup, has_map),
            "cgroup scope never reads (map {has_map})"
        );
    }
}
