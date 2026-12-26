
#[test]
fn witness_object_carries_exact_programs_and_maps() {
    let parsed = aya_obj::Object::parse(super::WITNESS_OBJECT).expect("witness object parses");
    let programs: BTreeSet<&str> = parsed.programs.keys().map(String::as_str).collect();
    let expected_programs: BTreeSet<&str> = [
        "p11_pw_unmap",
        "p11_pw_depart_exit",
        "p11_pw_depart_exec",
        "p11_pw_depart",
        "p11_pw_torn",
        "p11_pw_migrate",
        "p11_pw_walk",
    ]
    .into_iter()
    .collect();
    assert_eq!(programs, expected_programs, "exact 7 witness programs");
    for (name, section_kind) in [
        ("p11_pw_unmap", "fentry"),
        ("p11_pw_depart_exit", "fentry"),
        ("p11_pw_depart_exec", "fentry"),
        ("p11_pw_depart", "fentry"),
        ("p11_pw_torn", "fexit"),
        ("p11_pw_migrate", "fentry"),
        ("p11_pw_walk", "iter"),
    ] {
        let program = parsed.programs.get(name).unwrap();
        let kind = match program.section {
            aya_obj::ProgramSection::FEntry { .. } => "fentry",
            aya_obj::ProgramSection::FExit { .. } => "fexit",
            aya_obj::ProgramSection::Iter { .. } => "iter",
            ref other => panic!("{name} has unexpected section {other:?}"),
        };
        assert_eq!(kind, section_kind, "{name} section kind");
    }
    // Eight maps with exact shapes (addendum §4.0; PW_CALIB is 64 slots
    // plus the self-departs cell at index 64).
    let expected_maps: &[(&str, u32, u32, u32, u32, u32)] = &[
        ("PW_CFG", 2, 4, 32, 1, 128),
        ("PW_WATCHED", 1, 16, 4, 64, 128),
        ("PW_CALIB", 2, 4, 24, 65, 0),
        ("PW_STATE", 2, 4, 104, 1, 0),
        ("PW_DEPARTED", 1, 8, 24, 16384, 1),
        ("PW_VISITED", 1, 8, 1, 65536, 1),
        ("PW_SELF", 2, 4, 8, 1, 0),
        ("PW_RUN", 2, 4, 56, 1, 0),
    ];
    let maps: BTreeSet<&str> = parsed.maps.keys().map(String::as_str).collect();
    let expected_names: BTreeSet<&str> = expected_maps.iter().map(|(name, ..)| *name).collect();
    assert_eq!(maps, expected_names, "exact 8 witness maps");
    for (name, map_type, key_size, value_size, max_entries, flags) in expected_maps {
        let actual = parsed.maps.get(*name).unwrap();
        assert_eq!(actual.map_type(), *map_type, "{name} type");
        assert_eq!(actual.key_size(), *key_size, "{name} key");
        assert_eq!(actual.value_size(), *value_size, "{name} value");
        assert_eq!(actual.max_entries(), *max_entries, "{name} entries");
        assert_eq!(actual.map_flags(), *flags, "{name} flags");
    }
}

#[test]
fn witness_load_names_gates_migrate_on_cgroup() {
    // Spec §4.4: the migrate program loads only for `--cgroup`.
    let depart: &[&'static str] = &[super::PROGRAM_DEPART_EXIT, super::PROGRAM_DEPART_EXEC];
    let with = super::witness_load_names(depart, true);
    assert!(
        with.contains(&super::PROGRAM_MIGRATE),
        "cgroup loads migrate: {with:?}"
    );
    let without = super::witness_load_names(depart, false);
    assert!(
        !without.contains(&super::PROGRAM_MIGRATE),
        "pid/system skip migrate: {without:?}"
    );
    for name in [
        super::PROGRAM_UNMAP,
        super::PROGRAM_TORN,
        super::PROGRAM_WALK,
        super::PROGRAM_DEPART_EXIT,
        super::PROGRAM_DEPART_EXEC,
    ] {
        assert!(with.contains(&name), "{name} loads for cgroup");
        assert!(without.contains(&name), "{name} loads for pid/system");
    }
}

/// Privileged: the witness object loads and attaches on the host kernel.
/// Records per-program verifier instruction counts via eprintln (copied
/// into the phase report and P2-9 budgets).
#[test]
#[ignore = "privileged: loads the witness object on the host kernel"]
fn privileged_prearm_witness_loads_and_attaches() {
    let btf = aya::Btf::from_sys_fs().expect("readable host BTF");
    // Departure family by kernel: 7.3+ has the single, older the pair.
    let has_single = btf
        .id_by_type_name_kind("mm_exit_exec_release", aya_obj::btf::BtfKind::Func)
        .is_ok();
    let depart: &[&'static str] = if has_single {
        &[super::PROGRAM_DEPART]
    } else {
        &[super::PROGRAM_DEPART_EXIT, super::PROGRAM_DEPART_EXEC]
    };
    let mut loaded =
        super::load_witness_programs(&btf, depart, true).expect("witness programs verify");
    // Attach every loaded program; links drop at scope end.
    let mut attached = Vec::new();
    for name in [
        super::PROGRAM_UNMAP,
        super::PROGRAM_TORN,
        super::PROGRAM_MIGRATE,
        super::PROGRAM_WALK,
    ]
    .into_iter()
    .chain(depart.iter().copied())
    {
        if name == super::PROGRAM_WALK {
            let program: &mut aya::programs::Iter =
                loaded.ebpf.program_mut(name).unwrap().try_into().unwrap();
            let link = program.attach().expect("attach walk");
            attached.push(format!("{name}: iter link"));
            let _ = link;
            continue;
        }
        if name == super::PROGRAM_TORN {
            let program: &mut aya::programs::FExit =
                loaded.ebpf.program_mut(name).unwrap().try_into().unwrap();
            let _link = program.attach().expect("attach fexit");
            attached.push(format!("{name}: fexit"));
            continue;
        }
        let program: &mut aya::programs::FEntry =
            loaded.ebpf.program_mut(name).unwrap().try_into().unwrap();
        let _link = program.attach().expect("attach fentry");
        attached.push(format!("{name}: fentry"));
    }
    eprintln!("witness attach ok: {}", attached.join(", "));
    // Instruction counts come from the verifier-stats probe in P2-7/P2-9;
    // this cell proves load+attach on the host.
    assert!(!attached.is_empty());
}

// P2-3 resolver tests with raw BTF fixtures.
//
// Minimal BTF builder: empty structs, ints, pointers, protos and funcs.
// Type IDs are assigned in construction order (1-based; 0 is void).
struct BtfBuild {
    strings: Vec<u8>,
    str_off: std::collections::HashMap<String, u32>,
    types: Vec<u8>,
    next_id: u32,
}

impl BtfBuild {
    fn new() -> Self {
        Self {
            strings: vec![0],
            str_off: std::collections::HashMap::new(),
            types: Vec::new(),
            next_id: 1,
        }
    }

    fn str_id(&mut self, name: &str) -> u32 {
        if let Some(id) = self.str_off.get(name) {
            return *id;
        }
        let id = self.strings.len() as u32;
        self.strings.extend(name.bytes());
        self.strings.push(0);
        self.str_off.insert(name.to_string(), id);
        id
    }

    fn push_words(&mut self, words: &[u32]) {
        for word in words {
            self.types.extend(word.to_le_bytes());
        }
    }

    fn add_struct(&mut self, name: &str) -> u32 {
        let name_off = self.str_id(name);
        let id = self.next_id;
        self.next_id += 1;
        self.push_words(&[name_off, 4 << 24, 0]);
        id
    }

    fn add_int(&mut self, name: &str, size: u32) -> u32 {
        let name_off = self.str_id(name);
        let id = self.next_id;
        self.next_id += 1;
        self.push_words(&[name_off, 1 << 24, size, 0x20]);
        id
    }

    fn add_ptr(&mut self, pointee: u32) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.push_words(&[0, 2 << 24, pointee]);
        id
    }

    fn add_proto(&mut self, ret: u32, params: &[u32]) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.push_words(&[0, (13 << 24) | (params.len() as u32), ret]);
        for param in params {
            self.push_words(&[0, *param]);
        }
        id
    }

    fn add_func(&mut self, name: &str, proto: u32) -> u32 {
        let name_off = self.str_id(name);
        let id = self.next_id;
        self.next_id += 1;
        self.push_words(&[name_off, (12 << 24) | 1, proto]);
        id
    }

    fn finish(self) -> Vec<u8> {
        let mut bytes = vec![0x9f, 0xeb, 1, 0];
        let header_len = 24u32;
        for word in [
            header_len,
            0,
            self.types.len() as u32,
            self.types.len() as u32,
            self.strings.len() as u32,
        ] {
            bytes.extend(word.to_le_bytes());
        }
        bytes.extend(self.types);
        bytes.extend(self.strings);
        bytes
    }
}

/// BTF with the witness targets. `family`: 0 = neither, 1 = pair only
/// (6.6-shape), 2 = single only (7.3-shape), 3 = both. `mutate` optionally
/// rewrites one target's proto (name, argc, return, params) to a wrong shape.
fn witness_btf_fixture(family: u32, mutate: Option<(&str, usize)>) -> Vec<u8> {
    let mut b = BtfBuild::new();
    let task = b.add_struct("task_struct");
    let mm = b.add_struct("mm_struct");
    let vma = b.add_struct("vm_area_struct");
    let mgctx = b.add_struct("cgroup_mgctx");
    let int = b.add_int("int", 4);
    let lulong = b.add_int("long unsigned int", 8);
    let task_p = b.add_ptr(task);
    let mm_p = b.add_ptr(mm);
    let vma_p = b.add_ptr(vma);
    let mgctx_p = b.add_ptr(mgctx);
    // (name, ret, params)
    let mut targets: Vec<(&str, u32, Vec<u32>)> = vec![
        ("uprobe_munmap", 0, vec![vma_p, lulong, lulong]),
        ("exit_mmap", 0, vec![mm_p]),
        ("cgroup_migrate", int, vec![task_p, int, mgctx_p]),
    ];
    if family & 1 != 0 {
        targets.push(("exit_mm_release", 0, vec![task_p, mm_p]));
        targets.push(("exec_mm_release", 0, vec![task_p, mm_p]));
    }
    if family & 2 != 0 {
        targets.push(("mm_exit_exec_release", 0, vec![task_p, mm_p]));
    }
    for (name, ret, params) in targets {
        let (ret, params) = if mutate.is_some_and(|(m, _)| m == name) {
            let (_, which) = mutate.unwrap();
            match which {
                // Wrong arity: drop last param.
                0 => (ret, params[..params.len() - 1].to_vec()),
                // Wrong kind: first pointer replaced by a scalar.
                _ => {
                    let mut p = params.clone();
                    p[0] = int;
                    (ret, p)
                }
            }
        } else {
            (ret, params)
        };
        let proto = b.add_proto(ret, &params);
        b.add_func(name, proto);
    }
    b.finish()
}

#[test]
fn resolver_accepts_pair_and_single_shapes() {
    assert_eq!(
        super::resolve_depart_family(&witness_btf_fixture(1, None)).unwrap(),
        super::DepartFamily::Pair
    );
    assert_eq!(
        super::resolve_depart_family(&witness_btf_fixture(2, None)).unwrap(),
        super::DepartFamily::Single
    );
    super::check_target_protos(&witness_btf_fixture(1, None), true).unwrap();
    super::check_target_protos(&witness_btf_fixture(2, None), true).unwrap();
    // Without --cgroup, migrate is not required.
    super::check_target_protos(&witness_btf_fixture(1, None), false).unwrap();
}

#[test]
fn resolver_refuses_both_or_neither_departure_family() {
    assert!(super::resolve_depart_family(&witness_btf_fixture(3, None)).is_err());
    assert!(super::resolve_depart_family(&witness_btf_fixture(0, None)).is_err());
}

#[test]
fn resolver_refuses_wrong_shape_for_each_target() {
    for target in [
        "uprobe_munmap",
        "exit_mmap",
        "cgroup_migrate",
        "exit_mm_release",
        "exec_mm_release",
        "mm_exit_exec_release",
    ] {
        let family = if target == "mm_exit_exec_release" {
            2
        } else {
            1
        };
        for which in [0, 1] {
            let bytes = witness_btf_fixture(family, Some((target, which)));
            let resolved = super::check_target_protos(&bytes, true);
            let family_ok = super::resolve_depart_family(&bytes).is_ok();
            assert!(
                resolved.is_err() || !family_ok,
                "{target} mutant {which} must be unavailable"
            );
        }
    }
}

#[test]
fn startup_gate_does_not_advise_ftrace_when_the_switch_cannot_be_read() {
    use super::{Unavailable, gate_startup};
    let unreadable = std::io::Error::other("cannot read the switch");
    let Unavailable::Ftrace(why) = gate_startup(1, true, Err(unreadable), None).unwrap_err() else {
        panic!("not an ftrace refusal");
    };
    assert_eq!(why, "cannot read the switch");
}

#[test]
fn startup_gates_cover_lto_ftrace_pidns_and_file_count() {
    use super::{Unavailable, gate_startup};
    // Clean: 1 file, initial pidns, ftrace 1, no LTO.
    gate_startup(1, true, Ok("1\n".into()), None).unwrap();
    gate_startup(64, true, Ok("1".into()), None).unwrap();
    // LTO.
    assert_eq!(
        gate_startup(1, true, Ok("1".into()), Some("LTO".into())).unwrap_err(),
        Unavailable::Lto("LTO".into())
    );
    // ftrace 0.
    assert!(matches!(
        gate_startup(1, true, Ok("0\n".into()), None).unwrap_err(),
        Unavailable::Ftrace(_)
    ));
    // Nested/unknown pidns.
    assert!(matches!(
        gate_startup(1, false, Ok("1".into()), None).unwrap_err(),
        Unavailable::Pidns(_)
    ));
    // 65 paths.
    assert_eq!(
        gate_startup(65, true, Ok("1".into()), None).unwrap_err(),
        Unavailable::TooManyFiles
    );
    assert_eq!(
        gate_startup(0, true, Ok("1".into()), None).unwrap_err(),
        Unavailable::TooManyFiles
    );
}

#[test]
fn unavailable_class_names_reason_without_values() {
    use super::Unavailable;
    assert_eq!(Unavailable::Btf("detail".into()).class(), "btf");
    assert_eq!(Unavailable::Lto("detail".into()).class(), "lto");
    assert_eq!(Unavailable::Ftrace("detail".into()).class(), "ftrace");
    assert_eq!(Unavailable::Pidns("detail".into()).class(), "pidns");
    assert_eq!(Unavailable::TooManyFiles.class(), "too-many-files");
    assert_eq!(
        Unavailable::Calibration("detail".into()).class(),
        "calibration"
    );
}

/// Privileged: the cgroup id from `Scope::Cgroup` (directory inode)
/// matches the kernel's kernfs id, proven by a one-task witness walk
/// that finds a watched mapping in a member task.
#[test]
#[ignore = "privileged: cgroup id matches kernfs id via witness walk"]
fn privileged_cgroup_id_matches_kernfs_id() {
    use std::os::fd::{AsFd as _, FromRawFd as _};
    // This test's own cgroup.
    let self_cgroup = std::fs::read_to_string("/proc/self/cgroup")
        .expect("read self cgroup")
        .lines()
        .find_map(|line| line.strip_prefix("0::").map(str::to_string))
        .expect("cgroup v2 path");
    let cgroup_path =
        std::path::PathBuf::from("/sys/fs/cgroup").join(self_cgroup.trim_start_matches('/'));
    let scope = crate::scope::cgroup(&cgroup_path).expect("scope for self cgroup");
    let crate::attach::Scope::Cgroup { id, .. } = scope else {
        panic!("not a cgroup scope");
    };
    // Load the witness, configure for this cgroup, watch a file the test
    // maps itself, and walk the test process via pidfd: FOUND proves the
    // kernel resolved our id to this task's cgroup.
    let btf = aya::Btf::from_sys_fs().expect("host BTF");
    let has_single = btf
        .id_by_type_name_kind("mm_exit_exec_release", aya_obj::btf::BtfKind::Func)
        .is_ok();
    let depart: &[&'static str] = if has_single {
        &[super::PROGRAM_DEPART]
    } else {
        &[super::PROGRAM_DEPART_EXIT, super::PROGRAM_DEPART_EXEC]
    };
    let mut loaded = super::load_witness_programs(&btf, depart, true).expect("witness loads");
    // Calibrate the kernel file key via a real unmap (Btrfs st_dev can
    // differ from the mapped s_dev, so fstat alone is wrong): attach the
    // unmap hook, mmap+munmap one page, and read back PW_CALIB.
    let exe = std::fs::File::open("/proc/self/exe").expect("open self exe");
    let exe_fd = std::os::unix::io::AsRawFd::as_raw_fd(&exe);
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
    {
        use aya::maps::{Array, MapData};
        let mut cfg_map: Array<&mut MapData, super::PwCfg> =
            Array::try_from(loaded.ebpf.map_mut_for_test("PW_CFG").expect("PW_CFG")).expect("typed PW_CFG");
        cfg_map
            .set(
                0,
                super::PwCfg {
                    active: 0,
                    scope_kind: 2,
                    target_tgid: 0,
                    calib_tid: tid,
                    cgroup_id: id,
                    calib_index: 0,
                    pad: 0,
                },
                0,
            )
            .expect("write calib cfg");
    }
    let _unmap_link = {
        let program: &mut aya::programs::FEntry = loaded
            .ebpf
            .program_mut(super::PROGRAM_UNMAP)
            .expect("unmap program")
            .try_into()
            .expect("fentry");
        program.attach().expect("attach unmap for calib")
    };
    let calib_addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            exe_fd,
            0,
        )
    };
    assert_ne!(calib_addr, libc::MAP_FAILED);
    unsafe { libc::munmap(calib_addr, 4096) };
    let (kdev, kino) = {
        use aya::maps::{Array, MapData};
        let calib_map: Array<&MapData, super::PwCalibSlot> =
            Array::try_from(loaded.ebpf.map_for_test("PW_CALIB").expect("PW_CALIB")).expect("typed calib");
        let slot = calib_map.get(&0, 0).expect("read calib");
        assert_eq!(slot.hits, 1, "calibration recorded");
        assert_ne!(slot.i_ino, 0, "calibration inode nonzero");
        (slot.s_dev, slot.i_ino)
    };
    let _ = _unmap_link;
    // Map a page of the same file for the walk to find, then activate
    // with the calibrated key. Clear PW_SELF (test-only): calibration
    // recorded this mm as the observer, but this cell proves cgroup
    // membership, not observer exclusion (P2-7 covers exclusion).
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            exe_fd,
            0,
        )
    };
    assert_ne!(addr, libc::MAP_FAILED);
    {
        use aya::maps::{Array, HashMap, MapData};
        let mut cfg_map: Array<&mut MapData, super::PwCfg> =
            Array::try_from(loaded.ebpf.map_mut_for_test("PW_CFG").expect("PW_CFG")).expect("typed PW_CFG");
        cfg_map
            .set(
                0,
                super::PwCfg {
                    active: 1,
                    scope_kind: 2,
                    target_tgid: 0,
                    calib_tid: 0,
                    cgroup_id: id,
                    calib_index: 0,
                    pad: 0,
                },
                0,
            )
            .expect("write cfg");
        let mut watched: HashMap<_, super::PwWatchedKey, u32> =
            HashMap::try_from(loaded.ebpf.map_mut_for_test("PW_WATCHED").expect("PW_WATCHED"))
                .expect("typed PW_WATCHED");
        watched
            .insert(
                super::PwWatchedKey {
                    s_dev: kdev,
                    i_ino: kino,
                },
                0u32,
                0,
            )
            .expect("insert watched");
        // Clear the observer mark for this cell (test-only setup).
        let mut self_map: Array<&mut MapData, u64> = Array::try_from(
            loaded.ebpf.map_mut_for_test("PW_SELF").expect("PW_SELF"), // test-only
        )
        .expect("typed self");
        self_map.set(0, 0, 0).expect("clear self for test");
    }
    // Walk this process via pidfd.
    let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) };
    assert!(pidfd_raw >= 0, "pidfd_open self");
    let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(pidfd_raw as i32) };
    let prog_fd = loaded
        .ebpf
        .program(super::PROGRAM_WALK)
        .expect("walk program")
        .fd()
        .expect("walk fd")
        .as_fd()
        .try_clone_to_owned()
        .expect("clone walk fd");
    let link =
        crate::attach::identity_iter::link_create_task_vma(prog_fd.as_fd(), Some(pidfd.as_fd()))
            .expect("walk link");
    let iter = crate::attach::identity_iter::iter_create(link.as_fd()).expect("iter");
    // The witness walk writes no bytes; drain to EOF (the END).
    let mut chunk = [0u8; 4096];
    loop {
        let got = unsafe {
            libc::read(
                std::os::unix::io::AsRawFd::as_raw_fd(&iter),
                chunk.as_mut_ptr().cast(),
                chunk.len(),
            )
        };
        if got == 0 {
            break;
        }
        if got > 0 {
            continue;
        }
        let errno = std::io::Error::last_os_error().raw_os_error();
        if errno == Some(libc::EAGAIN) || errno == Some(libc::EINTR) {
            continue;
        }
        panic!("walk read failed: {errno:?}");
    }
    unsafe { libc::munmap(addr, 4096) };
    // FOUND proves membership, hence id equality.
    {
        use aya::maps::{Array, MapData};
        let state_map: Array<&MapData, super::PwState> =
            Array::try_from(loaded.ebpf.map_for_test("PW_STATE").expect("PW_STATE")).expect("typed state");
        let state = state_map.get(&0, 0).expect("read state");
        assert_eq!(state.walk_end, 1, "walk reached END");
        assert_eq!(
            state.found_slots, 1,
            "self mapping found as cgroup member (id {id})"
        );
    }
}

// P2-4 startup driver tests with a scripted backend.
struct ScriptBackend {
    ops: Vec<String>,
    calib: super::PwCalibSlot,
    self_departs: u64,
    insert_err: bool,
    active_seen: bool,
}

impl ScriptBackend {
    fn new(calib: super::PwCalibSlot, self_departs: u64) -> Self {
        Self {
            ops: Vec::new(),
            calib,
            self_departs,
            insert_err: false,
            active_seen: false,
        }
    }
}

impl super::WitnessBackend for ScriptBackend {
    type Error = String;
    fn write_cfg(&mut self, cfg: &super::PwCfg) -> Result<(), String> {
        if cfg.active == 1 {
            self.active_seen = true;
            self.ops.push("active".into());
        } else {
            self.ops.push(format!("cfg calib={}", cfg.calib_index));
        }
        Ok(())
    }
    fn attach(&mut self, _family: super::DepartFamily, _need_migrate: bool) -> Result<(), String> {
        self.ops.push("attach".into());
        Ok(())
    }
    fn read_calib(&mut self, index: u32) -> Result<super::PwCalibSlot, String> {
        self.ops.push(format!("calib{index}"));
        Ok(self.calib)
    }
    fn read_self_departs(&mut self) -> Result<u64, String> {
        self.ops.push("departs".into());
        Ok(self.self_departs)
    }
    fn insert_watched(&mut self, _key: &super::PwWatchedKey, slot: u32) -> Result<(), String> {
        self.ops.push(format!("key{slot}"));
        if self.insert_err {
            return Err("insert failed".into());
        }
        Ok(())
    }
}

fn temp_prearm_file(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(name);
    std::fs::write(&path, vec![0x7f, b'E', b'L', b'F', 0, 1, 2, 3]).expect("write");
    (dir, path)
}

fn calib_for(path: &std::path::Path) -> super::PwCalibSlot {
    // Mirror what the kernel would record for this temp file: the
    // map_files identity after an mmap. For the scripted backend the
    // test computes it the same way production reads it (fstat here
    // equals the kernel key on non-Btrfs TMPDIR).
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).expect("fstat");
    super::PwCalibSlot {
        hits: 1,
        s_dev: meta.dev(),
        i_ino: meta.ino(),
    }
}

#[test]
fn start_calibration_failures_are_unavailable() {
    let (_dir, path) = temp_prearm_file("libx.so");
    let good = calib_for(&path);
    // hits 0.
    let backend = ScriptBackend::new(super::PwCalibSlot { hits: 0, ..good }, 1);
    assert!(
        super::start_with(
            std::slice::from_ref(&path),
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
    // hits 2.
    let backend = ScriptBackend::new(super::PwCalibSlot { hits: 2, ..good }, 1);
    assert!(
        super::start_with(
            std::slice::from_ref(&path),
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
    // inode 0.
    let backend = ScriptBackend::new(
        super::PwCalibSlot {
            hits: 1,
            s_dev: good.s_dev,
            i_ino: 0,
        },
        1,
    );
    assert!(
        super::start_with(
            std::slice::from_ref(&path),
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
    // identity mismatch (inode; s_dev is Btrfs-tolerant).
    let backend = ScriptBackend::new(
        super::PwCalibSlot {
            hits: 1,
            s_dev: good.s_dev,
            i_ino: good.i_ino.wrapping_add(1),
        },
        1,
    );
    assert!(
        super::start_with(
            std::slice::from_ref(&path),
            3,
            0,
            0,
            false,
            super::DepartFamily::Pair,
            backend,
            || 100,
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .is_err()
    );
}

/// One-row overlay table over `merged_root` with the given layers.
fn overlay_table_for(
    merged_root: &std::path::Path,
    upper: &std::path::Path,
    lower: &std::path::Path,
) -> String {
    format!(
        "31 23 0:27 / {} rw,relatime - overlay overlay rw,lowerdir={},upperdir={}\n",
        merged_root.display(),
        lower.display(),
        upper.display(),
    )
}

fn backing_ino_of(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).expect("layer file stat").ino()
}

#[test]
fn backing_accepts_lower_candidate_on_xino_split() {
    // The BPF slot carries the lower backing inode while the
    // merged view carries a huge xino inode: backing vs backing
    // through the lower candidate must accept.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let layer_file = lower.join("lib.so");
    std::fs::write(&layer_file, [0xA1u8; 64]).expect("write");
    let table = overlay_table_for(&merged_root, &upper, &lower);
    assert!(
        super::calibration_backing_accepted(
            &merged_root.join("lib.so"),
            backing_ino_of(&layer_file),
            &table,
        ),
        "the lower backing inode must match the slot"
    );
}

#[test]
fn backing_accepts_upper_candidate_after_copy_up() {
    // After copy-up the merged view keeps the stable overlay inode
    // while new mappings back onto the upper file: the upper
    // candidate must match the slot even though the lower file
    // (same remainder, different inode) does not.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    std::fs::write(lower.join("lib.so"), [0xA2u8; 64]).expect("write");
    let upper_file = upper.join("lib.so");
    std::fs::write(&upper_file, [0xA3u8; 64]).expect("write");
    assert_ne!(
        backing_ino_of(&lower.join("lib.so")),
        backing_ino_of(&upper_file),
        "the twin needs distinct layer inodes"
    );
    let table = overlay_table_for(&merged_root, &upper, &lower);
    assert!(
        super::calibration_backing_accepted(
            &merged_root.join("lib.so"),
            backing_ino_of(&upper_file),
            &table,
        ),
        "the upper backing inode must match the slot"
    );
}

#[test]
fn backing_refuses_different_backing_file_with_same_overlay_shape() {
    // Negative twin: the same merged path and table, but the slot
    // names another file's backing inode — never accepted, even
    // though the overlay view would render the same merged file.
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let layer_file = lower.join("lib.so");
    std::fs::write(&layer_file, [0xA4u8; 64]).expect("write");
    let other = root.path().join("other.so");
    std::fs::write(&other, [0xA5u8; 64]).expect("write");
    let (layer_ino, other_ino) = (backing_ino_of(&layer_file), backing_ino_of(&other));
    assert_ne!(
        layer_ino, other_ino,
        "the twin needs two distinct backing inodes"
    );
    let table = overlay_table_for(&merged_root, &upper, &lower);
    assert!(
        !super::calibration_backing_accepted(&merged_root.join("lib.so"), other_ino, &table,),
        "a different backing inode must refuse"
    );
}

#[test]
fn backing_refuses_without_cover_escapes_and_missing_layers() {
    let root = tempfile::tempdir().expect("tempdir");
    let (lower, upper, merged_root) = (
        root.path().join("lower"),
        root.path().join("upper"),
        root.path().join("merged"),
    );
    for dir in [&lower, &upper, &merged_root] {
        std::fs::create_dir(dir).expect("layer dir");
    }
    let layer_file = lower.join("lib.so");
    std::fs::write(&layer_file, [0xA6u8; 64]).expect("write");
    let slot = backing_ino_of(&layer_file);
    let table = overlay_table_for(&merged_root, &upper, &lower);
    // No table, no cover.
    assert!(
        !super::calibration_backing_accepted(&merged_root.join("lib.so"), slot, ""),
        "an empty table names no layer"
    );
    let plain = "10 1 8:1 / /var/tmp/x rw,relatime - ext4 /dev/sda3 rw\n".to_string();
    assert!(
        !super::calibration_backing_accepted(&merged_root.join("lib.so"), slot, &plain,),
        "a non-overlay table names no layer"
    );
    // A remainder escaping the mount never resolves.
    assert!(
        !super::calibration_backing_accepted(&merged_root.join("../evil.so"), slot, &table,),
        "an escaping remainder must refuse"
    );
    // A layer path that stats nothing (copied-up file whose lower
    // was cleaned, or a container-hidden host lowerdir) refuses.
    assert!(
        !super::calibration_backing_accepted(&merged_root.join("absent.so"), slot, &table,),
        "unstatable layer files must refuse"
    );
}
