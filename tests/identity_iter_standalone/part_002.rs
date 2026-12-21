
/// The executability probe falls through to the next absolute probe
/// when the first existing probe fails to spawn (fix round 5): with
/// probes `[broken-but-existing, real-test]`, a usable file must
/// still probe executable and a refused file still refused. Where no
/// probe answers (no probes, or every spawn fails) the predicate
/// fails closed.
#[test]
fn compiler_probe_falls_through_to_next_probe_on_spawn_failure() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = std::env::temp_dir().join(format!("p11scope-test-probefall-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("probefall dir");
    let broken = root.join("broken-test");
    let usable = root.join("usable");
    let refused = root.join("refused");
    std::fs::write(&broken, "not an executable\n").expect("broken probe");
    std::fs::write(&usable, "#!/bin/sh\nexit 0\n").expect("usable file");
    std::fs::write(&refused, "not executable\n").expect("refused file");
    std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o644)).expect("mode");
    std::fs::set_permissions(&usable, std::fs::Permissions::from_mode(0o755)).expect("mode");
    std::fs::set_permissions(&refused, std::fs::Permissions::from_mode(0o644)).expect("mode");
    let candidates = ["/usr/bin/test", "/bin/test"];
    let real = candidates
        .iter()
        .map(std::path::Path::new)
        .find(|probe| probe.is_file())
        .expect("an absolute test probe must exist");
    // The broken probe exists as a file but cannot spawn (no exec
    // bits: EACCES even for root).
    assert!(broken.is_file(), "the broken probe must exist");
    assert!(
        std::process::Command::new(&broken)
            .arg("-x")
            .arg(&usable)
            .status()
            .is_err(),
        "spawning the broken probe must fail"
    );
    assert!(
        clang_resolve::is_executable_file_with_probes(&usable, &[broken.as_path(), real]),
        "a usable file must probe executable when the first probe fails to spawn"
    );
    assert!(
        !clang_resolve::is_executable_file_with_probes(&refused, &[broken.as_path(), real]),
        "a refused file must probe refused through the fallthrough"
    );
    assert!(
        !clang_resolve::is_executable_file_with_probes(&usable, &[broken.as_path()]),
        "all probes failing to spawn must fail closed"
    );
    assert!(
        !clang_resolve::is_executable_file_with_probes(&usable, &[]),
        "no probes at all must fail closed"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Extract the kernel errno from a loader failure's syscall-carrying variants.
/// Object-side variants (parse, relocation) yield `None`: they never touched
/// the kernel, so they must fail the gate rather than pass as unprivileged.
fn map_errno(error: &aya::maps::MapError) -> Option<i32> {
    match error {
        aya::maps::MapError::CreateError { io_error, .. } => io_error.raw_os_error(),
        aya::maps::MapError::IoError(io_error) => io_error.raw_os_error(),
        aya::maps::MapError::SyscallError(sys) => sys.io_error.raw_os_error(),
        _ => None,
    }
}

fn prog_errno(error: &aya::programs::ProgramError) -> Option<i32> {
    match error {
        aya::programs::ProgramError::LoadError { io_error, .. } => io_error.raw_os_error(),
        aya::programs::ProgramError::SyscallError(sys) => sys.io_error.raw_os_error(),
        aya::programs::ProgramError::MapError(error) => map_errno(error),
        _ => None,
    }
}

fn syscall_errno(error: &aya::EbpfError) -> Option<i32> {
    match error {
        aya::EbpfError::MapError(error) => map_errno(error),
        aya::EbpfError::ProgramError(error) => prog_errno(error),
        aya::EbpfError::BtfError(aya::BtfError::LoadError { io_error, .. }) => {
            io_error.raw_os_error()
        }
        _ => None,
    }
}

/// D2a STRICT loader gate (mandatory, privileged): aya takes the clang
/// object through parse, CO-RE relocation against READABLE host BTF, map
/// creation, and verification of BOTH programs. Every program-load error
/// fails this gate — no permission-errno acceptance here, because
/// verifier rejections arrive as `EACCES` and must never pass as
/// "unprivileged". Run as root with `--ignored`. Records the kernel
/// release, the BTF identity (path, size, sha256), and both verified
/// program fds; on failure the kernel verifier log is printed.
#[test]
#[ignore = "privileged: verifies both identity programs through the kernel verifier"]
fn identity_loader_strict_gate_requires_btf_and_both_programs() {
    let btf = aya::Btf::from_sys_fs().expect("strict gate requires readable host BTF");
    let loaded = match ii::load_identity_object_strict(&btf) {
        Ok(loaded) => loaded,
        Err(error) => {
            if let Some(log) = ii::verifier_log_of(&error) {
                eprintln!("W3-1 strict gate verifier log:\n{log}");
            }
            panic!("strict gate: identity object failed to verify: {error:#}");
        }
    };
    // The strict constructor required both program fds; prove they are
    // open and distinct here, and that the receipt's object still carries
    // both verified programs.
    assert!(
        loaded.ebpf.program(ii::ANCHOR_PROGRAM).is_some(),
        "receipt object carries the anchor program"
    );
    assert!(
        loaded.ebpf.program(ii::TARGET_PROGRAM).is_some(),
        "receipt object carries the target program"
    );
    use std::os::fd::AsRawFd as _;
    let anchor = loaded.anchor_fd.as_raw_fd();
    let target = loaded.target_fd.as_raw_fd();
    assert_ne!(anchor, target, "both programs must hold distinct fds");
    for (name, fd) in [("anchor", anchor), ("target", target)] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0, "{name} program fd {fd} must be open");
    }
    // BTF identity: the exact bytes relocation consumed.
    let btf_bytes = std::fs::read("/sys/kernel/btf/vmlinux").expect("read host BTF for identity");
    let mut release = [0 as libc::c_char; 65];
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::uname(&mut uts) }, 0, "uname");
    for (slot, byte) in release.iter_mut().zip(uts.release.iter()) {
        *slot = *byte;
    }
    let release = unsafe { std::ffi::CStr::from_ptr(release.as_ptr()) }.to_string_lossy();
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(&btf_bytes);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    eprintln!(
        "W3-1 strict gate LOADED: kernel {release}, BTF /sys/kernel/btf/vmlinux ({} bytes, sha256 {hex}), anchor fd {anchor}, target fd {target}",
        btf_bytes.len()
    );
}

/// Explicitly-unprivileged smoke: the clang object parses, relocates, and
/// reaches map-creation syscalls. Accepts ONLY a permission errno from a
/// syscall (an unprivileged runner) or a full unverified load (a
/// privileged context); object-side failures panic. Makes NO verification
/// claim — programs are never loaded on this path (pinned by
/// `none_btf_load_never_verifies_programs` below).
#[test]
fn identity_loader_unprivileged_smoke() {
    match ii::load_identity_object_unverified(None) {
        Ok(_) => eprintln!(
            "W3-1 loader smoke: object parsed, maps created (privileged context); programs NOT verified here"
        ),
        Err(ii::LoadError::Ebpf(other))
            if matches!(
                syscall_errno(&other),
                Some(libc::EPERM) | Some(libc::EACCES)
            ) =>
        {
            eprintln!(
                "W3-1 loader smoke NEEDS_CONTEXT for verification: permission errno ({other:#}); parse+relocation proven above"
            );
        }
        Err(other) => panic!("smoke: object-side or unexpected loader failure: {other:#?}"),
    }
}

/// The unverified path must never yield loaded programs: with `None` BTF
/// a privileged load creates maps but loads nothing, and an unprivileged
/// load fails at map creation. Either way no program verifies here.
#[test]
fn none_btf_load_never_verifies_programs() {
    if let Ok(ebpf) = ii::load_identity_object_unverified(None) {
        for name in [ii::ANCHOR_PROGRAM, ii::TARGET_PROGRAM] {
            let program = ebpf
                .program(name)
                .unwrap_or_else(|| panic!("{name} missing from loaded object"));
            assert!(
                program.fd().is_err(),
                "{name} must stay unloaded without BTF-backed verification"
            );
        }
    }
}

/// F6 uapi surface cross-checked against aya's generated bindings, an
/// independent copy of `linux/bpf.h`: every command number, the attach
/// type, map types, map flags, and the attr layouts bindgen exposes as
/// plain structs. (The `link_create` prefix with `iter_info`, the
/// `bpf_iter_link_info` task member, and the `bpf_map_info` prefix are
/// asserted against the host headers by the build-time C check instead:
/// bindgen nests those in anonymous unions awkward for `offset_of!`.)
#[test]
fn identity_uapi_constants_match_aya_bindings() {
    use aya_obj::generated::{
        BPF_F_MMAPABLE as GEN_MMAPABLE, BPF_F_WRONLY as GEN_WRONLY, bpf_attach_type, bpf_cmd,
        bpf_map_type,
    };
    assert_eq!(ii::BPF_LINK_CREATE, bpf_cmd::BPF_LINK_CREATE as u32);
    assert_eq!(ii::BPF_ITER_CREATE, bpf_cmd::BPF_ITER_CREATE as u32);
    assert_eq!(ii::BPF_MAP_CREATE, bpf_cmd::BPF_MAP_CREATE as u32);
    assert_eq!(ii::BPF_MAP_UPDATE_ELEM, bpf_cmd::BPF_MAP_UPDATE_ELEM as u32);
    assert_eq!(ii::BPF_MAP_DELETE_ELEM, bpf_cmd::BPF_MAP_DELETE_ELEM as u32);
    // W3-2 EPERM read surface (I6/F3): the four read commands.
    assert_eq!(ii::BPF_MAP_LOOKUP_ELEM, bpf_cmd::BPF_MAP_LOOKUP_ELEM as u32);
    assert_eq!(
        ii::BPF_MAP_GET_NEXT_KEY,
        bpf_cmd::BPF_MAP_GET_NEXT_KEY as u32
    );
    assert_eq!(
        ii::BPF_MAP_LOOKUP_AND_DELETE_ELEM,
        bpf_cmd::BPF_MAP_LOOKUP_AND_DELETE_ELEM as u32
    );
    assert_eq!(
        ii::BPF_MAP_LOOKUP_BATCH,
        bpf_cmd::BPF_MAP_LOOKUP_BATCH as u32
    );
    assert_eq!(
        ii::BPF_OBJ_GET_INFO_BY_FD,
        bpf_cmd::BPF_OBJ_GET_INFO_BY_FD as u32
    );
    assert_eq!(ii::BPF_TRACE_ITER, bpf_attach_type::BPF_TRACE_ITER as u32);
    assert_eq!(
        ii::BPF_MAP_TYPE_HASH,
        bpf_map_type::BPF_MAP_TYPE_HASH as u32
    );
    assert_eq!(
        ii::BPF_MAP_TYPE_ARRAY,
        bpf_map_type::BPF_MAP_TYPE_ARRAY as u32
    );
    assert_eq!(ii::BPF_F_WRONLY, GEN_WRONLY);
    assert_eq!(ii::BPF_F_MMAPABLE, GEN_MMAPABLE);
    // Attr layouts bindgen exposes as plain structs.
    use aya_obj::generated::{
        bpf_attr__bindgen_ty_2 as gen_map_elem, bpf_attr__bindgen_ty_3 as gen_map_batch,
        bpf_attr__bindgen_ty_9 as gen_obj_info, bpf_attr__bindgen_ty_18 as gen_iter_create,
    };
    use std::mem::offset_of;
    assert_eq!(
        size_of::<ii::IterCreateAttr>(),
        size_of::<gen_iter_create>()
    );
    assert_eq!(
        offset_of!(ii::IterCreateAttr, link_fd),
        offset_of!(gen_iter_create, link_fd)
    );
    assert_eq!(
        offset_of!(ii::IterCreateAttr, flags),
        offset_of!(gen_iter_create, flags)
    );
    assert_eq!(size_of::<ii::ObjGetInfoAttr>(), size_of::<gen_obj_info>());
    assert_eq!(
        offset_of!(ii::ObjGetInfoAttr, bpf_fd),
        offset_of!(gen_obj_info, bpf_fd)
    );
    assert_eq!(
        offset_of!(ii::ObjGetInfoAttr, info_len),
        offset_of!(gen_obj_info, info_len)
    );
    assert_eq!(
        offset_of!(ii::ObjGetInfoAttr, info),
        offset_of!(gen_obj_info, info)
    );
    // The map-elem member carries `value`/`next_key` as a union at 16;
    // our attr fixes the update shape (`value`), same size and offsets.
    assert_eq!(size_of::<ii::MapElemAttr>(), size_of::<gen_map_elem>());
    assert_eq!(
        offset_of!(ii::MapElemAttr, map_fd),
        offset_of!(gen_map_elem, map_fd)
    );
    assert_eq!(
        offset_of!(ii::MapElemAttr, key),
        offset_of!(gen_map_elem, key)
    );
    assert_eq!(
        offset_of!(ii::MapElemAttr, flags),
        offset_of!(gen_map_elem, flags)
    );
    // The batch member: `{in_batch@0, out_batch@8, keys@16, values@24,
    // count@32, map_fd@36, elem_flags@40, flags@48}` (56 bytes).
    assert_eq!(size_of::<ii::MapBatchAttr>(), size_of::<gen_map_batch>());
    assert_eq!(
        offset_of!(ii::MapBatchAttr, in_batch),
        offset_of!(gen_map_batch, in_batch)
    );
    assert_eq!(
        offset_of!(ii::MapBatchAttr, out_batch),
        offset_of!(gen_map_batch, out_batch)
    );
    assert_eq!(
        offset_of!(ii::MapBatchAttr, keys),
        offset_of!(gen_map_batch, keys)
    );
    assert_eq!(
        offset_of!(ii::MapBatchAttr, values),
        offset_of!(gen_map_batch, values)
    );
    assert_eq!(
        offset_of!(ii::MapBatchAttr, count),
        offset_of!(gen_map_batch, count)
    );
    assert_eq!(
        offset_of!(ii::MapBatchAttr, map_fd),
        offset_of!(gen_map_batch, map_fd)
    );
    assert_eq!(
        offset_of!(ii::MapBatchAttr, elem_flags),
        offset_of!(gen_map_batch, elem_flags)
    );
    assert_eq!(
        offset_of!(ii::MapBatchAttr, flags),
        offset_of!(gen_map_batch, flags)
    );
}

#[test]
fn identity_link_info_tid_only_selection() {
    use std::io::ErrorKind;
    use std::process::{Command, Stdio};

    fn sleep_child() -> std::process::Child {
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .expect("sleep spawns")
    }

    // This process's own tgid, and a provably never-live tid: Linux
    // caps tids at pid_max (at most 2^22), so 0x7FFF_FFFF can never name
    // a live thread. No thread spawn, no task-list diff: the libtest pool
    // grows threads mid-suite, which made diffing flaky.
    let tgid = std::process::id();
    const NEVER_LIVE_TID: u32 = 0x7FFF_FFFF;
    // ESRCH on Linux (this crate is Linux-only, like its UAPI numbers).
    const ESRCH: i32 = 3;

    // A live member encodes to the TID-only shape: tid set, pid and
    // pid_fd zero (never a TGID walk, never a pidfd binding).
    let mut live = sleep_child();
    let pid = live.id();
    let (info, len) = ii::encode_tid_selector(pid, pid).expect("live member encodes");
    assert_eq!(info.tid, pid);
    assert_eq!(info.pid, 0, "no TGID-walk mixing");
    assert_eq!(info.pid_fd, 0, "no pidfd mixing");
    assert_eq!(info.reserved, 0);
    assert_eq!(len as usize, std::mem::size_of::<ii::IterLinkInfo>());
    assert_eq!(len, 16);
    live.kill().expect("live child dies");
    let _ = live.wait();

    // Zero selectors refuse before any liveness check.
    for (tgid, tid) in [(0, pid), (pid, 0), (0, 0)] {
        let err = ii::encode_tid_selector(tgid, tid).expect_err("zero selector refuses");
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidInput,
            "zero selector is EINVAL"
        );
    }

    // A foreign TGID (a live tid outside the named group) refuses.
    let mut child_a = sleep_child();
    let mut child_b = sleep_child();
    let foreign =
        ii::encode_tid_selector(child_a.id(), child_b.id()).expect_err("foreign TGID refuses");
    assert_eq!(foreign.raw_os_error(), Some(ESRCH), "foreign TGID is ESRCH");

    // A stale selector (a tid that can never be live in this group)
    // refuses the same way.
    let err = ii::encode_tid_selector(tgid, NEVER_LIVE_TID).expect_err("stale selector refuses");
    assert_eq!(err.raw_os_error(), Some(ESRCH), "stale selector is ESRCH");
    assert_eq!(
        err.raw_os_error(),
        foreign.raw_os_error(),
        "foreign and stale share the refusal"
    );
    child_a.kill().expect("child A dies");
    child_b.kill().expect("child B dies");
    let _ = child_a.wait();
    let _ = child_b.wait();
}

#[test]
fn member_run_host_harness_target_gate_behavior() {
    let native = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("crates/ebpf/native");
    let source = native.join("vma_identity_harness.c");
    assert!(
        source.is_file(),
        "harness source {} must exist",
        source.display()
    );
    let work = std::env::temp_dir().join(format!("p11scope-tid-harness-{}", std::process::id()));
    std::fs::create_dir_all(&work).expect("harness work dir");
    let binary = work.join("vma_identity_harness");
    let cwd = std::env::current_dir().expect("cwd");
    let compiler = clang_resolve::resolve_executable_in(
        "clang-18",
        &std::env::var_os("PATH").unwrap_or_default(),
        &cwd,
    )
    .expect("host harness needs an executable clang-18 on PATH");
    let compile = std::process::Command::new(&compiler)
        // Default language mode (GNU `typeof` for the map macros, as in
        // the BPF build); only the BPF-only attribute is silenced.
        .args([
            "-O1",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
        ])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("spawn host cc for the harness");
    assert!(
        compile.status.success(),
        "harness must compile -Werror-clean: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    // (scenario, ASSERT lines that must appear — the harness exits
    // nonzero on any failed check, and these lines pin the evidence
    // shape so a vacuous PASS cannot slip through).
    for (scenario, asserts) in [
        (
            "member-run-accepts-exact-survivor",
            &[
                "ASSERT slot0_installs",
                "ASSERT survivor_emits_slot0_keyed_by_tgid",
            ][..],
        ),
        (
            "member-run-skips-non-targets",
            &[
                "ASSERT slot0_installs",
                "ASSERT leader_skipped",
                "ASSERT foreign_tid_skipped",
                "ASSERT foreign_group_skipped",
                "ASSERT anon_skipped",
                "ASSERT non_exec_skipped",
                "ASSERT zero_inode_skipped",
            ][..],
        ),
        (
            "zeroed-target-keeps-leader-gate",
            &[
                "ASSERT slot0_installs",
                "ASSERT scoped_leader_emits",
                "ASSERT nonleader_still_gated",
                "ASSERT unscoped_group_still_gated",
            ][..],
        ),
        (
            "nonleader-anchor-installs-nothing",
            &[
                "ASSERT nonleader_emits_nothing",
                "ASSERT nonleader_installs_nothing",
                "ASSERT slot0_untouched",
            ][..],
        ),
        (
            "target-config-replay-is-stable",
            &[
                "ASSERT slot0_installs",
                "ASSERT replay_emits_again",
                "ASSERT replay_identical",
                "ASSERT no_new_install",
                "ASSERT maps_unchanged",
            ][..],
        ),
    ] {
        let output = std::process::Command::new(&binary)
            .arg(scenario)
            .output()
            .expect("harness runs the member-run scenario");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "scenario {scenario} failed:\n{stdout}"
        );
        assert!(
            stdout.contains(&format!("SCENARIO {scenario} PASS")),
            "scenario {scenario} reports PASS:\n{stdout}"
        );
        for line in asserts {
            assert!(
                stdout.contains(line),
                "scenario {scenario} emits {line}:\n{stdout}"
            );
        }
    }
    std::fs::remove_file(&binary).ok();
}
