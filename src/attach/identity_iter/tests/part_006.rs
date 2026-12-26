
/// Macros cannot smuggle handle methods (astra N5, design decision
/// (i)): text enumeration is blind to macro-generated methods, so
/// macros are forbidden instead — no `macro_rules!` in production
/// code, and no invocations in the `impl AnchorMaps` region except
/// the two allowlisted `std::ptr::addr_of_mut!` call sites the map
/// syscalls need. (`rustc`-based enumeration was the alternative;
/// the forbid is proportionate: the handle region legitimately
/// contains no macros but those two call sites.)
#[test]
fn anchor_impl_region_forbids_macros() {
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let code = blank_rust_noise(production);
    // The blind spot this closes: a macro-generated read method is
    // invisible to text enumeration AND trips no other pin — the
    // enumeration still reports the pinned sets under the mutation.
    let mutated = code.replacen(
            "    pub fn new(",
            "    macro_rules! smuggled_method { () => { pub fn smuggled_macro(&self) -> i32 { 0 } } }\n    smuggled_method!();\n    pub fn new(",
            1,
        );
    assert_ne!(mutated, code, "macro mutation must apply");
    let blanked_mut = blank_rust_noise(&mutated);
    let offset = find_inherent_anchor_impl(&blanked_mut).expect("impl block");
    let (public, private, _) = anchor_maps_api(&blanked_mut[offset..]).expect("hole demo api");
    assert_eq!(
        public,
        BTreeSet::from([
            "new".to_string(),
            "remove".to_string(),
            "set_slot".to_string()
        ]),
        "hole demo: enumeration misses macro-generated methods"
    );
    assert_eq!(
        private,
        BTreeSet::from(["update".to_string(), "delete".to_string()]),
        "hole demo: private set also blind to macro methods"
    );
    assert_eq!(
        scan_anchor_impls(&blanked_mut).expect("hole demo scans"),
        (1, false),
        "hole demo: impl predicates miss macro methods"
    );
    // The close: real code passes the forbid, every macro mutation
    // fails it.
    check_handle_region_has_no_macros(&code).expect("real code passes the macro forbid");
    assert!(
        check_handle_region_has_no_macros(&blanked_mut).is_err(),
        "forbid must reject the macro-generated method"
    );
    // Invocation-only proof (the definition lives outside the
    // region — the invocation still fails).
    let invoked = code.replacen("    pub fn new(", "    smuggled!();\n    pub fn new(", 1);
    assert_ne!(invoked, code, "invocation mutation must apply");
    assert!(
        check_handle_region_has_no_macros(&blank_rust_noise(&invoked)).is_err(),
        "forbid must reject a bare macro invocation in the region"
    );
    // Definition-only proof (outside the region, still forbidden).
    let defined = format!("{code}\nmacro_rules! evil {{ () => {{}} }}\n");
    assert!(
        check_handle_region_has_no_macros(&blank_rust_noise(&defined)).is_err(),
        "forbid must reject macro_rules in production code"
    );
    // Spacing bypasses (fix round 4, item 07): `mac! ()`,
    // `mac ! ()`, and comment-separated equivalents all compile,
    // as does a spaced `include!` — every spelling must fail the
    // forbid (comments blank to spaces upstream, like whitespace).
    for invocation in [
        "    smuggled ! ();\n",
        "    smuggled! ();\n",
        "    mkacc! ();\n",
        "    mkacc ! ();\n",
        "    include! (\"extra_methods.rs\");\n",
        "    smuggled /*c*/ ! /*c*/ ();\n",
    ] {
        let mutated = code.replacen(
            "    pub fn new(",
            &format!("{invocation}    pub fn new("),
            1,
        );
        assert_ne!(mutated, code, "spacing mutation {invocation:?} must apply");
        assert!(
            check_handle_region_has_no_macros(&blank_rust_noise(&mutated)).is_err(),
            "forbid must reject the spaced invocation {invocation:?}"
        );
    }
    // Keyword-led unary `!` (fix round 5): `if !(...)` and `return
    // !(...)` are ordinary negation -- a strict keyword can never name
    // a macro, spaced or tight -- so each must pass the forbid.
    for stmt in [
        "    if !(ready) { return; }\n",
        "    if!(ready) { return; }\n",
        "    return !(ready);\n",
    ] {
        let mutated = code.replacen("    pub fn new(", &format!("{stmt}    pub fn new("), 1);
        assert_ne!(mutated, code, "unary mutation {stmt:?} must apply");
        check_handle_region_has_no_macros(&blank_rust_noise(&mutated))
            .expect("forbid must accept keyword-led unary `!`");
    }
    // Non-ASCII macro gaps and idents (fix round 5): `mm!` plus a
    // U+0085/U+200E gap, and a non-ASCII invocation (U+00E9
    // `!()`), all compile -- each must fail the forbid loudly.
    // Fixtures are byte-built (`char::from_u32`, never literal
    // non-ASCII) and byte-asserted.
    let lrm = char::from_u32(0x200E).expect("U+200E exists");
    let nel = char::from_u32(0x0085).expect("U+0085 exists");
    let eacute = char::from_u32(0xE9).expect("U+00E9 exists");
    let unicode: [(String, &[u8]); 3] = [
        (format!("    mm!{nel}();\n"), &[0xC2, 0x85]),
        (format!("    mm!{lrm}();\n"), &[0xE2, 0x80, 0x8E]),
        (format!("    {eacute}!();\n"), &[0xC3, 0xA9]),
    ];
    for (invocation, utf8) in unicode {
        assert!(
            invocation.as_bytes().windows(utf8.len()).any(|w| w == utf8),
            "fixture must carry the {utf8:02X?} bytes"
        );
        let mutated = code.replacen(
            "    pub fn new(",
            &format!("{invocation}    pub fn new("),
            1,
        );
        assert_ne!(mutated, code, "unicode mutation {invocation:?} must apply");
        assert!(
            check_handle_region_has_no_macros(&blank_rust_noise(&mutated)).is_err(),
            "forbid must fail loudly on non-ASCII: {invocation:?}"
        );
    }
}

/// Structural I6: the anchor handle exposes exactly its write-only
/// API — no read method under any name, no second impl block, no
/// trait impl anywhere in the file. Renamed reads (`get_slot`,
/// `lookup_raw`, `AsRawFd`, manual `Debug`) all fail here, where the
/// old exact-name grep passed. The interim teardown primitives
/// (`remove`/`set_slot` plus their `update`/`delete` helpers) must be
/// `#[cfg(test)]`-gated: unrestricted bookkeeping has no place in the
/// non-test API (production teardown is W3-2's kernel-side
/// slot/generation command). The literal `derive(Debug)` mutation
/// test is kept below as well.
#[test]
fn anchor_handle_exposes_exact_write_api() {
    // Production code only: this test's own needles live in `mod tests`.
    // Noise-blanked throughout, so comments and strings shape neither
    // the predicates nor the enumeration.
    let production = crate::test_support::split_sources::production("src/attach/identity_iter.rs");
    let code = blank_rust_noise(production);
    // Exactly one inherent impl, and no trait impl for the handle
    // anywhere in production code (manual `Debug`/`Display`/`AsRawFd`/
    // `Deref` included; `anchor_maps_implements_no_leak_traits`
    // backs this structurally for the whole crate). The scan sees
    // through comments and paths (`impl /*x*/ AnchorMaps`,
    // `for self::AnchorMaps`).
    assert_eq!(
        scan_anchor_impls(&code).expect("real code scans"),
        (1, false),
        "exactly one inherent impl AnchorMaps block, no trait impl for it"
    );
    // The block's method names, exactly: any added method — read,
    // write, or otherwise — fails here.
    let offset = find_inherent_anchor_impl(&code).expect("impl block");
    let (public, private, gated) = anchor_maps_api(&code[offset..]).expect("real code api");
    assert_eq!(
        public,
        BTreeSet::from([
            "new".to_string(),
            "remove".to_string(),
            "set_slot".to_string()
        ]),
        "public AnchorMaps API must stay exactly the write-only set"
    );
    assert_eq!(
        private,
        BTreeSet::from(["update".to_string(), "delete".to_string()]),
        "private AnchorMaps helpers must stay exactly update/delete"
    );
    assert_eq!(
        gated,
        BTreeSet::from([
            "remove".to_string(),
            "set_slot".to_string(),
            "update".to_string(),
            "delete".to_string()
        ]),
        "interim teardown must be #[cfg(test)]-gated out of the non-test API"
    );
    // Kept: the literal `Debug`-derive mutation test (M4), on the
    // blanked handle region (a `derive` in a comment cannot trip it).
    let handle = blank_rust_noise(
        production
            .split_once("Write-only anchor handle")
            .expect("AnchorMaps block")
            .1
            .split_once("// aya loader")
            .expect("handle block end")
            .0,
    );
    for forbidden in ["derive(Debug)", "derive (Debug)"] {
        assert!(
            !handle.contains(forbidden),
            "AnchorMaps must not contain {forbidden:?}"
        );
    }
}

/// The pointer guard is exactly 2^56 and the page granule exactly
/// 4 KiB: value pins so a guard-coarsening mutation (2^57 admits
/// contract-forbidden addresses) fails structurally. Behavioral
/// endpoints (start/end at exactly 2^56, the mid-range case, the
/// below-guard accept) live in
/// `pointer_guard_rejects_each_endpoint_at_2pow56`.
#[test]
fn pointer_guard_constant_is_exact() {
    assert_eq!(POINTER_GUARD, 1u64 << 56);
    assert_eq!(PAGE_GRANULE, 4096);
}

/// Selector encoding: a pidfd numbered 0 must be rejected, never
/// encoded. The kernel narrows the task iterator only on `pid_fd != 0`,
/// so encoding fd 0 with `iter_info_len = 16` silently selects a
/// whole-system walk. `None` stays the only whole-system encoding.
#[test]
fn pidfd_zero_selector_is_rejected_not_whole_system() {
    // Borrowed, never owned or closed: fd 0 here stands in for a
    // caller's pidfd that landed on descriptor 0 (stdin closed).
    let zero = unsafe { BorrowedFd::borrow_raw(0) };
    let err =
        encode_task_vma_selector(Some(zero)).expect_err("pidfd 0 must be rejected, never encoded");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::EINVAL),
        "fd-0 rejection must be EINVAL raised before any syscall"
    );
    // A nonzero pidfd still selects the per-pid walk.
    let null = std::fs::File::open("/dev/null").expect("open /dev/null");
    assert_ne!(null.as_raw_fd(), 0, "test needs a nonzero fd");
    let (info, len) = encode_task_vma_selector(Some(null.as_fd())).expect("nonzero encodes");
    assert_eq!(info.pid_fd, null.as_raw_fd() as u32);
    assert_eq!(info.tid, 0);
    assert_eq!(info.pid, 0);
    assert_eq!(len, size_of::<IterLinkInfo>() as u32);
    // `None` is the only whole-system encoding.
    let (info, len) = encode_task_vma_selector(None).expect("None encodes");
    assert_eq!(info.pid_fd, 0);
    assert_eq!(len, 0);
}

/// Raw syscalls fail closed (not panic, not success) on invalid fds.
/// Unprivileged: `/dev/null` is never a BPF object.
#[test]
fn raw_syscalls_fail_closed_on_invalid_fds() {
    let null = std::fs::File::open("/dev/null").expect("open /dev/null");
    let link = link_create_task_vma(null.as_fd(), None);
    assert!(link.is_err(), "link create on /dev/null must fail");
    let link_pid = link_create_task_vma(null.as_fd(), Some(null.as_fd()));
    assert!(
        link_pid.is_err(),
        "per-pid link create on /dev/null must fail"
    );
    let iter = iter_create(null.as_fd());
    assert!(iter.is_err(), "iter create on /dev/null must fail");
    // The constructor rejects non-map fds outright now; the raw
    // update/delete paths below still fail closed at the syscall.
    assert!(
        AnchorMaps::new(
            null.as_fd().try_clone_to_owned().expect("clone"),
            null.as_fd().try_clone_to_owned().expect("clone"),
        )
        .is_err(),
        "AnchorMaps::new on /dev/null must fail"
    );
    assert!(
        AnchorMaps::update(null.as_fd(), &1u64.to_ne_bytes(), &[0u8; 16]).is_err(),
        "map update on /dev/null must fail"
    );
    assert!(
        AnchorMaps::delete(null.as_fd(), &1u64.to_ne_bytes()).is_err(),
        "map delete on /dev/null must fail"
    );
}

/// The `bpf()` observation seam moves on a real syscall: one
/// invalid-command probe (EINVAL before any privilege check, no
/// side effects) advances the counter. The number stays under bit 16, which
/// newer kernels (7.3) read as a flag and answer with E2BIG. `>`, not `== before + 1`:
/// sibling tests may issue their own failing probes on other
/// threads; exactness is pinned by the single-test privileged
/// denial cell instead.
#[test]
fn bpf_call_counter_observes_real_syscalls() {
    let before = test_bpf_call_count();
    let error =
        bpf(0xffff, std::ptr::null_mut(), 0).expect_err("an invalid bpf() command must fail");
    assert_eq!(
        error.raw_os_error(),
        Some(libc::EINVAL),
        "the probe must fail closed with EINVAL"
    );
    assert!(
        test_bpf_call_count() > before,
        "the seam must observe the attempted syscall"
    );
}

/// `AnchorMaps::new` validates handles, not just ownership: a
/// read-mode fd and a write-mode non-map fd must both fail — the
/// first at the access-mode check, the second at `GET_INFO`.
#[test]
fn anchor_maps_reject_invalid_handles() {
    let null_ro = std::fs::File::open("/dev/null").expect("open /dev/null");
    // (`AnchorMaps` has no `Debug` by design, so `expect_err` is
    // unavailable: match explicitly instead.)
    let err = match AnchorMaps::new(
        null_ro.as_fd().try_clone_to_owned().expect("clone"),
        null_ro.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("read-mode fds must fail the WRONLY check"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    let null_wo = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .expect("open /dev/null O_WRONLY");
    assert_ne!(
        unsafe { libc::fcntl(null_wo.as_raw_fd(), libc::F_GETFL) } & libc::O_ACCMODE,
        libc::O_RDONLY,
        "test needs a write-mode fd"
    );
    assert!(
        AnchorMaps::new(
            null_wo.as_fd().try_clone_to_owned().expect("clone"),
            null_wo.as_fd().try_clone_to_owned().expect("clone"),
        )
        .is_err(),
        "a write-mode non-map fd must fail GET_INFO validation"
    );
}

/// Test-only raw map creation (`BPF_MAP_CREATE` prefix
/// `{type@0,key@4,value@8,max@12,flags@16}` per `linux/bpf.h`).
fn test_create_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct CreateAttr {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
        reserved: [u64; 8],
    }
    let mut attr = CreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        reserved: [0; 8],
    };
    let fd = bpf(
        BPF_MAP_CREATE,
        std::ptr::addr_of_mut!(attr).cast(),
        size_of::<CreateAttr>(),
    )?;
    // SAFETY: the syscall returned a new owned fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Privileged: the constructor accepts genuine `WRONLY` anchor maps
/// and rejects every wrong handle — swapped roles, a size-mismatched
/// map (the over-read shape: ARRAY 4/16 as `slots`), a readable map,
/// and a non-map fd. Run as root with `--ignored`.
#[test]
#[ignore = "privileged: creates real BPF maps for handle validation"]
fn anchor_maps_validate_real_handles() {
    // Genuine pair first: must construct.
    let hash = test_create_map(BPF_MAP_TYPE_HASH, 8, 16, ANCHOR_SLOTS, BPF_F_WRONLY)
        .expect("create WRONLY hash (run as root)");
    let slots = test_create_map(BPF_MAP_TYPE_ARRAY, 4, 8, ANCHOR_SLOTS, BPF_F_WRONLY)
        .expect("create WRONLY array (run as root)");
    let maps = AnchorMaps::new(
        hash.as_fd().try_clone_to_owned().expect("clone"),
        slots.as_fd().try_clone_to_owned().expect("clone"),
    )
    .expect("genuine WRONLY anchor maps construct");
    // Teardown primitives work on the real maps: slot bookkeeping
    // writes, and deleting an absent key fails ENOENT (already clear).
    maps.set_slot(0, 0x1234_5678)
        .expect("slot write on a real slots map");
    let err = maps
        .remove(0x1234_5678)
        .expect_err("absent key deletes fail");
    assert_eq!(err.raw_os_error(), Some(libc::ENOENT));
    // Swapped roles: the hash is no ARRAY and the slots no HASH.
    // (No `Debug` on `AnchorMaps`, so no `expect_err`: match instead.)
    let err = match AnchorMaps::new(
        slots.as_fd().try_clone_to_owned().expect("clone"),
        hash.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("swapped map roles must fail"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    // Size-mismatched map as `slots`: ARRAY key 4 value 16. Without
    // validation, `set_slot` would hand the kernel an 8-byte buffer
    // for a 16-byte value — a stack over-read into the map.
    let wide = test_create_map(BPF_MAP_TYPE_ARRAY, 4, 16, ANCHOR_SLOTS, BPF_F_WRONLY)
        .expect("create WRONLY wide array");
    let err = match AnchorMaps::new(
        hash.as_fd().try_clone_to_owned().expect("clone"),
        wide.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("a value-16 map as slots must fail"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    // Readable (non-WRONLY) maps: same shape, wrong access mode.
    let hash_rd =
        test_create_map(BPF_MAP_TYPE_HASH, 8, 16, ANCHOR_SLOTS, 0).expect("create readable hash");
    let err = match AnchorMaps::new(
        hash_rd.as_fd().try_clone_to_owned().expect("clone"),
        slots.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("a readable hash fd must fail the WRONLY check"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    // Wrong capacity.
    let short =
        test_create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 512, BPF_F_WRONLY).expect("create short array");
    let err = match AnchorMaps::new(
        hash.as_fd().try_clone_to_owned().expect("clone"),
        short.as_fd().try_clone_to_owned().expect("clone"),
    ) {
        Ok(_) => panic!("a short slots map must fail"),
        Err(err) => err,
    };
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
}

#[test]
fn verifier_log_extraction_reports_kernel_log() {
    let denial = LoadError::Program(aya::programs::ProgramError::LoadError {
        io_error: io::Error::from_raw_os_error(libc::EACCES),
        verifier_log: aya_obj::VerifierLog::new("R1 invalid mem access\n".to_string()),
    });
    assert_eq!(
        verifier_log_of(&denial).as_deref(),
        Some("R1 invalid mem access\n"),
        "a verifier EACCES must retain its log, never pass as unprivileged"
    );
    let nested = LoadError::Ebpf(aya::EbpfError::ProgramError(
        aya::programs::ProgramError::LoadError {
            io_error: io::Error::from_raw_os_error(libc::EACCES),
            verifier_log: aya_obj::VerifierLog::new("back-edge\n".to_string()),
        },
    ));
    assert_eq!(verifier_log_of(&nested).as_deref(), Some("back-edge\n"));
    assert_eq!(verifier_log_of(&LoadError::MissingProgram("x")), None);
    assert_eq!(
        verifier_log_of(&LoadError::FdClone(io::Error::from_raw_os_error(
            libc::EMFILE
        ))),
        None
    );
}

/// The anchor run is per-pid on the observer: `config[0]` carries
/// the observer tgid the anchor program installs for (offset 28,
/// layout pinned against the C header by the compile-time asserts).
#[test]
fn identity_config_binds_observer_tgid() {
    let config = IdentityConfig {
        generation: 7,
        arena_base: 0x1000,
        arena_len: 8192,
        slots: 1,
        observer_tgid: 4242,
        target_tgid: 0,
        target_tid: 0,
    };
    assert_eq!(size_of::<IdentityConfig>(), 40);
    assert_eq!(std::mem::offset_of!(IdentityConfig, observer_tgid), 28);
    assert_eq!(config.observer_tgid, 4242);
}

/// The anchor program detects a mid-pass slot change — the anchor page
/// remapped during the walk, or an overflow-discarded `DUP` followed by
/// a replay carrying a new inode. A per-slot observed-generation marker
/// distinguishes a current-pass change (contested: `CONFLICT`, installs
/// nothing) from stale previous-pass bookkeeping (a legitimate
/// between-passes reinstall). Structural pin on the C source: the guard
/// must consult the observed map before installation. Behavioral
/// C-logic coverage lives in the host harness
/// (`anchor_host_harness_replay_and_arena_behavior`); live
/// overflow-replay coverage needs attach + arena control (W3-2).
#[test]
fn anchor_program_guards_mid_pass_slot_changes() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let c = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.c"))
        .expect("read C source");
    for needle in [
        "anchor_observed",
        "observed_cell == gen + 1",
        "old != addr",
        "*observed_cell = gen + 1",
    ] {
        assert!(
            c.contains(needle),
            "anchor C must contain the mid-pass guard piece {needle:?}"
        );
    }
    let guard = c.find("observed_cell == gen").expect("guard");
    let install = c.find("p11_map_update(&anchors").expect("install");
    assert!(
        guard < install,
        "the mid-pass guard must precede installation"
    );
}

/// Arena configs are validated before iteration: oversized slot
/// counts, over-long arenas (the truncation shape), misaligned bases,
/// wrapping ranges, and empty arenas with live slots all fail loudly.
#[test]
fn validate_arena_config_rejects_nonsense() {
    let good = IdentityConfig {
        generation: 7,
        arena_base: 0x7f00_0000_0000,
        arena_len: 4 * ANCHOR_STRIDE,
        slots: 4,
        observer_tgid: 4242,
        target_tgid: 0,
        target_tid: 0,
    };
    assert_eq!(validate_arena_config(&good), Ok(()));
    // Full capacity is fine.
    let full = IdentityConfig {
        slots: ANCHOR_SLOTS,
        arena_len: u64::from(ANCHOR_SLOTS) * ANCHOR_STRIDE,
        ..good
    };
    assert_eq!(validate_arena_config(&full), Ok(()));
    // Zero slots with an empty arena is coherent (installs nothing).
    let idle = IdentityConfig {
        slots: 0,
        arena_len: 0,
        ..good
    };
    assert_eq!(validate_arena_config(&idle), Ok(()));
    let bad_slots = IdentityConfig {
        slots: ANCHOR_SLOTS + 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&bad_slots),
        Err(ArenaConfigError::TooManySlots)
    );
    let bad_len = IdentityConfig {
        arena_len: u64::from(ANCHOR_SLOTS) * ANCHOR_STRIDE + 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&bad_len),
        Err(ArenaConfigError::ArenaTooLong)
    );
    // The finding's trigger shape: an arena big enough for the slot
    // quotient to exceed u32.
    let huge = IdentityConfig {
        arena_len: (u64::from(u32::MAX) + 2) * ANCHOR_STRIDE,
        ..good
    };
    assert_eq!(
        validate_arena_config(&huge),
        Err(ArenaConfigError::ArenaTooLong)
    );
    let bad_base = IdentityConfig {
        arena_base: good.arena_base + 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&bad_base),
        Err(ArenaConfigError::BaseMisaligned)
    );
    let wrapped = IdentityConfig {
        arena_base: u64::MAX - 0x1000 + 1,
        arena_len: 0x2000,
        ..good
    };
    assert_eq!(
        validate_arena_config(&wrapped),
        Err(ArenaConfigError::RangeOverflow)
    );
    let empty = IdentityConfig {
        arena_len: 0,
        slots: 4,
        ..good
    };
    assert_eq!(
        validate_arena_config(&empty),
        Err(ArenaConfigError::EmptyArena)
    );
    // The round-2 finding's shape: a 1-byte arena cannot contain any
    // page VMA, yet the start-address filter alone would admit one.
    let sliver = IdentityConfig {
        arena_base: 0x1000,
        arena_len: 1,
        slots: 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&sliver),
        Err(ArenaConfigError::LenMisaligned)
    );
    // A single page cannot hold a stride-spaced slot either.
    let short = IdentityConfig {
        arena_len: PAGE_GRANULE,
        slots: 1,
        ..good
    };
    assert_eq!(
        validate_arena_config(&short),
        Err(ArenaConfigError::ArenaTooShort)
    );
    // Three strides cannot hold four slots.
    let narrow = IdentityConfig {
        arena_len: 3 * ANCHOR_STRIDE,
        slots: 4,
        ..good
    };
    assert_eq!(
        validate_arena_config(&narrow),
        Err(ArenaConfigError::ArenaTooShort)
    );
    // A larger-than-needed reservation stays coherent: extra strides
    // simply never install (their quotients miss the slot range).
    let roomy = IdentityConfig {
        arena_len: 5 * ANCHOR_STRIDE,
        slots: 4,
        ..good
    };
    assert_eq!(validate_arena_config(&roomy), Ok(()));
}

/// The anchor program enforces full VMA containment in the arena, not
/// just the start address: a VMA starting inside the reservation but
/// extending past its end is a shape failure, never an install.
/// Structural pin (behavioral C-logic cases live in the host
/// harness; live containment coverage needs attach, W3-2).
#[test]
fn anchor_program_enforces_vma_containment() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let c = std::fs::read_to_string(root.join("crates/ebpf/native/vma_identity.c"))
        .expect("read C source");
    assert!(
        c.contains("end > base + len"),
        "anchor C must check VMA end containment against the arena"
    );
}

#[test]
fn scope_bitmap_helpers_set_and_test() {
    let mut bitmap = vec![0u64; SCOPE_WORDS];
    assert!(scope_set_bit(&mut bitmap, 1));
    assert!(scope_set_bit(&mut bitmap, 64));
    assert!(scope_set_bit(&mut bitmap, 4_194_303));
    assert!(!scope_set_bit(&mut bitmap, 4_194_304));
    assert!(scope_test_bit(&bitmap, 1));
    assert!(scope_test_bit(&bitmap, 64));
    assert!(scope_test_bit(&bitmap, 4_194_303));
    assert!(!scope_test_bit(&bitmap, 2));
    assert!(!scope_test_bit(&bitmap, 4_194_304));
    assert!(!scope_set_bit(&mut bitmap[..10], 4_194_303));
    assert!(!scope_test_bit(&bitmap[..10], 4_194_303));
}

// -- D2c BTF deny (RED-first) -------------------------------------------

/// Byte-constructed minimal BTF blob: types appended in id order
/// (1-based), strings NUL-terminated from offset 1 (offset 0 is the
/// anonymous empty name). Pure ASCII fixtures; no real kernel bytes.
struct BtfFixture {
    types: Vec<u8>,
    strings: Vec<u8>,
}

impl BtfFixture {
    fn new() -> Self {
        Self {
            types: Vec::new(),
            strings: vec![0],
        }
    }

    fn intern(&mut self, text: &str) -> u32 {
        let offset = self.strings.len() as u32;
        self.strings.extend_from_slice(text.as_bytes());
        self.strings.push(0);
        offset
    }

    fn header(&mut self, name_off: u32, kind: u32, vlen: u32, size_or_type: u32) {
        let info = (kind << 24) | (vlen & 0xFFFF);
        self.types.extend_from_slice(&name_off.to_le_bytes());
        self.types.extend_from_slice(&info.to_le_bytes());
        self.types.extend_from_slice(&size_or_type.to_le_bytes());
    }

    fn int(&mut self, name: &str) {
        let name_off = self.intern(name);
        self.header(name_off, 1, 0, 4);
        self.types.extend_from_slice(&0x0100_0020u32.to_le_bytes());
    }

    fn struct_with(&mut self, name: &str, members: &[(&str, u32, u32)]) {
        let name_off = self.intern(name);
        self.header(name_off, 4, members.len() as u32, 16);
        for (member, type_id, offset) in members {
            let member_off = self.intern(member);
            self.types.extend_from_slice(&member_off.to_le_bytes());
            self.types.extend_from_slice(&type_id.to_le_bytes());
            self.types.extend_from_slice(&offset.to_le_bytes());
        }
    }

    fn union_with(&mut self, name: &str, members: &[(&str, u32, u32)]) {
        let name_off = self.intern(name);
        self.header(name_off, 5, members.len() as u32, 8);
        for (member, type_id, offset) in members {
            let member_off = self.intern(member);
            self.types.extend_from_slice(&member_off.to_le_bytes());
            self.types.extend_from_slice(&type_id.to_le_bytes());
            self.types.extend_from_slice(&offset.to_le_bytes());
        }
    }

    fn func(&mut self, name: &str) {
        let name_off = self.intern(name);
        self.header(name_off, 12, 0, 1);
    }

    fn enum_with(&mut self, name: &str, values: &[(&str, u32)]) {
        let name_off = self.intern(name);
        self.header(name_off, 6, values.len() as u32, 4);
        for (value, number) in values {
            let value_off = self.intern(value);
            self.types.extend_from_slice(&value_off.to_le_bytes());
            self.types.extend_from_slice(&number.to_le_bytes());
        }
    }

    fn decl_tag(&mut self, name: &str, target: u32) {
        let name_off = self.intern(name);
        self.header(name_off, 17, 0, target);
        self.types.extend_from_slice(&0u32.to_le_bytes());
    }

    fn finish(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xE_B9Fu16.to_le_bytes());
        out.push(0x01);
        out.push(0x00);
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.types);
        out.extend_from_slice(&self.strings);
        out
    }
}

/// A vmlinux-shaped fixture: an INT (id 1), the task_vma seq struct
/// (id 2, with or without `mm`), and the pid_fd witnesses.
fn seq_info_fixture(with_mm: bool, with_func: bool, with_enum: bool) -> Vec<u8> {
    let mut fixture = BtfFixture::new();
    fixture.int("unsigned int");
    let mut members = vec![("task", 1, 0)];
    if with_mm {
        members.push(("mm", 1, 64));
    }
    fixture.struct_with(TASK_VMA_INFO_STRUCT, &members);
    if with_func {
        fixture.func(TASK_ITER_ATTACH_FUNC);
    }
    if with_enum {
        fixture.enum_with(TASK_ITER_TYPE_ENUM, &[("PID", 0)]);
    }
    fixture.finish()
}

#[test]
fn btf_kind_consts_match_aya() {
    assert_eq!(
        BTF_KIND_STRUCT,
        aya_obj::btf::BtfKind::Struct as u32,
        "struct kind pins uapi"
    );
    assert_eq!(
        BTF_KIND_UNION,
        aya_obj::btf::BtfKind::Union as u32,
        "union kind pins uapi"
    );
    assert_eq!(
        BTF_KIND_ENUM,
        aya_obj::btf::BtfKind::Enum as u32,
        "enum kind pins uapi"
    );
    assert_eq!(
        BTF_KIND_FUNC,
        aya_obj::btf::BtfKind::Func as u32,
        "func kind pins uapi"
    );
    use crate::attach::host_btf::decode as raw;
    use aya_obj::btf::BtfKind;
    for (ours, theirs) in [
        (raw::BTF_KIND_INT, BtfKind::Int),
        (raw::BTF_KIND_PTR, BtfKind::Ptr),
        (raw::BTF_KIND_TYPEDEF, BtfKind::Typedef),
        (raw::BTF_KIND_VOLATILE, BtfKind::Volatile),
        (raw::BTF_KIND_CONST, BtfKind::Const),
        (raw::BTF_KIND_RESTRICT, BtfKind::Restrict),
        (raw::BTF_KIND_FUNC_PROTO, BtfKind::FuncProto),
        (raw::BTF_KIND_TYPE_TAG, BtfKind::TypeTag),
    ] {
        assert_eq!(ours, theirs as u32);
    }
}

#[test]
fn btf_struct_member_matches_exactly() {
    let with = seq_info_fixture(true, true, false);
    assert!(
        btf_has_struct_member(&with, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "the mm member must be found"
    );
    let without = seq_info_fixture(false, true, false);
    assert!(
        !btf_has_struct_member(&without, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "a task-only struct must miss"
    );
    assert!(
        !btf_has_struct_member(&with, TASK_VMA_INFO_STRUCT, "task_struct")
            .expect("valid fixture scans"),
        "a wrong member must miss"
    );
    assert!(
        !btf_has_struct_member(&with, "bpf_iter_seq_task_info", TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "a wrong struct must miss"
    );
}

#[test]
fn btf_struct_member_rejects_wrong_kind() {
    let mut fixture = BtfFixture::new();
    fixture.int("unsigned int");
    fixture.union_with(TASK_VMA_INFO_STRUCT, &[("mm", 1, 0)]);
    let blob = fixture.finish();
    assert!(
        !btf_has_struct_member(&blob, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "a union is not the struct: deny direction"
    );
}

#[test]
fn btf_walk_survives_decl_tag_records() {
    // A DECL_TAG between the INT and the struct: only the 4-byte
    // tail keeps the walk in sync (an 8-byte count desyncs here,
    // exactly as on real vmlinux at the first `bpf_fastcall` tag).
    let mut fixture = BtfFixture::new();
    fixture.int("unsigned int");
    fixture.decl_tag("bpf_fastcall", 1);
    fixture.struct_with(TASK_VMA_INFO_STRUCT, &[("task", 1, 0), ("mm", 1, 64)]);
    let blob = fixture.finish();
    assert!(
        btf_has_struct_member(&blob, TASK_VMA_INFO_STRUCT, TASK_VMA_INFO_MM_MEMBER)
            .expect("valid fixture scans"),
        "the struct past the tag must be found"
    );
}

#[test]
fn btf_named_type_finds_func_and_enum() {
    let blob = seq_info_fixture(true, true, true);
    assert!(
        btf_has_named_type(&blob, BTF_KIND_FUNC, TASK_ITER_ATTACH_FUNC)
            .expect("valid fixture scans"),
    );
    assert!(
        btf_has_named_type(&blob, BTF_KIND_ENUM, TASK_ITER_TYPE_ENUM).expect("valid fixture scans"),
    );
    assert!(
        !btf_has_named_type(&blob, BTF_KIND_FUNC, TASK_ITER_TYPE_ENUM)
            .expect("valid fixture scans"),
        "kind is part of the match"
    );
    let bare = seq_info_fixture(true, false, false);
    assert!(
        !btf_has_named_type(&bare, BTF_KIND_FUNC, TASK_ITER_ATTACH_FUNC)
            .expect("valid fixture scans"),
    );
}
