
#[test]
fn resolver_rejects_foreign_parse() {
    use super::super::host_btf;
    let bytes = exec_hook_btf_fixture(true, false, 24, 0);
    let foreign = aya::Btf::parse(&bytes, aya::Endianness::default()).unwrap();
    let cell = std::sync::OnceLock::new();
    let host = host_btf::cached(&cell, || Ok(bytes)).unwrap();
    assert_eq!(
        super::resolve_exec_release_target(host, &foreign)
            .unwrap_err()
            .to_string(),
        "instance hook BTF differs from cached host BTF"
    );
}

#[test]
fn image_hook_requires_the_exact_exec_release_prototype() {
    let bytes = exec_release_btf_fixture(24, 0);
    assert!(exec_release_proto_is_exact(&bytes));
    let mut wrong = bytes.clone();
    wrong[24 + 48 + 16..24 + 48 + 20].copy_from_slice(&4u32.to_le_bytes());
    assert!(!exec_release_proto_is_exact(&wrong));
    for truncated in 0..bytes.len() {
        assert!(!exec_release_proto_is_exact(&bytes[..truncated]));
    }
}

#[test]
fn image_hook_preflight_uses_original_cached_bytes_and_rejects_foreign_parse() {
    use super::super::host_btf;
    for (header, gap) in [(24, 0), (32, 0), (24, 7), (32, 7)] {
        let bytes = exec_release_btf_fixture(header, gap);
        let foreign = aya::Btf::parse(&bytes, aya::Endianness::default()).unwrap();
        assert!(exec_release_proto_is_exact(&bytes));
        assert_eq!(
            exec_release_proto_is_exact(&foreign.to_bytes()),
            header == 24 && gap == 0,
            "pinned Aya does not retain the header extension or string gap"
        );
        let cell = std::sync::OnceLock::new();
        let host = host_btf::cached(&cell, || Ok(bytes)).unwrap();
        super::validate_exec_release_proto(host, host.btf()).unwrap();
        assert_eq!(
            super::validate_exec_release_proto(host, &foreign)
                .unwrap_err()
                .to_string(),
            "instance hook BTF differs from cached host BTF"
        );
    }
}

#[test]
fn image_hook_cached_preflight_keeps_signature_and_extent_refusals() {
    use super::super::host_btf;
    let signature_refuses = |bytes| {
        let cell = std::sync::OnceLock::new();
        let host = host_btf::cached(&cell, || Ok(bytes))
            .expect("signature mutant must remain parseable BTF");
        assert_eq!(
            super::validate_exec_release_proto(host, host.btf())
                .unwrap_err()
                .to_string(),
            "no exact exec-release hook: exec_mm_release must be void(task_struct *, mm_struct *) or exec_mmap must be int(linux_binprm *)"
        );
    };
    let check = |bytes| {
        let cell = std::sync::OnceLock::new();
        match host_btf::cached(&cell, || Ok(bytes)) {
            Ok(host) => super::validate_exec_release_proto(host, host.btf()).is_ok(),
            Err(_) => false,
        }
    };
    for (header, gap) in [(24, 0), (32, 7)] {
        let bytes = exec_release_btf_fixture(header, gap);
        assert!(check(bytes.clone()));
        let proto = header as usize + 48;
        let mut wrong_return = bytes.clone();
        wrong_return[proto + 8..proto + 12].copy_from_slice(&1u32.to_le_bytes());
        signature_refuses(wrong_return);
        let mut wrong_argument = bytes.clone();
        wrong_argument[proto + 16..proto + 20].copy_from_slice(&4u32.to_le_bytes());
        signature_refuses(wrong_argument);
        let type_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let type_end = header as usize + type_len as usize;
        let mut duplicate = bytes.clone();
        duplicate.splice(
            type_end..type_end,
            bytes[type_end - 12..type_end].iter().copied(),
        );
        duplicate[12..16].copy_from_slice(&(type_len + 12).to_le_bytes());
        duplicate[16..20].copy_from_slice(&(type_len + gap as u32 + 12).to_le_bytes());
        signature_refuses(duplicate);
        for truncated in 0..bytes.len() {
            assert!(
                !check(bytes[..truncated].to_vec()),
                "truncated at {truncated}"
            );
        }
    }
}

#[test]
fn image_hook_requires_the_exact_exec_mmap_prototype() {
    for (header, gap) in [(24, 0), (32, 0), (24, 7), (32, 7)] {
        let bytes = exec_hook_btf_fixture(false, true, header, gap);
        assert!(
            super::exec_mmap_proto_is_exact(&bytes),
            "header {header} gap {gap}"
        );
    }
    assert!(!super::exec_mmap_proto_is_exact(&exec_hook_btf_fixture(
        true, false, 24, 0
    )));
    assert!(super::exec_mmap_proto_is_exact(&exec_hook_btf_fixture(
        true, true, 24, 0
    )));
    let bytes = exec_hook_btf_fixture(false, true, 24, 0);
    let mut wrong_return = bytes.clone();
    wrong_return[148..152].copy_from_slice(&0u32.to_le_bytes());
    assert!(!super::exec_mmap_proto_is_exact(&wrong_return));
    // The return INT itself (id 8 at type + 100: name, info, size,
    // data) must be 4-byte signed: a wider or unsigned spelling is
    // not exec_mmap's int.
    let mut wrong_size = bytes.clone();
    wrong_size[132..136].copy_from_slice(&8u32.to_le_bytes());
    assert!(!super::exec_mmap_proto_is_exact(&wrong_size));
    let mut wrong_sign = bytes.clone();
    wrong_sign[136..140].copy_from_slice(&0x0000_0020u32.to_le_bytes());
    assert!(!super::exec_mmap_proto_is_exact(&wrong_sign));
    let mut wrong_argument = bytes.clone();
    wrong_argument[156..160].copy_from_slice(&4u32.to_le_bytes());
    assert!(!super::exec_mmap_proto_is_exact(&wrong_argument));
    let mut wrong_arity = bytes.clone();
    wrong_arity[144..148].copy_from_slice(&((13u32 << 24) | 2).to_le_bytes());
    assert!(!super::exec_mmap_proto_is_exact(&wrong_arity));
    let type_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let type_end = 24 + type_len as usize;
    let mut duplicate = bytes.clone();
    duplicate.splice(
        type_end..type_end,
        bytes[type_end - 12..type_end].iter().copied(),
    );
    duplicate[12..16].copy_from_slice(&(type_len + 12).to_le_bytes());
    duplicate[16..20].copy_from_slice(&(type_len + 12).to_le_bytes());
    assert!(!super::exec_mmap_proto_is_exact(&duplicate));
    for truncated in 0..bytes.len() {
        assert!(
            !super::exec_mmap_proto_is_exact(&bytes[..truncated]),
            "truncated at {truncated}"
        );
    }
}

/// BTF blob carrying one `copy_vma` with the requested arity's exact
/// shape: 5 legacy `(vmap, addr, len, pgoff, need_rmap_locks)`, 6 with
/// `keep_source`, 7 with `anon_pgoff` too. Type ids are stable: 1
/// STRUCT vm_area_struct, 2 PTR to it (the return), 3 PTR to 2
/// (`vmap`), 4 INT `long unsigned int`, 5 INT `_Bool`, 6 TYPEDEF
/// `bool`, 7 PTR to 6 (`need_rmap_locks`), 8 the FUNC_PROTO, 9 the
/// FUNC. Ids 1-7 occupy 23 words (92 bytes), so the proto starts at
/// header + 92 with the return at +8 and argument `i`'s type at
/// +16+8i.
fn copy_vma_btf_fixture(arity: u32, header_len: u32, string_gap: usize) -> Vec<u8> {
    let strings = b"\0vm_area_struct\0copy_vma\0long unsigned int\0bool\0_Bool\0";
    let args: &[u32] = match arity {
        5 => &[3, 4, 4, 4, 7],
        6 => &[3, 4, 4, 4, 7, 6],
        7 => &[3, 4, 4, 4, 4, 7, 6],
        _ => panic!("copy_vma fixture arity must be 5, 6 or 7"),
    };
    let words = [
        1,
        4 << 24,
        1, // STRUCT vm_area_struct
        0,
        2 << 24,
        1, // PTR to it (the return)
        0,
        2 << 24,
        2, // PTR to that (vmap)
        25,
        1 << 24,
        8,
        0x0000_0040, // INT long unsigned int
        48,
        1 << 24,
        1,
        0x0400_0008, // INT _Bool
        43,
        8 << 24,
        5, // TYPEDEF bool
        0,
        2 << 24,
        6, // PTR to bool (need_rmap_locks)
        0,
        (13 << 24) | arity,
        2, // FUNC_PROTO returning id 2
    ];
    let mut types: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    for arg in args {
        types.extend(0u32.to_le_bytes());
        types.extend(arg.to_le_bytes());
    }
    for word in [16u32, (12 << 24) | 1, 8] {
        types.extend(word.to_le_bytes());
    }
    let mut bytes = vec![0x9f, 0xeb, 1, 0];
    for word in [
        header_len,
        0,
        types.len() as u32,
        types.len() as u32 + string_gap as u32,
        strings.len() as u32,
    ] {
        bytes.extend(word.to_le_bytes());
    }
    bytes.resize(header_len as usize, 0xa5);
    bytes.extend(types);
    bytes.resize(bytes.len() + string_gap, 0x5a);
    bytes.extend(strings);
    bytes
}

fn resolve_copy_fixture(bytes: Vec<u8>) -> Result<super::CopyVmaTarget, String> {
    use super::super::host_btf;
    let cell = std::sync::OnceLock::new();
    let host = host_btf::cached(&cell, || Ok(bytes)).map_err(|error| error.to_string())?;
    super::resolve_copy_vma_target(host, host.btf()).map_err(|error| error.to_string())
}

#[test]
fn copy_hook_requires_the_exact_legacy_prototype() {
    for (header, gap) in [(24, 0), (32, 0), (24, 7), (32, 7)] {
        let bytes = copy_vma_btf_fixture(5, header, gap);
        assert_eq!(
            super::copy_vma_proto_kind(&bytes),
            Some(super::CopyVmaTarget::Legacy),
            "header {header} gap {gap}"
        );
    }
    let bytes = copy_vma_btf_fixture(5, 24, 0);
    // Proto at header + 92: return +8, argument types +16+8i.
    let proto = 24 + 92;
    let mut wrong_return = bytes.clone();
    wrong_return[proto + 8..proto + 12].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_return), None);
    let mut wrong_vmap = bytes.clone();
    wrong_vmap[proto + 16..proto + 20].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_vmap), None);
    let mut wrong_offset = bytes.clone();
    wrong_offset[proto + 24..proto + 28].copy_from_slice(&6u32.to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_offset), None);
    let mut wrong_locks = bytes.clone();
    wrong_locks[proto + 48..proto + 52].copy_from_slice(&6u32.to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_locks), None);
    let mut wrong_arity = bytes.clone();
    wrong_arity[proto + 4..proto + 8].copy_from_slice(&((13u32 << 24) | 4).to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_arity), None);
    let type_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let type_end = 24 + type_len as usize;
    let mut duplicate = bytes.clone();
    duplicate.splice(
        type_end..type_end,
        bytes[type_end - 12..type_end].iter().copied(),
    );
    duplicate[12..16].copy_from_slice(&(type_len + 12).to_le_bytes());
    duplicate[16..20].copy_from_slice(&(type_len + 12).to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&duplicate), None);
    for truncated in 0..bytes.len() {
        assert_eq!(
            super::copy_vma_proto_kind(&bytes[..truncated]),
            None,
            "truncated at {truncated}"
        );
    }
}

#[test]
fn copy_hook_requires_the_exact_extended_prototype() {
    for arity in [6, 7] {
        for (header, gap) in [(24, 0), (32, 0), (24, 7), (32, 7)] {
            let bytes = copy_vma_btf_fixture(arity, header, gap);
            assert_eq!(
                super::copy_vma_proto_kind(&bytes),
                Some(super::CopyVmaTarget::FuncRet),
                "arity {arity} header {header} gap {gap}"
            );
        }
    }
    // The 6-argument shape with a non-bool keep_source is neither shape.
    let six = copy_vma_btf_fixture(6, 24, 0);
    let proto = 24 + 92;
    let mut wrong_keep = six.clone();
    wrong_keep[proto + 56..proto + 60].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_keep), None);
    // The 7-argument shape with a non-offset anon_pgoff is neither shape.
    let seven = copy_vma_btf_fixture(7, 24, 0);
    let mut wrong_anon = seven.clone();
    wrong_anon[proto + 48..proto + 52].copy_from_slice(&6u32.to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_anon), None);
    // A void return is neither shape.
    let mut wrong_return = seven.clone();
    wrong_return[proto + 8..proto + 12].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_return), None);
    // An 8-argument spelling is neither shape.
    let mut wrong_arity = seven.clone();
    wrong_arity[proto + 4..proto + 8].copy_from_slice(&((13u32 << 24) | 8).to_le_bytes());
    assert_eq!(super::copy_vma_proto_kind(&wrong_arity), None);
    for truncated in 0..six.len() {
        assert_eq!(
            super::copy_vma_proto_kind(&six[..truncated]),
            None,
            "six truncated at {truncated}"
        );
    }
    for truncated in 0..seven.len() {
        assert_eq!(
            super::copy_vma_proto_kind(&seven[..truncated]),
            None,
            "seven truncated at {truncated}"
        );
    }
}

#[test]
fn copy_resolver_selects_legacy_on_five_arguments() {
    let bytes = copy_vma_btf_fixture(5, 24, 0);
    assert_eq!(
        resolve_copy_fixture(bytes).unwrap(),
        super::CopyVmaTarget::Legacy
    );
}

#[test]
fn copy_resolver_selects_ret_on_six_or_seven_arguments() {
    for arity in [6, 7] {
        let bytes = copy_vma_btf_fixture(arity, 24, 0);
        assert_eq!(
            resolve_copy_fixture(bytes).unwrap(),
            super::CopyVmaTarget::FuncRet,
            "arity {arity}"
        );
    }
}

#[test]
fn copy_resolver_refuses_without_either_shape() {
    let bytes = exec_hook_btf_fixture(false, false, 24, 0);
    assert_eq!(
        resolve_copy_fixture(bytes).unwrap_err(),
        "no exact copy_vma hook: copy_vma must be struct vm_area_struct *(vmap, addr, len, pgoff[, anon_pgoff], need_rmap_locks[, keep_source])"
    );
}

#[test]
fn copy_resolver_rejects_foreign_parse() {
    use super::super::host_btf;
    let bytes = copy_vma_btf_fixture(5, 24, 0);
    let foreign = aya::Btf::parse(&bytes, aya::Endianness::default()).unwrap();
    let cell = std::sync::OnceLock::new();
    let host = host_btf::cached(&cell, || Ok(bytes)).unwrap();
    assert_eq!(
        super::resolve_copy_vma_target(host, &foreign)
            .unwrap_err()
            .to_string(),
        "instance hook BTF differs from cached host BTF"
    );
}

#[test]
fn disable_hooks_toggle_reads_only_exact_one() {
    use std::ffi::OsStr;
    assert!(hooks_disabled_by_env_value(Some(OsStr::new("1"))));
    for other in [
        None,
        Some(OsStr::new("")),
        Some(OsStr::new("0")),
        Some(OsStr::new("true")),
        Some(OsStr::new(" 1")),
        Some(OsStr::new("1 ")),
    ] {
        assert!(
            !hooks_disabled_by_env_value(other),
            "{other:?} must not disable the hooks"
        );
    }
}

#[test]
fn marker_control_detailed_zero_readback_accepts() {
    // H8-D: a Detailed session starts only over a zeroed
    // control row; the freeze then seals it before any link.
    let control = p11scope_ebpf_common::JournalAdmissionControl {
        spent: 0,
        failed: 0,
    };
    super::marker_control_verdict(true, super::StaticRoots::Detailed, true, Some(control))
        .expect("zero readback accepts");
}

#[test]
fn marker_control_detailed_spent_readback_refuses() {
    // H8-D: a spent permit before links means the control
    // moved early; the session refuses instead of starting.
    let control = p11scope_ebpf_common::JournalAdmissionControl {
        spent: 1,
        failed: 0,
    };
    assert!(
        super::marker_control_verdict(true, super::StaticRoots::Detailed, true, Some(control))
            .is_err()
    );
}

#[test]
fn marker_control_detailed_latched_readback_refuses() {
    // H8-D: a tripped latch before links refuses the session.
    let control = p11scope_ebpf_common::JournalAdmissionControl {
        spent: 0,
        failed: 1,
    };
    assert!(
        super::marker_control_verdict(true, super::StaticRoots::Detailed, true, Some(control))
            .is_err()
    );
}

#[test]
fn marker_control_detailed_absent_map_refuses() {
    // H8-D: a Detailed object without the map is a stale
    // build; the session refuses instead of running blind.
    assert!(
        super::marker_control_verdict(false, super::StaticRoots::Detailed, true, None).is_err()
    );
}

#[test]
fn marker_control_counter_present_refuses() {
    // H8-D: counter bank objects must not carry the marker
    // map; a session over one refuses.
    assert!(
        super::marker_control_verdict(true, super::StaticRoots::CounterBanks, false, None).is_err()
    );
}

#[test]
fn marker_control_counter_absent_accepts() {
    // H8-D: the healthy counter twin of the refusal above.
    super::marker_control_verdict(false, super::StaticRoots::CounterBanks, false, None)
        .expect("counter banks without the map accept");
}

#[test]
fn marker_control_release_off_absent_accepts() {
    super::marker_control_verdict(false, super::StaticRoots::Detailed, false, None)
        .expect("a release compiled without birth markers accepts their absence");
}

#[test]
fn marker_control_release_off_stale_present_refuses() {
    let control = p11scope_ebpf_common::JournalAdmissionControl::default();
    assert!(
        super::marker_control_verdict(true, super::StaticRoots::Detailed, false, Some(control))
            .is_err(),
        "an old marker-enabled object must not satisfy the marker-off release policy"
    );
}

#[test]
fn marker_control_enabled_missing_readback_refuses() {
    assert!(super::marker_control_verdict(true, super::StaticRoots::Detailed, true, None).is_err());
}

#[test]
fn marker_control_counter_forbids_map_when_detailed_enabled() {
    assert!(
        super::marker_control_verdict(true, super::StaticRoots::CounterBanks, true, None).is_err()
    );
    super::marker_control_verdict(false, super::StaticRoots::CounterBanks, true, None)
        .expect("the Detailed selection cannot require a counter marker map");
}

#[test]
fn lto_config_predicate_matches_only_enabled_selections() {
    for enabled in [
        "CONFIG_LTO_CLANG=y\n",
        "CONFIG_LTO_CLANG_THIN=y\n",
        "CONFIG_LTO_CLANG_FULL=y\n",
        "  CONFIG_LTO_CLANG_THIN=y  \n",
        "CONFIG_PREEMPTION=y\nCONFIG_LTO_CLANG_FULL=y\nCONFIG_LTO_NONE is not set\n",
    ] {
        assert!(lto_enabled_in_config(enabled), "{enabled:?} must read LTO");
    }
    for disabled in [
        "CONFIG_LTO_NONE=y\n",
        "# CONFIG_LTO_CLANG is not set\n",
        "# CONFIG_LTO_CLANG_THIN is not set\n",
        "CONFIG_ARCH_SUPPORTS_LTO_CLANG=y\nCONFIG_ARCH_SUPPORTS_LTO_CLANG_THIN=y\nCONFIG_LTO_NONE=y\n",
        "# Linux/x86 7.0.0-34-generic Kernel Configuration\nCONFIG_PREEMPTION=y\n",
        "",
    ] {
        assert!(
            !lto_enabled_in_config(disabled),
            "{disabled:?} must read non-LTO"
        );
    }
}

fn gzip_bytes(text: &str) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text.as_bytes()).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn lto_proc_config_gz_off_allows_hooks() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    std::fs::write(&gz, gzip_bytes("CONFIG_LTO_NONE=y\n")).unwrap();
    assert_eq!(
        super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        ),
        None,
    );
}

#[test]
fn lto_proc_config_gz_on_refuses_hooks() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    std::fs::write(&gz, gzip_bytes("CONFIG_LTO_CLANG_THIN=y\n")).unwrap();
    let refusal = super::lto_refusal_for_release(
        "9.9.9-test",
        &boot,
        &gz,
        &modules,
        &kernel_release,
        &utsrelease,
    )
    .expect("LTO gzip config must refuse");
    assert!(refusal.contains("LTO kernel"), "{refusal}");
    assert!(refusal.contains("CONFIG_LTO_*"), "{refusal}");
}

#[test]
fn lto_proc_config_gz_decides_before_boot() {
    // N4: the running kernel's own config wins over the distro
    // file: inside a container a mismatched `/boot` file must not
    // decide. Both directions disagree, so order alone explains
    // the verdict.
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    std::fs::write(&boot, "CONFIG_LTO_CLANG_THIN=y\n").unwrap();
    std::fs::write(&gz, gzip_bytes("CONFIG_LTO_NONE=y\n")).unwrap();
    assert_eq!(
        super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        ),
        None,
        "the kernel's own LTO-off gz must overrule a mismatched LTO /boot file",
    );
    std::fs::write(&boot, "CONFIG_LTO_NONE=y\n").unwrap();
    std::fs::write(&gz, gzip_bytes("CONFIG_LTO_CLANG_FULL=y\n")).unwrap();
    let refusal = super::lto_refusal_for_release(
        "9.9.9-test",
        &boot,
        &gz,
        &modules,
        &kernel_release,
        &utsrelease,
    )
    .expect("the kernel's own LTO gz must overrule a mismatched LTO-off /boot file");
    assert!(refusal.contains("LTO kernel"), "{refusal}");
    assert!(
        refusal.contains(gz.display().to_string().as_str()),
        "the gz source must name its own path: {refusal}"
    );
}

#[test]
fn lto_missing_all_sources_refuses_unverifiable() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    let refusal = super::lto_refusal_for_release(
        "9.9.9-test",
        &boot,
        &gz,
        &modules,
        &kernel_release,
        &utsrelease,
    )
    .expect("missing sources must refuse, never assume LTO-off");
    assert!(refusal.contains("unverifiable"), "{refusal}");
    assert!(refusal.contains("9.9.9-test"), "{refusal}");
}

#[test]
fn lto_modules_config_mismatched_release_refuses() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    std::fs::write(&kernel_release, "8.8.8-other\n").unwrap();
    for contents in ["CONFIG_LTO_NONE=y\n", "CONFIG_LTO_CLANG_THIN=y\n"] {
        std::fs::write(&modules, contents).unwrap();
        let refusal = super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        )
        .expect("mismatched build must refuse");
        assert!(
            refusal.contains("unverifiable"),
            "untrusted {contents:?} must not decide: {refusal}",
        );
    }
}

#[test]
fn lto_modules_config_matching_release_decides() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    std::fs::write(&kernel_release, "9.9.9-test\n").unwrap();
    std::fs::write(&modules, "CONFIG_LTO_NONE=y\n").unwrap();
    assert_eq!(
        super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        ),
        None,
    );
    std::fs::write(&modules, "CONFIG_LTO_CLANG_FULL=y\n").unwrap();
    let refusal = super::lto_refusal_for_release(
        "9.9.9-test",
        &boot,
        &gz,
        &modules,
        &kernel_release,
        &utsrelease,
    )
    .expect("matching LTO modules config must refuse");
    assert!(refusal.contains("LTO kernel"), "{refusal}");
}

#[test]
fn lto_boot_config_decides_without_proc_config_gz() {
    // The distro file is the second source now: it decides when the
    // kernel's own gz is absent, and when the gz is corrupt.
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    std::fs::write(&boot, "CONFIG_LTO_NONE=y\n").unwrap();
    assert_eq!(
        super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        ),
        None,
    );
    std::fs::write(&boot, "CONFIG_LTO_CLANG_THIN=y\n").unwrap();
    let refusal = super::lto_refusal_for_release(
        "9.9.9-test",
        &boot,
        &gz,
        &modules,
        &kernel_release,
        &utsrelease,
    )
    .expect("LTO boot config must refuse");
    assert!(refusal.contains("LTO kernel"), "{refusal}");
    std::fs::write(&gz, b"not a gzip stream".as_slice()).unwrap();
    std::fs::write(&boot, "CONFIG_LTO_NONE=y\n").unwrap();
    assert_eq!(
        super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        ),
        None,
        "a corrupt gz must fall through to the boot verdict",
    );
}

#[test]
fn lto_corrupt_proc_config_gz_falls_through() {
    let directory = tempfile::tempdir().unwrap();
    let boot = directory.path().join("config-9.9.9-test");
    let gz = directory.path().join("config.gz");
    let modules = directory.path().join("dotconfig");
    let kernel_release = directory.path().join("kernel.release");
    let utsrelease = directory.path().join("utsrelease.h");
    let valid = gzip_bytes("CONFIG_LTO_NONE=y\n");
    let truncated = valid[..valid.len() / 2].to_vec();
    assert!(
        truncated.len() >= 2,
        "truncated fixture must keep gzip magic"
    );
    let oversize = gzip_bytes(&"A".repeat(8 * 1024 * 1024 + 1));
    let corrupt: [(&str, Vec<u8>); 3] = [
        ("bad magic", b"not a gzip stream".to_vec()),
        ("truncated stream", truncated),
        ("oversize output", oversize),
    ];
    let gz_name = gz.display().to_string();
    for (name, payload) in &corrupt {
        std::fs::write(&gz, payload).unwrap();
        let refusal = super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        )
        .unwrap_or_else(|| panic!("corrupt gz ({name}) must refuse, never assume LTO-off"));
        assert!(
            refusal.contains("unverifiable"),
            "corrupt gz ({name}) must be unverifiable: {refusal}"
        );
        assert!(
            refusal.contains(gz_name.as_str()),
            "corrupt gz ({name}) must name the gz path: {refusal}"
        );
    }
    std::fs::write(&kernel_release, "9.9.9-test\n").unwrap();
    for (name, payload) in &corrupt {
        std::fs::write(&gz, payload).unwrap();
        std::fs::write(&modules, "CONFIG_LTO_NONE=y\n").unwrap();
        assert_eq!(
            super::lto_refusal_for_release(
                "9.9.9-test",
                &boot,
                &gz,
                &modules,
                &kernel_release,
                &utsrelease,
            ),
            None,
            "corrupt gz ({name}) must fall through to proven LTO-off modules allow",
        );
        std::fs::write(&modules, "CONFIG_LTO_CLANG_THIN=y\n").unwrap();
        let refusal = super::lto_refusal_for_release(
            "9.9.9-test",
            &boot,
            &gz,
            &modules,
            &kernel_release,
            &utsrelease,
        )
        .unwrap_or_else(|| {
            panic!("corrupt gz ({name}) must fall through to proven LTO modules refusal")
        });
        assert!(
            refusal.contains("LTO kernel"),
            "corrupt gz ({name}) must surface the modules LTO verdict: {refusal}"
        );
    }
}

/// The container layout behind the 0.7.2 Firefox refusal: the image
/// carries no `/boot`, `/proc/config.gz` is absent (Ubuntu), and the
/// host's distro config is reachable only through the init task's root.
fn container_layout(
    host_boot: Option<&str>,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let directory = tempfile::tempdir().unwrap();
    let own = directory.path().join("own");
    let init = directory.path().join("init");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::create_dir_all(init.join("boot")).unwrap();
    if let Some(config) = host_boot {
        std::fs::write(init.join("boot/config-9.9.9-test"), config).unwrap();
    }
    let gz = directory.path().join("config.gz");
    (directory, own, init, gz)
}

#[test]
fn lto_container_reads_host_boot_through_init_root() {
    let (_directory, own, init, gz) = container_layout(Some("CONFIG_LTO_NONE=y\n"));
    let roots = super::lto_config_roots("9.9.9-test", &own, &init);
    assert_eq!(
        roots,
        vec![
            super::LtoConfigRoot::under(&own, "9.9.9-test"),
            super::LtoConfigRoot::under(&init, "9.9.9-test"),
        ],
        "a distinct init root must be consulted after the own root",
    );
    assert_eq!(
        super::lto_refusal_for_roots("9.9.9-test", &gz, &roots),
        None,
        "the host's LTO-off /boot config through the init root must allow the hooks",
    );
}

#[test]
fn lto_container_host_lto_config_refuses_through_init_root() {
    let (_directory, own, init, gz) = container_layout(Some("CONFIG_LTO_CLANG_THIN=y\n"));
    let roots = super::lto_config_roots("9.9.9-test", &own, &init);
    let refusal = super::lto_refusal_for_roots("9.9.9-test", &gz, &roots)
        .expect("an LTO host config must refuse");
    assert_eq!(
        refusal,
        format!(
            "instance continuity hooks refused: LTO kernel ({} enables CONFIG_LTO_*; inlined hook-target copies escape fentry)",
            init.join("boot/config-9.9.9-test").display()
        ),
    );
}

#[test]
fn lto_container_without_any_config_stays_unverifiable() {
    let (_directory, own, init, gz) = container_layout(None);
    let roots = super::lto_config_roots("9.9.9-test", &own, &init);
    let refusal = super::lto_refusal_for_roots("9.9.9-test", &gz, &roots)
        .expect("no readable config anywhere must refuse, never assume LTO-off");
    assert!(
        refusal.starts_with(super::LTO_UNVERIFIABLE_PREFIX),
        "{refusal}"
    );
    for path in [
        own.join("boot/config-9.9.9-test"),
        init.join("boot/config-9.9.9-test"),
    ] {
        assert!(
            refusal.contains(path.display().to_string().as_str()),
            "every attempted root must be named: {refusal}"
        );
    }
}
