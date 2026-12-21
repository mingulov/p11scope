
#[test]
fn lto_own_root_decides_before_init_root() {
    let (_directory, own, init, gz) = container_layout(Some("CONFIG_LTO_CLANG_FULL=y\n"));
    std::fs::create_dir_all(own.join("boot")).unwrap();
    std::fs::write(own.join("boot/config-9.9.9-test"), "CONFIG_LTO_NONE=y\n").unwrap();
    let roots = super::lto_config_roots("9.9.9-test", &own, &init);
    assert_eq!(
        super::lto_refusal_for_roots("9.9.9-test", &gz, &roots),
        None
    );
    // The kernel's own gz still decides before any root.
    std::fs::write(&gz, gzip_bytes("CONFIG_LTO_CLANG_THIN=y\n")).unwrap();
    let refusal = super::lto_refusal_for_roots("9.9.9-test", &gz, &roots)
        .expect("the running kernel's own gz decides first");
    assert!(
        refusal.contains(gz.display().to_string().as_str()),
        "{refusal}"
    );
}

#[test]
fn lto_init_root_modules_config_needs_release_proof() {
    let (_directory, own, init, gz) = container_layout(None);
    let build = init.join("lib/modules/9.9.9-test/build");
    std::fs::create_dir_all(build.join("include/config")).unwrap();
    std::fs::write(build.join(".config"), "CONFIG_LTO_NONE=y\n").unwrap();
    let roots = super::lto_config_roots("9.9.9-test", &own, &init);
    let refusal = super::lto_refusal_for_roots("9.9.9-test", &gz, &roots)
        .expect("an unproven build tree must not decide");
    assert!(
        refusal.starts_with(super::LTO_UNVERIFIABLE_PREFIX),
        "{refusal}"
    );
    std::fs::write(build.join("include/config/kernel.release"), "9.9.9-test\n").unwrap();
    assert_eq!(
        super::lto_refusal_for_roots("9.9.9-test", &gz, &roots),
        None
    );
}

/// The typed cause the attested key-operations start decides from:
/// exact equality on the typed verdict for each container layout.
#[test]
fn lto_verdict_causes_are_typed_per_layout() {
    for (host_boot, expected) in [
        (Some("CONFIG_LTO_NONE=y\n"), None),
        (
            Some("CONFIG_LTO_CLANG_THIN=y\n"),
            Some(super::InstanceHooksCause::LtoKernel),
        ),
        (
            None,
            Some(super::InstanceHooksCause::KernelConfigUnreadable),
        ),
    ] {
        let (_directory, own, init, gz) = container_layout(host_boot);
        let roots = super::lto_config_roots("9.9.9-test", &own, &init);
        let verdict = super::lto_verdict_for_roots("9.9.9-test", &gz, &roots);
        assert_eq!(
            verdict.as_ref().map(|refusal| refusal.cause),
            expected,
            "{host_boot:?}"
        );
        assert_eq!(
            verdict.map(|refusal| refusal.reason),
            super::lto_refusal_for_roots("9.9.9-test", &gz, &roots),
            "the text verdict is the typed verdict's detail"
        );
    }
}

/// One killing case per preparation gate: each gate refuses with its
/// own typed cause, earlier gates win, and the LTO preflight runs only
/// when every earlier gate passed.
#[test]
fn preparation_refusal_names_each_gate_cause() {
    use super::InstanceHooksCause as Cause;
    let lto = |cause| {
        move || {
            Some(super::LtoRefusal {
                cause,
                reason: "lto detail".to_string(),
            })
        }
    };
    let cause_of =
        |refusal: Option<super::HookPreparationRefusal>| refusal.map(|refusal| refusal.cause);
    let never = || -> Option<super::LtoRefusal> { panic!("LTO must not run past a refusal") };
    assert_eq!(
        cause_of(super::preparation_refusal(
            true,
            true,
            Some("q".into()),
            never
        )),
        Some(Cause::DisabledByEnv)
    );
    assert_eq!(
        cause_of(super::preparation_refusal(
            false,
            false,
            Some("q".into()),
            never
        )),
        Some(Cause::AggregateOnly)
    );
    assert_eq!(
        cause_of(super::preparation_refusal(
            false,
            true,
            Some("q".into()),
            never
        )),
        Some(Cause::ImageQueryUnavailable)
    );
    for cause in [
        Cause::KernelConfigUnreadable,
        Cause::LtoKernel,
        Cause::ReleaseUnreadable,
    ] {
        let refusal = super::preparation_refusal(false, true, None, lto(cause))
            .expect("an LTO refusal refuses");
        assert_eq!(refusal.cause, cause);
        assert_eq!(
            refusal.reason,
            "instance continuity hooks unavailable: lto detail"
        );
    }
    assert!(
        super::preparation_refusal(false, true, None, || None).is_none(),
        "every gate passing lets the hooks load"
    );
}

#[test]
fn lto_config_roots_never_skip_the_init_root() {
    // A private mount namespace shares the root inode with the init
    // task yet can hide `/boot` (the attach-after-start privileged cell
    // masks exactly that), so an equal root directory is still consulted.
    let directory = tempfile::tempdir().unwrap();
    let own = directory.path().to_path_buf();
    assert_eq!(
        super::lto_config_roots("9.9.9-test", &own, &own),
        vec![
            super::LtoConfigRoot::under(&own, "9.9.9-test"),
            super::LtoConfigRoot::under(&own, "9.9.9-test"),
        ],
    );
    // An unreadable init root is still attempted (and named on failure).
    let missing = directory.path().join("missing");
    assert_eq!(
        super::lto_config_roots("9.9.9-test", &own, &missing),
        vec![
            super::LtoConfigRoot::under(&own, "9.9.9-test"),
            super::LtoConfigRoot::under(&missing, "9.9.9-test"),
        ],
    );
}

#[test]
fn pre_68_overlay_maps_select_through_the_calibration_key() {
    use p11scope_ebpf_common::InstanceFileKey;
    use p11scope_manifest::maps::{Device, ObjectKey};

    // A 6.6 guest maps snapshot for a provider on the virtme /tmp
    // overlay: maps shows the backing (upper tmpfs) device 0x19 = 25,
    // while the mountinfo-derived raw key carries the overlay
    // superblock 0:48. Both name inode 802 (`xino=off`).
    let snapshot = b"771234560000-771234561000 r--p 00000000 00:19 802 /tmp/provider.so\n\
            771234561000-771234571000 r-xp 00001000 00:19 802 /tmp/provider.so\n\
            00400000-00401000 r-xp 00000000 08:01 111 /usr/bin/driver\n";
    let entries = p11scope_manifest::maps::parse_maps(snapshot).expect("fixture parses");
    assert_eq!(entries.len(), 3);
    let raw = ObjectKey {
        device: Device {
            major: 0,
            minor: 48,
        },
        inode: 802,
    };
    // The raw key alone selects nothing on pre-6.8 overlay maps.
    assert!(
        crate::discovery::instances::ranges_for(
            &entries,
            raw.device.major,
            raw.device.minor,
            raw.inode
        )
        .is_empty()
    );
    // The watch keeps the raw key (6.8+ kernels show it) and adds the
    // calibration kernel key (pre-6.8 kernels show it).
    let keys = super::maps_keys_for_watch(vec![raw], InstanceFileKey { dev: 25, ino: 802 });
    assert!(keys.contains(&raw));
    let selected: Vec<_> = keys
        .iter()
        .flat_map(|key| {
            crate::discovery::instances::ranges_for(
                &entries,
                key.device.major,
                key.device.minor,
                key.inode,
            )
        })
        .collect();
    assert_eq!(selected.len(), 2);
}

#[test]
fn calibration_key_uses_kernel_kdev_t_decoding() {
    use p11scope_ebpf_common::InstanceFileKey;
    use p11scope_manifest::maps::{Device, ObjectKey};

    // An ext4 provider on 8:1: the hook reports the raw `s_dev`
    // (8 << 20) | 1, and maps shows 08:01. Userspace `st_dev`
    // decoding (`libc::major`/`libc::minor`) would misread this as
    // major 0; kernel MAJOR/MINOR must be used, so the calibration
    // key dedupes against the identical raw key.
    let raw = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 99,
    };
    assert_eq!(
        super::maps_keys_for_watch(
            vec![raw],
            InstanceFileKey {
                dev: (8 << 20) | 1,
                ino: 99
            }
        ),
        vec![raw]
    );
    // An unnamed device with a minor above 255 decodes to (0, 300),
    // never the userspace-st_dev reading (1, 44).
    assert_eq!(
        super::maps_keys_for_watch(Vec::new(), InstanceFileKey { dev: 300, ino: 7 }),
        vec![ObjectKey {
            device: Device {
                major: 0,
                minor: 300
            },
            inode: 7
        }]
    );
    // A major above 255 (NVMe-style 259:7) needs the 12-bit major
    // field; userspace `st_dev` decoding would read this as (0, 66311).
    assert_eq!(
        super::maps_keys_for_watch(
            Vec::new(),
            InstanceFileKey {
                dev: (259 << 20) | 7,
                ino: 5
            }
        ),
        vec![ObjectKey {
            device: Device {
                major: 259,
                minor: 7
            },
            inode: 5
        }]
    );
}

#[test]
fn watched_file_constructor_keeps_raw_and_calibration_keys() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use p11scope_ebpf_common::InstanceFileKey;
    use p11scope_manifest::maps::{Device, ObjectKey};
    use std::os::unix::fs::MetadataExt as _;

    // `watch()` builds every `WatchedFile` through `for_watch` (the
    // only production construction site), so this pins the
    // key-joining rule where the helper tests cannot: a later edit
    // that drops the calibration key from the constructor fails
    // here on every kernel, while on 6.8+ hosts even the live
    // cells would stay green without it.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("provider");
    std::fs::write(&path, b"provider bytes").unwrap();
    let pins = real_scan_pin(&path, None, 1, "constructor-digest");
    let object = pins.pinned().next().unwrap().id;
    let raw = pins.raw_keys_for(object);
    assert!(!raw.is_empty());
    let metadata = std::fs::metadata(&path).unwrap();
    // The probed 6.6 backing pair (52, 11): no raw key of this
    // pinned temp file may already name it, or the added-key
    // assertion below would pass vacuously.
    let added = ObjectKey {
        device: Device {
            major: 0,
            minor: 52,
        },
        inode: 11,
    };
    assert!(
        !raw.contains(&added),
        "test environment collides with the (52, 11) probe vector: {raw:?}"
    );
    let watched = super::WatchedFile::for_watch(
        3,
        raw.clone(),
        InstanceFileKey { dev: 52, ino: 11 },
        crate::discovery::instances::MappedFileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        },
        pins.retain_inventory_target(object).unwrap(),
    );
    assert_eq!(watched.file_slot, 3);
    for key in &raw {
        assert!(watched.maps_keys.contains(key), "raw key lost: {key:?}");
    }
    assert!(watched.maps_keys.contains(&added));
    assert_eq!(watched.identity.dev, metadata.dev());
    assert_eq!(watched.identity.ino, metadata.ino());
}
