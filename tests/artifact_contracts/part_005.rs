fn canary_literals(source: &str) -> std::collections::BTreeSet<String> {
    source
        .split('"')
        .filter(|value| value.starts_with("CANARY_"))
        .map(str::to_owned)
        .collect()
}

/// Whether the self-test output proves one sentinel family was
/// exercised: the `scanner sentinel OK: {family}` line must match
/// whole, since `INTERFACE` prefixes `INTERFACEALIAS` and a
/// substring check would credit the former for the latter's line.
fn scanner_sentinel_line_present(output: &str, family: &str) -> bool {
    let want = format!("scanner sentinel OK: {family}");
    output.lines().any(|line| line == want)
}

/// Pids of live processes whose argv contains `marker`.
fn live_with_marker(marker: &str) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").expect("/proc is readable").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let zombie = state
            .rsplit_once(") ")
            .is_some_and(|(_, tail)| tail.starts_with('Z') || tail.starts_with('X'));
        if !zombie && String::from_utf8_lossy(&cmdline).contains(marker) {
            found.push(pid);
        }
    }
    found
}

#[test]
fn group_runner_ends_and_reports_leaked_members_and_expired_runs() {
    // A runner that exits 0 but leaves a live child in its group fails, and
    // the child is ended. The child stops itself and ignores SIGHUP (as a
    // nohup'd tree does), so the kernel's orphaned-group SIGHUP+SIGCONT
    // only resumes it and it survives the leader.
    let marker = format!("p11scope-group-runner-{}", std::process::id());
    let leak = format!(
        "sh -c 'trap \"\" HUP; kill -STOP \"$$\"; sleep 30; : {marker}' \
         </dev/null >/dev/null 2>&1 & c=$!; i=0; \
         until grep -q '^State:[[:space:]]*T' /proc/$c/status 2>/dev/null; do \
         i=$((i + 1)); [ \"$i\" -lt 1000 ] || exit 9; sleep 0.01; done"
    );
    let panic = std::panic::catch_unwind(|| run_group("sh", &["-c", &leak]))
        .expect_err("a leaked member must fail the run");
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("left live process-group members"),
        "{message}"
    );
    let settled = std::time::Instant::now() + slack_duration(2);
    while !live_with_marker(&marker).is_empty() && std::time::Instant::now() < settled {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(live_with_marker(&marker), Vec::<u32>::new());

    // An expired deadline fails the run and ends the whole group.
    let hang = format!("sh -c 'sleep 30; : {marker}' & sleep 31; : {marker}");
    let panic = std::panic::catch_unwind(|| {
        run_group_within("sh", &["-c", &hang], std::time::Duration::from_secs(1))
    })
    .expect_err("an expired runner must fail");
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .unwrap_or_default();
    assert!(message.contains("exceeded its 1s deadline"), "{message}");
    let settled = std::time::Instant::now() + slack_duration(2);
    while !live_with_marker(&marker).is_empty() && std::time::Instant::now() < settled {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(live_with_marker(&marker), Vec::<u32>::new());
}

fn run_ok(program: &str, args: &[&str]) -> String {
    let output = run_group(program, args);
    assert!(
        output.status.success(),
        "{program} {args:?} exited {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("command stdout is UTF-8")
}

fn embedded_map_definitions() -> BTreeMap<String, [u32; 7]> {
    let directory = tempfile::tempdir().expect("temporary map-inspection directory");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let output = run_ok(
        "python3",
        &[
            "-I",
            "scripts/check-bpf-map-defs.py",
            "--json",
            object.to_str().unwrap(),
        ],
    );
    let inventory: serde_json::Value =
        serde_json::from_str(&output).expect("actual map inventory JSON");
    inventory["maps"]
        .as_object()
        .expect("map definitions object")
        .iter()
        .map(|(name, fields)| {
            let definition = [
                "type",
                "key_size",
                "value_size",
                "max_entries",
                "flags",
                "id",
                "pinning",
            ]
            .map(|field| {
                fields[field]
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or_else(|| panic!("invalid map field {name}.{field}"))
            });
            (name.clone(), definition)
        })
        .collect()
}

fn embedded_symbols() -> String {
    let directory = tempfile::tempdir().expect("temporary symbol-inspection directory");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let output = Command::new("llvm-readelf")
        .args(["-sW", object.to_str().unwrap()])
        .output()
        .expect("run llvm-readelf");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 symbol table")
}

#[test]
fn official_build_is_safe_only() {
    let release = read("scripts/build-release.sh");
    assert!(release.contains("OFFICIAL_TARGET=\"$WORK/release-official\""));
    let official = between(
        &release,
        "=== p11scope: isolated safe-only official static build ===",
        "=== p11scope-discover: dynamic glibc + dynamic musl builds ===",
    );
    // The rustup shim dispatches on argv[0], so its resolved non-symlink path
    // is not invocable as cargo and a `+toolchain` selector cannot survive
    // path pinning. The official build runs the recorded toolchain binaries
    // directly, offline.
    let command = [
        "CARGO_TARGET_DIR=\"$OFFICIAL_TARGET\" \\",
        "CARGO_ENCODED_RUSTFLAGS=\"-C${RELEASE_FLAG_SEPARATOR}target-feature=+crt-static${RELEASE_FLAG_SEPARATOR}--remap-path-prefix=$RELEASE_SOURCE_ROOT=/p11scope${RELEASE_FLAG_SEPARATOR}--remap-path-prefix=$HOME/.cargo=/cargo${RELEASE_FLAG_SEPARATOR}--remap-path-prefix=$HOME/.rustup=/rustup\" \\",
        "RUSTC=\"$T4_TOOLCHAIN_RUSTC\" \\",
        "P11SCOPE_PREPARED_BPF_CARGO=\"$t4_nightly_cargo\" \\",
        "P11SCOPE_PREPARED_BPF_RUSTC=\"$t4_nightly_rustc\" \\",
        "    \"$T4_TOOLCHAIN_CARGO\" build --locked --offline --release \"$@\" \\",
        "        --target x86_64-unknown-linux-musl --bin p11scope",
    ]
    .join("\n");
    assert!(official.contains(&command));
    // FULL (default features) is the official capture mode; P0 is an explicit
    // selection, and an unknown mode refuses before the build.
    let modes = [
        "case ${RELEASE_CAPTURE_MODE-full} in",
        "    full) set -- ;;",
        "    p0) set -- --no-default-features --features stub-object-attributes ;;",
        "    *) echo \"invalid release capture mode: ${RELEASE_CAPTURE_MODE-}\" >&2; exit 1 ;;",
        "esac",
    ]
    .join("\n");
    assert!(
        official.contains(&modes),
        "official build capture-mode selection"
    );
    // The official bytes carry no build-host paths: the remap roots are the
    // resolved checkout and the refused-then-default Cargo and rustup homes.
    for definition in [
        "RELEASE_FLAG_SEPARATOR=$(printf '\\037')",
        "RELEASE_SOURCE_ROOT=$(pwd -P)",
    ] {
        assert!(
            official.contains(definition),
            "official build misses {definition}"
        );
    }
    assert!(
        !official
            .lines()
            .any(|line| line.trim_start().starts_with("RUSTFLAGS=")),
        "official build must pass its flags encoded, never as space-separated RUSTFLAGS"
    );
    assert!(
        !official.contains("cargo +"),
        "official build resolves cargo through the argv[0]-dispatching shim"
    );
    // The checker legs select the frozen inventory from the build's own
    // capture mode: full (default features) is wide, p0 (no default
    // features) is 512. The diagnostic object comes from the canary
    // feature build, which keeps default features, so it is always wide.
    for marker in [
        "    full) OFFICIAL_VARIANT=wide; JOURNAL_VARIANT=journal-wide ;;",
        "    p0) OFFICIAL_VARIANT=default; JOURNAL_VARIANT=journal ;;",
        "--policy-inventory --safe-variant \"$OFFICIAL_VARIANT\" --unsafe-variant wide-diagnostic \"$OFFICIAL_BPF\" \"$DIAGNOSTIC_BPF\"",
        "--inventory \"$JOURNAL_VARIANT\" \"$1\"",
        "--unsafe-unvalidated-metadata requires a build with",
    ] {
        assert!(official.contains(marker), "official build misses {marker}");
    }
}
