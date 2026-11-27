//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
#[allow(dead_code)]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::sync::Mutex;
use support::DieWithParent as _;

#[path = "support/transport_boundaries.rs"]
mod transport_boundaries;

/// Write an executable stub that a test will later exec: stage the bytes to
/// a never-executed sibling, then copy them into place through a waited-for
/// `cp` child, never in-process. An in-process write holds the destination
/// open for writing, and a concurrent fork from another test thread inherits
/// that fd — if the fork-child has not exec'd yet when the test execs the
/// stub, the exec fails with ETXTBSY. The staging file is never executed and
/// carries no mode bit; the waited `cp` owns the stub's write fd privately,
/// so no in-process fork can inherit it, and the wait proves the fd is closed
/// before any exec of the stub. `chmod` stays in-process: it opens no fd.
fn write_executable_stub_via_waited_child(path: &std::path::Path, content: &[u8], mode: u32) {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".src");
    let staging = std::path::PathBuf::from(staging);
    fs::write(&staging, content).expect("write executable-stub staging file");
    let status = Command::new("cp")
        .arg(&staging)
        .arg(path)
        .status()
        .expect("copy executable stub through a waited child");
    assert!(
        status.success(),
        "cp {} {}: {status}",
        staging.display(),
        path.display()
    );
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("make stub executable");
    fs::remove_file(&staging).expect("remove executable-stub staging file");
}

#[test]
fn owner_retry_boundaries_are_the_only_owner_exports_requested_by_the_build() {
    // Ordinary flavors keep these two literal owner exports. The private
    // journal mode retains its reason-aware removal through a separate gate;
    // native_journal_link checks the actual ordinary/private ELF separation.
    let source = std::fs::read_to_string("build.rs").expect("read build script");
    for helper in ["p11_owner_lease", "p11_owner_refund"] {
        let export = format!("link-arg=--export={helper}");
        assert_eq!(
            source.matches(&export).count(),
            1,
            "missing exact ordinary {helper} export"
        );
    }
    assert_eq!(
        source.matches("link-arg=--export=p11_owner_").count(),
        2,
        "ordinary owner exports must not add a pointer-taking transaction"
    );
}

#[test]
fn ia32_argument_reader_is_the_exact_scalar_reader_export_requested_by_the_build() {
    let source = std::fs::read_to_string("build.rs").expect("read build script");
    assert_eq!(
        source
            .matches("link-arg=--export=p11_read_ia32_arg")
            .count(),
        1,
        "the ia32 scalar reader must be retained as one exported BPF global"
    );
    assert_eq!(
        source.matches("link-arg=--export=p11_read_").count(),
        1,
        "no other pointer or reader boundary may cross the global ABI"
    );
}

static NATIVE_SUITE_GATE: Mutex<()> = Mutex::new(());

/// Default for `P11SCOPE_TEST_TIME_SCALE`, matching the Python harnesses.
const DEFAULT_TEST_TIME_SCALE: f64 = 5.0;

/// A SLACK hang-guard bound for `timeout(1)`: `seconds` scaled by
/// `P11SCOPE_TEST_TIME_SCALE`. Use it only where expiry can mean nothing but
/// failure, so a passing run never waits it out and only a loaded host
/// approaches it. SEMANTIC bounds (a deadline a case asserts) and
/// forced-cleanup grace periods stay literal.
fn slack_timeout(seconds: u64) -> String {
    format!("{}s", slack_duration(seconds).as_secs())
}

/// The same SLACK scaling as [`slack_timeout`], as a whole-second
/// [`std::time::Duration`] for in-process waits.
fn slack_duration(seconds: u64) -> std::time::Duration {
    let scale = match std::env::var("P11SCOPE_TEST_TIME_SCALE") {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<f64>().unwrap_or(f64::NAN),
        _ => DEFAULT_TEST_TIME_SCALE,
    };
    assert!(
        scale.is_finite() && scale >= 1.0,
        "P11SCOPE_TEST_TIME_SCALE must be a finite number >= 1"
    );
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scaled = (seconds as f64 * scale).ceil() as u64;
    std::time::Duration::from_secs(scaled)
}

/// SLACK hang guard for one runner subprocess (a whole native Python suite
/// or a helper script): its expiry can only mean a hang.
const RUNNER_DEADLINE_SECONDS: u64 = 120;

/// A runner child that leads its own process group. While the leader is
/// unreaped it pins the group id, so `kill(-pgid, SIGKILL)` reaches only
/// its own tree; dropping an unreaped guard (a panic or an expired
/// deadline) ends the whole group, stopped members included, then reaps.
struct GroupChild {
    child: std::process::Child,
    reaped: bool,
}

impl Drop for GroupChild {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: process_group(0) made this unreaped child its group's
            // leader, so the group id cannot have been reused.
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
            let _ = self.child.wait();
        }
    }
}

/// Live (non-zombie) members of process group `pgid` other than `leader`.
fn group_survivors(pgid: u32, leader: u32) -> Vec<String> {
    let mut survivors = Vec::new();
    for entry in fs::read_dir("/proc").expect("/proc is readable").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == leader {
            continue;
        }
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some((head, tail)) = stat.rsplit_once(") ") else {
            continue;
        };
        let fields: Vec<&str> = tail.split_whitespace().collect();
        if fields.len() > 2 && fields[2] == pgid.to_string() && !matches!(fields[0], "Z" | "X") {
            let comm = head.split_once(" (").map_or("", |(_, comm)| comm);
            survivors.push(format!("pid {pid} state {} ({comm})", fields[0]));
        }
    }
    survivors
}

/// Run `program args` as its own process-group leader, with a null stdin
/// (as `Command::output` gives) and a scaled deadline. On every exit path
/// the whole group is SIGKILLed before the leader is reaped, so no
/// descendant, stopped or not, outlives the test; members still alive once
/// the leader has exited are a leak and fail the run.
fn run_group(program: &str, args: &[&str]) -> std::process::Output {
    run_group_within(program, args, slack_duration(RUNNER_DEADLINE_SECONDS))
}

/// [`run_group`] with an explicit deadline.
fn run_group_within(
    program: &str,
    args: &[&str],
    limit: std::time::Duration,
) -> std::process::Output {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    let directory = tempfile::tempdir().expect("runner output directory");
    let stdout_path = directory.path().join("stdout");
    let stderr_path = directory.path().join("stderr");
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout_path).expect("runner stdout file"))
        .stderr(fs::File::create(&stderr_path).expect("runner stderr file"))
        .process_group(0)
        .die_with_parent()
        .spawn()
        .unwrap_or_else(|error| panic!("running {program}: {error}"));
    let pid = child.id();
    let mut owned = GroupChild {
        child,
        reaped: false,
    };
    let deadline = std::time::Instant::now() + limit;
    let expired = loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: valid output for our own unreaped child; WNOWAIT keeps it
        // unreaped so the group id stays pinned for the group kill below.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::Interrupted,
                "waiting for {program}: {error}"
            );
        } else {
            // SAFETY: zero-initialized output, filled by successful waitid.
            if unsafe { info.assume_init().si_pid() } == pid as i32 {
                break false;
            }
        }
        if std::time::Instant::now() >= deadline {
            break true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let mut survivors = Vec::new();
    if !expired {
        // A member that is merely finishing gets a short grace to exit.
        let grace = std::time::Instant::now() + slack_duration(1);
        loop {
            survivors = group_survivors(pid, pid);
            if survivors.is_empty() || std::time::Instant::now() >= grace {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    // SAFETY: the leader is still unreaped, so the group id is still ours.
    unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    let status = owned.child.wait().expect("reap runner leader");
    owned.reaped = true;
    let stdout = fs::read(&stdout_path).expect("read runner stdout");
    let stderr = fs::read(&stderr_path).expect("read runner stderr");
    assert!(
        !expired,
        "{program} {args:?} exceeded its {}s deadline\nstdout:\n{}\nstderr:\n{}",
        limit.as_secs(),
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    assert!(
        survivors.is_empty(),
        "{program} {args:?} left live process-group members (now killed): {survivors:?}"
    );
    std::process::Output {
        status,
        stdout,
        stderr,
    }
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("reading {path}: {error}"))
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing section start: {start}"))
        .1
        .split_once(end)
        .unwrap_or_else(|| panic!("missing section end: {end}"))
        .0
}

fn contract_section<'a>(source: &'a str, start: &str, end: &str) -> Result<&'a str, String> {
    source
        .split_once(start)
        .ok_or_else(|| format!("missing contract section start: {start}"))?
        .1
        .split_once(end)
        .map(|(section, _)| section)
        .ok_or_else(|| format!("missing contract section end: {end}"))
}

fn require_contract_marker(section: &str, marker: &str, contract: &str) -> Result<(), String> {
    if section.contains(marker) {
        Ok(())
    } else {
        Err(format!("{contract} missing {marker:?}"))
    }
}

fn require_before(source: &str, first: &str, second: &str, contract: &str) -> Result<(), String> {
    let first = source
        .find(first)
        .ok_or_else(|| format!("{contract} missing first marker {first:?}"))?;
    let second = source
        .find(second)
        .ok_or_else(|| format!("{contract} missing second marker {second:?}"))?;
    if first < second {
        Ok(())
    } else {
        Err(format!("{contract} is out of order"))
    }
}

fn assert_abi_routing_identity_contract(attach: &str, example: &str) -> Result<(), String> {
    let wrapper = contract_section(
        attach,
        "#[doc(hidden)]\npub fn prepare_qualification_identity(",
        "\n}\n\nfn validate_policy_map",
    )?;
    let direct = "ebpf: &mut Ebpf, pid: NonZeroU32) -> Result<()> {\n    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD)";
    if wrapper != direct {
        return Err(
            "qualification identity wrapper must directly return unowned PID-scoped preparation"
                .into(),
        );
    }

    let row = contract_section(
        example,
        "fn run_row_body(",
        "\nfn validate_and_write_observed(",
    )?;
    if row.matches("NonZeroU32::new(").count() != 1 {
        return Err("the retained child PID must be converted exactly once".into());
    }
    for marker in [
        "let child_pid = NonZeroU32::new(child_pid)",
        "p11scope::attach::prepare_qualification_identity(&mut ebpf, child_pid)\n        .context(\"preparing qualification identity maps\")?;",
        "let scope = UProbeScope::OneProcess(child_pid);",
    ] {
        require_contract_marker(
            row,
            marker,
            "ABI-routing qualification identity preparation",
        )?;
    }
    for later in [
        "load_program(&mut ebpf, \"p11_return\")",
        "let return_link = attach_program(",
        "let entry_link = attach_program(",
    ] {
        require_before(
            row,
            "p11scope::attach::prepare_qualification_identity(&mut ebpf, child_pid)",
            later,
            "identity preparation before ABI-routing program load/attach",
        )?;
    }
    Ok(())
}

fn assert_start_owner_seam(ebpf: &str, owner: &str) -> Result<(), String> {
    // The Rust-side store_start insert wrapper is gone (START rows are
    // constructed natively now); record_aggregate_start directly follows
    // the wrapper cluster, so it bounds the same section.
    let wrappers = contract_section(ebpf, "unsafe extern \"C\" {", "fn record_aggregate_start(")?;
    for marker in [
        "p11_owner_start_get(key, 0)",
        "p11_owner_start_get(key, 1)",
        "p11_owner_start_remove(key, u32::from(required))",
    ] {
        require_contract_marker(wrappers, marker, "native START owner wrapper")?;
    }
    let get = contract_section(
        owner,
        "p11_owner_start_get(const struct owner_start_key *key, u32 required)",
        "static __always_inline long remove_start",
    )?;
    require_contract_marker(get, "start_key_valid(owner, key)", "START get ownership")?;
    let retire = contract_section(
        owner,
        "static __always_inline long remove_start",
        "static __always_inline long start_remove_reason",
    )?;
    require_before(
        retire,
        "owner_map_delete(&START, key)",
        "owner->start_count--;",
        "START deletion before ownership refund",
    )?;
    let remove = contract_section(
        owner,
        "static __always_inline long start_remove_reason",
        "__attribute__((noinline)) long p11_owner_start_remove(",
    )?;
    for marker in [
        "if (!healthy(ctl) || !key || key->slot >= P11SCOPE_OWNER_SLOT_BOUND || key->pad)",
        "if (!start_key_valid(owner, key)) {",
        "long rc = remove_start(ctl, owner, key, reason);",
    ] {
        require_contract_marker(remove, marker, "native START remove")?;
    }
    require_before(
        remove,
        "if (!start_key_valid(owner, key)) {",
        "long rc = remove_start(ctl, owner, key, reason);",
        "START key validation before retirement",
    )?;
    require_before(
        remove,
        "long rc = remove_start(ctl, owner, key, reason);",
        "release_empty(ctl, owner)",
        "START retirement before owner release",
    )?;
    require_contract_marker(
        owner,
        "#ifdef P11SCOPE_OBJECT_JOURNAL\n__attribute__((noinline)) long p11_owner_start_remove_reason(",
        "journal START remove forwarding",
    )?;
    for (start, end, expected, contract) in [
        (
            "p11_owner_start_remove(const struct owner_start_key *key, u32 required)",
            "\n#ifdef P11SCOPE_OBJECT_JOURNAL\n__attribute__((noinline)) long p11_owner_start_remove_reason(",
            "{\n    return start_remove_reason(key, required, P11_OWNER_START_REASON_RETURN);\n}",
            "ordinary START remove forwarding",
        ),
        (
            "p11_owner_start_remove_reason(const struct owner_start_key *key,\n                                                            u32 required, u32 reason)",
            "\n#endif",
            "{\n    return start_remove_reason(key, required, reason);\n}",
            "journal START remove forwarding",
        ),
    ] {
        if contract_section(owner, start, end)?.trim() != expected {
            return Err(format!(
                "{contract} must directly preserve its arguments and reason"
            ));
        }
    }
    Ok(())
}

fn assert_discovery_owner_seam(ebpf: &str, owner: &str) -> Result<(), String> {
    // Same rebounded wrapper section as the START seam above: the
    // store_start insert wrapper was deleted with native construction.
    let wrappers = contract_section(ebpf, "unsafe extern \"C\" {", "fn record_aggregate_start(")?;
    for marker in [
        "p11_owner_discovery_get(key, u32::from(required))",
        "p11_owner_discovery_insert(key, state, flags)",
        "p11_owner_discovery_remove(key, u32::from(required))",
    ] {
        require_contract_marker(wrappers, marker, "native DISCOVERY_STATE owner wrapper")?;
    }
    let get = contract_section(
        owner,
        "p11_owner_discovery_get(const struct owner_discovery_key *key, u32 required)",
        "static __always_inline long remove_discovery",
    )?;
    for marker in [
        "(key->domain != 1 && key->domain != 2)",
        "discovery_key_valid(owner, key)",
        "directory_find(owner, key) < 0",
    ] {
        require_contract_marker(get, marker, "native DISCOVERY_STATE get")?;
    }
    let retire = contract_section(
        owner,
        "static __always_inline long remove_discovery",
        "p11_owner_discovery_remove(const struct owner_discovery_key *key, u32 required)",
    )?;
    require_before(
        retire,
        "owner_map_delete(&DISCOVERY_STATE, key)",
        "directory_clear(owner, index)",
        "discovery deletion before directory retirement",
    )?;
    let remove = contract_section(
        owner,
        "p11_owner_discovery_remove(const struct owner_discovery_key *key, u32 required)",
        "p11_owner_discovery_insert(const struct owner_discovery_key *key",
    )?;
    for marker in [
        "(key->domain != 1 && key->domain != 2)",
        "discovery_key_valid(owner, key)",
        "long rc = remove_discovery(ctl, owner, key, (u32)index);",
    ] {
        require_contract_marker(remove, marker, "native DISCOVERY_STATE remove")?;
    }
    require_before(
        remove,
        "long rc = remove_discovery(ctl, owner, key, (u32)index);",
        "release_empty(ctl, owner)",
        "discovery retirement before owner release",
    )?;
    let insert = contract_section(
        owner,
        "p11_owner_discovery_insert(const struct owner_discovery_key *key",
        "/* Called ONLY by the mandatory current-task raw exec/exit hooks.",
    )?;
    for marker in [
        "discovery_key_valid(owner, key)",
        "(flags != 1 && flags != 2)",
        "remove_discovery(ctl, owner, key, (u32)index);",
    ] {
        require_contract_marker(insert, marker, "native DISCOVERY_STATE insert")?;
    }
    let collision = contract_section(
        insert,
        "/* An unindexed numeric collision cannot authorize its deletion. */",
        "release_empty(ctl, owner)",
    )?;
    require_before(
        collision,
        "if (owner_map_lookup(&DISCOVERY_STATE, key))",
        "bookkeeping(ctl, OWNER_DIRECTORY_MISMATCH);",
        "unindexed discovery collision poisoning",
    )?;
    // bookkeeping() is the one poison path for every bookkeeping failure: it
    // always sets OWNER_BOOKKEEPING_FAILED, the named detail only adds to it.
    let bookkeeping = contract_section(
        owner,
        "static __always_inline void bookkeeping(struct owner_control *ctl, u64 detail)",
        "}",
    )?;
    require_contract_marker(
        bookkeeping,
        "poison(ctl, OWNER_BOOKKEEPING_FAILED | detail);",
        "bookkeeping failures always poison the owner",
    )?;
    Ok(())
}

fn assert_python3_isolated(path: &str, source: &str) -> Result<(), String> {
    for (line_number, line) in source.lines().enumerate() {
        let code = line.split_once('#').map_or(line, |(code, _)| code);
        let trimmed = code.trim();
        if matches!(
            trimmed,
            "command -v python3"
                | "command -v python3 >/dev/null || { echo \"python3 required\"; exit 1; }"
                | "LANE14_PYTHON=$(command -v python3) || exit 77"
        ) {
            continue;
        }
        let mut offset = 0;
        while let Some(relative) = code[offset..].find("python3") {
            let start = offset + relative;
            let end = start + "python3".len();
            let bytes = code.as_bytes();
            let token_before =
                start == 0 || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
            let token_after =
                end == bytes.len() || !bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_';
            if token_before && token_after {
                let after = code[end..].trim_start();
                let rest = after.strip_prefix("-I").ok_or_else(|| {
                    format!("unisolated executable python3 in {path}:{line_number}: {line:?}")
                })?;
                if !rest.is_empty()
                    && (rest.as_bytes()[0].is_ascii_alphanumeric() || rest.as_bytes()[0] == b'_')
                {
                    return Err(format!(
                        "python3 option is not the isolated -I token in {path}:{line_number}: {line:?}"
                    ));
                }
            }
            offset = end;
        }
    }
    Ok(())
}

fn assert_lane14_selected_python_isolated(source: &str) -> Result<(), String> {
    for operation in ["capture", "recheck"] {
        require_contract_marker(
            source,
            &format!(
                r#""$LANE14_PYTHON" -I scripts/prepared-dependency-evidence.py {operation} \"#
            ),
            "selected Lane 14 isolated Python invocation",
        )?;
    }
    Ok(())
}

fn assert_bpf_snapshot_dependency_preparation(driver: &str) -> Result<(), String> {
    let prepare = r#"command(["python3", "-I", "scripts/prepare-dependencies.py"]"#;
    let root_fetch = r#""fetch", "--locked", "--manifest-path", str(logical / "Cargo.toml")"#;
    let bpf_fetch =
        r#""fetch", "--locked", "--manifest-path", str(logical / "crates/ebpf/Cargo.toml")"#;
    let sysroot_fetch = r#""fetch", "--locked", "--manifest-path", nightly["manifest"]"#;
    // Full lines prevent host_env from satisfying the env setter requirement.
    let offline = "\n    env[\"CARGO_NET_OFFLINE\"] = \"true\"\n";
    let host_offline = "\n    host_env[\"CARGO_NET_OFFLINE\"] = \"true\"\n";
    let metadata = r#"metadata_log = command([host_cargo, "metadata", "--locked", "--offline""#;
    let build = r#"build_log = command([host_cargo, "build", "--locked", "--offline", "--lib""#;
    for marker in [
        "with logical_source_alias(source, logical) as verify:",
        "    def command(*args, **kwargs):\n        verify()\n        result = run_command(*args, **kwargs)\n        verify()\n        return result\n",
        "--baseline-offline-payload",
        "--candidate-offline-payload",
        "helper._verify_payload_contents(",
        "helper.replacement_config(",
        "verify_home_configuration(",
        r#""fetch", "--locked", "--offline", "--manifest-path", str(logical / "Cargo.toml")"#,
        r#""fetch", "--locked", "--offline", "--manifest-path", str(logical / "crates/ebpf/Cargo.toml")"#,
        r#""fetch", "--locked", "--offline", "--manifest-path", nightly["manifest"]"#,
        r#""--no-deps", "--format-version", "1", "--manifest-path", str(logical / "Cargo.toml")]"#,
        r#""--no-default-features", "--message-format=json", "--manifest-path", str(logical / "Cargo.toml")]"#,
        "nightly-source-before",
        "nightly-source-after",
    ] {
        require_contract_marker(driver, marker, "verified snapshot payload admission")?;
    }
    for (first, second) in [
        (prepare, root_fetch),
        (root_fetch, bpf_fetch),
        (bpf_fetch, sysroot_fetch),
        (sysroot_fetch, offline),
        (sysroot_fetch, host_offline),
        (offline, metadata),
        (host_offline, metadata),
        (metadata, build),
    ] {
        require_before(
            driver,
            first,
            second,
            "fresh BPF snapshot dependency preparation",
        )?;
    }
    Ok(())
}

fn assert_hosted_bpf_noninterference(ci: &str) -> Result<(), String> {
    let block = job_block(ci, "bpf-noninterference");
    let condition = "    needs: [dedupe, tests]\n    if: ${{ !cancelled() && needs.dedupe.outputs.run == 'true' }}\n";
    if !block.starts_with(condition) {
        return Err("BPF comparison must follow tests, including failed tests, unless cancelled/deduplicated".into());
    }
    for marker in [
        "    runs-on: ubuntu-26.04\n",
        "          fetch-depth: 0\n",
        "rustup toolchain install \"$(cat .release-rust-version)\" --profile minimal",
        "rustup toolchain install nightly-2026-05-20 --profile minimal --component rust-src",
        "apt-get install -y clang-18 gcc libseccomp-dev llvm python3",
        "install bpf-linker --version \"$CI_TOOL_BPF_LINKER\" --locked",
        "- name: Install packaged bpftool",
        "set -euo pipefail",
        // Pinned baseline v0.6.0 tag: the v0.6.0 release objects, plus
        // the reviewed PQC parameter-set allowed transition for the
        // v0.7.0 line; all enumerated in the ci.yml comment.
        "BASELINE_TAG=v0.6.0",
        "python3 -I scripts/check-bpf-noninterference.py \\",
        "--repo \"$GITHUB_WORKSPACE\" --baseline \"$BASELINE\" --candidate \"$BASELINE\"",
        "--repo \"$GITHUB_WORKSPACE\" --baseline \"$BASELINE\" --candidate \"$GITHUB_SHA\"",
        "--allowed-change-record \"$GITHUB_WORKSPACE/scripts/bpf-noninterference-allowed.json\"",
        "--work \"$comparison_root/integration\"\n",
        "test -s \"$comparison_root/repeat-baseline/comparison.json\"",
        "test -s \"$comparison_root/integration/comparison.json\"",
        "        if: ${{ !cancelled() }}\n        uses: actions/upload-artifact@",
        "          if-no-files-found: error\n",
        "${{ runner.temp }}/bpf-noninterference/*/baseline/",
        "${{ runner.temp }}/bpf-noninterference/*/candidate/",
    ] {
        require_contract_marker(block, marker, "required default BPF comparison")?;
    }
    require_before(
        block,
        "--work \"$comparison_root/repeat-baseline\" --repeat-baseline",
        "--work \"$comparison_root/integration\"",
        "R/R control before exact R/C comparison",
    )?;
    if block
        .matches("python3 -I scripts/check-bpf-noninterference.py \\")
        .count()
        != 2
    {
        return Err(
            "BPF comparison must execute exactly the control and integration driver".into(),
        );
    }
    if block.contains("--host-compiler-transition") {
        return Err(
            "the removed host compiler transition must not appear in the comparison".into(),
        );
    }
    Ok(())
}

fn assert_hosted_bpf_external_lane_calls(ci: &str) -> Result<(), String> {
    assert_hosted_bpf_noninterference(ci)?;
    for line in job_block(ci, "bpf-noninterference").lines().map(str::trim) {
        let line = line
            .split_once(" #")
            .map_or(line, |(code, _)| code.trim_end());
        if line.starts_with('#') {
            continue;
        }
        let names_script = line
            .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '/' | '_' | '-'))
            .any(|token| {
                token.contains("scripts/") && (token.ends_with(".sh") || token.ends_with(".py"))
            });
        if names_script && line != r#"python3 -I scripts/check-bpf-noninterference.py \"# {
            return Err(format!(
                "unreviewed comparison-job lane invocation: {line:?}"
            ));
        }
    }
    Ok(())
}

fn assert_hosted_dependency_preparation(ci: &str, bpf_driver: &str) -> Result<(), String> {
    // The prepared-selection proof runs once, in the lint job; every job that
    // runs project Cargo reconstructs the pinned sources before its first
    // project operation.
    let checks = job_block(ci, "lint");
    let prepare = "run: python3 -I scripts/prepare-dependencies.py";
    let root_fetch =
        "run: cargo +\"$(cat .release-rust-version)\" fetch --locked --manifest-path Cargo.toml";
    let selection =
        "p11scope_prepared_tools_select \"$(command -v python3)\" \"$(command -v rustup)\"";
    let root_metadata = "\"$P11SCOPE_PREPARED_STABLE_CARGO\" metadata --locked --offline --all-features --format-version 1 --manifest-path Cargo.toml";
    let bpf_metadata = "\"$P11SCOPE_PREPARED_BPF_CARGO\" metadata --locked --offline --all-features --format-version 1 --manifest-path crates/ebpf/Cargo.toml";
    let checker = "\"$P11SCOPE_PREPARED_PYTHON\" -I scripts/check-prepared-dependencies.py";
    for (marker, contract) in [
        (prepare, "dependency reconstruction"),
        (
            ". scripts/prepared-dependency-tools.sh",
            "fixed prepared-tool selection helper",
        ),
        (selection, "fixed prepared-tool selection"),
        (root_metadata, "root offline all-feature metadata"),
        (bpf_metadata, "BPF offline all-feature metadata"),
        (checker, "checked prepared-dependency invocation"),
        (
            "--metadata \"Cargo.toml=$RUNNER_TEMP/root-metadata.json\"",
            "root metadata checker input",
        ),
        (
            "--metadata \"crates/ebpf/Cargo.toml=$RUNNER_TEMP/bpf-metadata.json\" --ledger",
            "BPF metadata checker input and ledger",
        ),
    ] {
        require_contract_marker(checks, marker, contract)?;
    }
    for job in CARGO_JOBS {
        if job == "bpf-noninterference" {
            assert_hosted_bpf_noninterference(ci)?;
            assert_bpf_snapshot_dependency_preparation(bpf_driver)?;
            continue;
        }
        require_before(
            job_block(ci, job),
            prepare,
            root_fetch,
            &format!("{job}: dependency reconstruction before project Cargo"),
        )?;
    }
    for pair in [
        (selection, root_metadata),
        (root_metadata, bpf_metadata),
        (bpf_metadata, checker),
    ] {
        require_before(
            checks,
            pair.0,
            pair.1,
            "prepared dependency verification order",
        )?;
    }
    Ok(())
}

/// The workspace test gate. It is one command, run as a partition: the tests
/// job runs every target but `artifact_contracts`, the contracts shards split
/// that target, and `scripts/ci-test-partition.py` narrows `--all-targets` for
/// each (see `hosted_pipeline_partitions_the_workspace_test_gate`).
const WORKSPACE_TEST_GATE: &str =
    "cargo +\"$(cat .release-rust-version)\" test --locked --offline --workspace --all-targets";
const PARTITION_RUN: &str = "python3 -I scripts/ci-test-partition.py run --partition ";

/// The step commands of a job block, normalised by `command_of`.
fn step_calls(block: &str) -> impl Iterator<Item = &str> {
    block.lines().map(str::trim).filter_map(command_of)
}

/// A flow-sequence matrix axis, `key: [a, "b", c]`, as its unquoted values.
fn matrix_axis(block: &str, key: &str) -> Result<Vec<String>, String> {
    let prefix = format!("{key}: [");
    let line = block
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(&prefix))
        .ok_or_else(|| format!("no `{key}:` matrix axis"))?;
    let inner = line[prefix.len()..]
        .strip_suffix(']')
        .ok_or_else(|| format!("the `{key}:` axis is not a one-line list"))?;
    Ok(inner
        .split(',')
        .map(|value| value.trim().trim_matches('"').to_string())
        .collect())
}

/// N for the contracts shards, proved complete: the matrix names exactly the
/// shards 1..=N, so no share of `artifact_contracts` can silently go unrun.
fn contracts_shard_count(ci: &str) -> Result<usize, String> {
    let shards = matrix_axis(job_block(ci, "contracts"), "shard")?;
    let expected: Vec<String> = (1..=shards.len()).map(|shard| shard.to_string()).collect();
    if shards.is_empty() || shards != expected {
        return Err(format!(
            "the contracts matrix must name every shard 1..=N exactly once, got {shards:?}"
        ));
    }
    Ok(shards.len())
}

fn assert_hosted_offline_gates(ci: &str) -> Result<(), String> {
    let lint = job_block(ci, "lint");
    // The shipped configurations compile on push, not only on a manual
    // dispatch: the static musl observer plus the P0 feature set on both
    // libcs. A musl-only break (a libc wrapper with no musl binding) once
    // landed and was found only by a manual build.
    for gate in [
        "fmt --all -- --check",
        "check --locked --offline --workspace --all-targets",
        "clippy --locked --offline --workspace --all-targets -- -D warnings",
        "check --locked --offline --workspace --all-targets --target x86_64-unknown-linux-musl",
        "clippy --locked --offline --workspace --all-targets --target x86_64-unknown-linux-musl -- -D warnings",
        "check --locked --offline --workspace --all-targets --no-default-features --features stub-object-attributes",
        "check --locked --offline --workspace --all-targets --no-default-features --features stub-object-attributes --target x86_64-unknown-linux-musl",
    ] {
        if !step_calls(lint)
            .any(|call| call == format!("cargo +\"$(cat .release-rust-version)\" {gate}"))
        {
            return Err(format!(
                "the scope line claims the {gate} gate, which no lint step runs"
            ));
        }
    }
    let shards = contracts_shard_count(ci)?;
    for (job, partition) in [
        ("tests", "rest".to_string()),
        (
            "contracts",
            format!("\"contracts:${{{{ matrix.shard }}}}/{shards}\""),
        ),
    ] {
        let expected = format!("{PARTITION_RUN}{partition} -- {WORKSPACE_TEST_GATE}");
        let expected = if job == "tests" {
            format!("{expected} --no-fail-fast")
        } else {
            expected
        };
        if !step_calls(job_block(ci, job)).any(|call| call == expected) {
            return Err(format!(
                "the scope line claims the workspace test gate, which the {job} job does not \
                 run as `{expected}`"
            ));
        }
    }
    Ok(())
}

/// The manual release preview builds both shipped capture modes, FULL and
/// P0: one static musl pre-build, one official receipt run and one packaged
/// public candidate each. The driver selects one mode per invocation
/// (`--capture-mode full|p0`, default full), so a single receipt run can only
/// ever prove one mode.
fn assert_release_preview_builds_full_and_p0(ci: &str) -> Result<(), String> {
    let preview = job_block(ci, "release-preview");
    let cargo = "cargo +\"$(cat .release-rust-version)\"";
    let evidence = "\"$RUNNER_TEMP/release-evidence";
    for (marker, contract) in [
        (
            format!(
                "{cargo} build --locked --offline --release --target x86_64-unknown-linux-musl"
            ),
            "FULL static pre-build",
        ),
        (
            format!(
                "{cargo} build --locked --offline --release --no-default-features \
                 --features stub-object-attributes --target x86_64-unknown-linux-musl \
                 --target-dir target/p0-preview"
            ),
            "P0 static pre-build",
        ),
        (
            format!("TMPDIR={evidence}\" scripts/build-release.sh {evidence}/receipt\""),
            "FULL official receipt run",
        ),
        (
            format!(
                "TMPDIR={evidence}\" scripts/build-release.sh --capture-mode p0 \
                 {evidence}/receipt-p0\""
            ),
            "P0 official receipt run",
        ),
        (
            format!(
                "python3 -I scripts/package-release.py \\\n            --receipt {evidence}/receipt\" \\"
            ),
            "FULL public candidate",
        ),
        (
            format!(
                "python3 -I scripts/package-release.py \\\n            --capture-mode p0 \\\n            --receipt {evidence}/receipt-p0\" \\"
            ),
            "P0 public candidate",
        ),
        (
            format!("for receipt in {evidence}/receipt\" {evidence}/receipt-p0\"; do"),
            "receipt summary over both receipts",
        ),
        (
            "name: release-preview-public-assets-p0\n".to_string(),
            "P0 public asset upload",
        ),
    ] {
        require_contract_marker(preview, &marker, contract)?;
    }
    Ok(())
}

/// The preview container image holds the FULL static binary, not the P0
/// one: the FULL pre-build writes the default musl target dir that the
/// observer Dockerfile copies, the P0 pre-build writes its own target dir
/// so it cannot overwrite those bytes, and the docker build runs after
/// the FULL pre-build.
fn assert_release_preview_image_consumes_full_prebuild(
    ci: &str,
    dockerfile: &str,
) -> Result<(), String> {
    let preview = job_block(ci, "release-preview");
    let full = "cargo +\"$(cat .release-rust-version)\" build --locked --offline --release --target x86_64-unknown-linux-musl";
    let full_line = preview
        .lines()
        .find(|line| line.contains(full))
        .ok_or_else(|| "the preview has no FULL static pre-build".to_string())?;
    if full_line.contains("--target-dir") || full_line.contains("CARGO_TARGET_DIR") {
        return Err(
            "the FULL pre-build must write the default target dir the image copies".to_string(),
        );
    }
    let p0 = preview
        .lines()
        .find(|line| line.contains("stub-object-attributes --target x86_64-unknown-linux-musl"))
        .ok_or_else(|| "the preview has no P0 static pre-build".to_string())?;
    if !p0.contains("--target-dir ") && !p0.contains("--target-dir=") {
        return Err(
            "the P0 pre-build must use its own target dir so the FULL binary survives for the image"
                .to_string(),
        );
    }
    let docker = preview
        .find("docker build -f deploy/Dockerfile.observer")
        .ok_or_else(|| "the preview has no observer docker build".to_string())?;
    if docker < preview.find(full).unwrap_or(usize::MAX) {
        return Err("the observer docker build must run after the FULL pre-build".to_string());
    }
    require_contract_marker(
        dockerfile,
        "COPY target/x86_64-unknown-linux-musl/release/p11scope",
        "observer image",
    )?;
    Ok(())
}

fn assert_exact_policy_map_metadata_contract(attach: &str) -> Result<(), String> {
    let declarations = contract_section(
        attach,
        "const BASE_POLICY_MAPS:",
        "const FEATURE_POLICY_MAPS:",
    )?;
    let compact: String = declarations
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>()
        .replace(",)", ")");
    for expected in [
        "(\"CONFIG\",map_metadata(MapType::Array,4,8,2,BPF_F_RDONLY_PROG))",
        "(\"PID_FILTER\",map_metadata(MapType::Hash,4,8,1_024,BPF_F_RDONLY_PROG))",
        "(\"CGROUP_FILTER\",map_metadata(MapType::CgroupArray,4,4,1,0))",
        "(\"DESCRIPTORS\",map_metadata(MapType::Array,4,18,MAX_DESCRIPTORS,BPF_F_RDONLY_PROG))",
        "(\"ASYNC_FUNCTIONS\",map_metadata(MapType::Hash,32,4,128,BPF_F_RDONLY_PROG))",
        "(\"MECH_SHAPE\",map_metadata(MapType::Hash,8,4,p11scope_ebpf_common::MAX_MECH_SHAPES,BPF_F_RDONLY_PROG))",
        "(\"TAIL_CALLS\",map_metadata(MapType::ProgramArray,4,4,2,0))",
        "(\"STACK_GUARD\",map_metadata(MapType::ProgramArray,4,4,1,0))",
    ] {
        if !compact.contains(expected) {
            return Err(format!("exact policy-map metadata missing {expected}"));
        }
    }

    let features = contract_section(
        attach,
        "const FEATURE_POLICY_MAPS:",
        "const TAIL_POLICY_MAP:",
    )?;
    require_contract_marker(
        attach,
        "const FEATURE_POLICY_MAPS: [(&str, ExactMapMetadata); 2]",
        "two feature policy maps",
    )?;
    let compact_features: String = features
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect::<String>()
        .replace(",)", ")");
    for expected in [
        "(\"ATTR_BOOL_BITS\",map_metadata(MapType::Hash,4,4,16,BPF_F_RDONLY_PROG))",
        "(\"PAIR_CALLS\",map_metadata(MapType::ProgramArray,4,4,1,0))",
    ] {
        if compact_features.matches(expected).count() != 1 {
            return Err(format!("feature policy-map metadata missing {expected}"));
        }
    }
    if compact_features.contains("TAIL_CALLS") {
        return Err("FEATURE_POLICY_MAPS must not contain TAIL_CALLS".into());
    }
    require_contract_marker(
        attach,
        "const TAIL_POLICY_MAP: &str = \"TAIL_CALLS\";",
        "TAIL_CALLS policy-map alias",
    )?;
    require_contract_marker(
        attach,
        "const PAIR_POLICY_MAP: &str = \"PAIR_CALLS\";",
        "PAIR_CALLS policy-map alias",
    )?;
    let freeze = contract_section(
        attach,
        "fn freeze_published_maps(",
        "fn validate_runtime_map(",
    )?;
    require_contract_marker(
        freeze,
        "if defers_freeze_until_loaded(name, &meta)",
        "deferred freeze for read-only arrays and TAIL_CALLS",
    )?;
    // STACK_GUARD is frozen with the other published maps, before any
    // program loads, and only after its one slot reads back empty.
    require_before(
        freeze,
        "require_empty_stack_guard(map)?;",
        "freeze_map(name, map)?;",
        "STACK_GUARD emptiness before its freeze",
    )?;
    // The rule itself, not the two names it happened to cover: freezing a
    // multi-entry BPF_F_RDONLY_PROG array before its readers load makes
    // BPF_PROG_LOAD fail with the kernel's internal ENOTSUPP.
    let defers = contract_section(
        attach,
        "fn defers_freeze_until_loaded(",
        "fn freeze_published_maps(",
    )?;
    for marker in [
        "name == TAIL_POLICY_MAP",
        "name == PAIR_POLICY_MAP",
        "matches!(meta.map_type, MapType::Array)",
        "meta.flags & BPF_F_RDONLY_PROG != 0",
        "meta.max_entries != 1",
    ] {
        require_contract_marker(defers, marker, "deferred-freeze rule")?;
    }

    let validator = contract_section(attach, "fn validate_map_metadata(", "fn freeze_map(")?;
    for marker in [
        "map_type: info.map_type()?",
        "key_size: info.key_size()",
        "value_size: info.value_size()",
        "max_entries: info.max_entries()",
        "flags: info.map_flags()",
        "if actual != expected",
        "for (name, expected) in BASE_POLICY_MAPS",
        "for (name, expected) in FEATURE_POLICY_MAPS",
        "{name} must be absent from the default eBPF object",
    ] {
        require_contract_marker(validator, marker, "exact policy-map metadata validator")?;
    }
    require_before(
        attach,
        "validate_policy_maps(&ebpf, object_has_unsafe)",
        "crate::scope::publish(",
        "exact policy-map metadata before publication",
    )
}

fn assert_live_discovery_host_contract(
    attach: &str,
    scope: &str,
    events: &str,
    hooks: &str,
    engine: &str,
    main: &str,
    run: &str,
) -> Result<(), String> {
    assert_exact_policy_map_metadata_contract(attach)?;
    for (marker, contract) in [
        (
            "pub(crate) struct OwnedPauseGeneration {\n    tgid: u32,\n    generation: NonZeroU64,\n}",
            "opaque owned pause capability",
        ),
        ("pub(crate) ebpf: Ebpf,", "crate-only mutable Ebpf"),
        (
            "pause_generation: Option<OwnedPauseGeneration>,",
            "five-argument Session start",
        ),
        (
            "pub fn event_drain(&mut self) -> Result<&mut events::OwnedDrain>",
            "fixed-purpose public EVENTS drain",
        ),
        (
            "pub(crate) fn discovery_dequeue(",
            "crate-only one-item DISCOVERY dequeue",
        ),
        (
            "discovery_consumer: Option<events::OwnedDiscoveryDrain>,",
            "session-owned retained DISCOVERY cursor",
        ),
        (
            "events::OwnedDiscoveryDrain::for_session(&self.ebpf, &self.discovery_domain)",
            "one exact-map DISCOVERY consumer construction",
        ),
        (
            "fn arm_pause(&mut self)",
            "argument-free crate-internal pause arm",
        ),
    ] {
        require_contract_marker(attach, marker, contract)?;
    }
    for (marker, contract) in [
        (
            "pub(crate) type OwnedDiscoveryDrain = DiscoveryDrain<aya::maps::RingBuf<MapData>>;",
            "separate retained discovery drain owner",
        ),
        (
            "DISCOVERY map does not match retained domain",
            "exact DISCOVERY map identity check",
        ),
        (
            "pub(crate) enum DiscoveryItem {\n    Record(DiscoveryRecord),\n    Malformed,\n}",
            "explicit one-item discovery outcome",
        ),
    ] {
        require_contract_marker(events, marker, contract)?;
    }
    for (marker, contract) in [
        ("pub fn id(&self, name: &str)", "stable hook ID lookup"),
        ("pub fn by_id(&self, id: u32)", "stable hook reverse lookup"),
    ] {
        require_contract_marker(hooks, marker, contract)?;
    }

    for banned in ["pub tgid:", "pub generation:", "from_parts", "into_parts"] {
        if attach.contains(banned) {
            return Err(format!("opaque pause capability exposes {banned:?}"));
        }
    }
    require_before(
        attach,
        "let pause_key = pause_key_for(",
        "Self::start_inner(",
        "owned capability validation before load",
    )?;
    let preparation = contract_section(
        attach,
        "fn prepare_session_with(",
        "fn publish_tail_calls_with",
    )?;
    let ordered_steps = [
        "ValidatePolicy,",
        "ValidateRuntime,",
        "ValidatePrograms,",
        "PublishScope,",
        "PrepareIdentity,",
        "PublishDescriptors,",
        "PublishAsync,",
        "PublishShapes,",
        "PublishAttributes,",
        "FreezePublished,",
        "SelectScope,",
        "operation(LoadProgram(name))?;",
        "operation(FreezeDeferred(name))?;",
        "operation(PublishTailCalls)?;",
        "operation(PrepareEventsDomain)?;",
    ];
    for pair in ordered_steps.windows(2) {
        require_before(
            preparation,
            pair[0],
            pair[1],
            "session preparation sequence",
        )?;
    }

    for (marker, contract) in [
        (
            "pub(crate) fn publish(",
            "crate-only raw generation-token publication",
        ),
        ("HashMap<_, u32, u64>", "u64 PID_FILTER value"),
        ("generation_token.unwrap_or(1)", "fixed ordinary PID token"),
        ("FLAG_PAUSE_ENABLED", "pause config bit"),
        (
            "open_cgroup_dir(path)",
            "opened cgroup descriptor via the no-symlink seam",
        ),
        ("RESOLVE_NO_SYMLINKS", "openat2 fast path refuses symlinks"),
        (
            "let id = dir\n        .metadata()",
            "retained cgroup inode identity",
        ),
        (
            "publish_cgroup_fd_with(dir, |directory|",
            "retained cgroup descriptor publication seam",
        ),
        ("groups.set(0, directory, 0)?", "cgroup insertion proof"),
    ] {
        require_contract_marker(scope, marker, contract)?;
    }

    // Both Detailed and counters use one Engine-owned start route. It passes
    // the same owned-child capability, exact optional counter spec, the
    // capture's retained return-probe admission, and the extensive-mode
    // flag into the shared Session factory.
    if main.contains("Session::start(")
        || main.contains("Session::start_counter(")
        || main.contains("Session::start_for_capture(")
        || run.contains("Session::start(")
        || run.contains("Session::start_counter(")
        || run.contains("Session::start_for_capture(")
        || engine.contains("Session::start(")
        || engine.contains("Session::start_counter(")
        || engine.matches("Session::start_for_capture(").count() != 1
        || engine
            .matches("Session::start_for_capture(\n                    plan,\n                    scope,\n                    pinned,\n                    policy,\n                    pause_generation.take(),\n                    ring_bytes,\n                    owned_child,\n                    backend,\n                    counter.as_ref(),\n                    admission.clone(),\n                    track_short_lived,\n                )")
            .count()
            != 1
        || engine
            .matches("self.start_session_with(policy, None, None, ring_bytes, backend)")
            .count()
            != 1
        || engine
            .matches("let generation = OwnedPauseGeneration::from_owned_child(child);")
            .count()
            != 1
        || attach
            .matches("fn from_owned_child(child: &OwnedChild)")
            .count()
            != 1
    {
        return Err(
            "Engine must own one shared Session::start route and one owned-child capability caller"
                .into(),
        );
    }
    // Task 8 Step 2 moved the one profile loop and the one trace loop out of
    // the binary into `src/run.rs`, so `profile`, `trace` and `run` share
    // exactly one of each. The seam contract follows the loops: neither the
    // binary nor the loop module may reach past `Session::event_drain`, and
    // the two drains are still exactly the periodic one and the terminal one.
    if main.contains("OwnedDrain::for_session")
        || main.contains("session.event_drain()?")
        || run.contains("OwnedDrain::for_session")
        || run.matches("session.event_drain()?").count() != 2
    {
        return Err("the binary must use only the fixed-purpose event drain seam".into());
    }
    if attach.matches("map_mut(\"PAUSE_PIDS\")").count() != 2
        || attach.matches("arm_pause(").count() != 1
        || attach.matches("pause_state(").count() != 1
        || attach.matches("remove_pause(").count() != 1
        || scope.contains("PAUSE_PIDS")
    {
        return Err("Task 7 must keep the exact internal pause authorization surface".into());
    }
    for (marker, contract) in [
        (
            "let object_has_unsafe = flavor.unsafe_present;",
            "object-feature inventory selection",
        ),
        (
            "for name in expected_programs(object_has_unsafe)",
            "complete object program load",
        ),
        (
            "publish_and_freeze_tail_calls(&mut ebpf, unsafe_enabled)",
            "safe-policy handling in the unsafe object",
        ),
        (
            "\"interface_list_worker\"",
            "interface-list worker program inventory",
        ),
    ] {
        require_contract_marker(attach, marker, contract)?;
    }
    let scheduling = contract_section(
        attach,
        "fn attach_targets_with(",
        "fn standard_async_catalog",
    )?;
    if scheduling.contains("attach(\"interface_list_worker\",") {
        return Err("interface-list worker must be loaded but never attached".into());
    }
    let start_inner =
        contract_section(attach, "fn start_inner(", "pub(crate) fn counter_snapshot(")?;
    for (step, next, operation) in [
        (
            "SessionPreparation::ValidatePolicy",
            "SessionPreparation::ValidateRuntime",
            "validate_policy_maps(&ebpf",
        ),
        (
            "SessionPreparation::ValidateRuntime",
            "SessionPreparation::ValidatePrograms",
            "validate_runtime_maps(&ebpf",
        ),
        (
            "SessionPreparation::ValidatePrograms",
            "SessionPreparation::PublishScope",
            "validate_program_inventory(&ebpf",
        ),
        (
            "SessionPreparation::PublishScope",
            "SessionPreparation::PrepareIdentity",
            "crate::scope::publish(",
        ),
        (
            "SessionPreparation::PrepareIdentity",
            "SessionPreparation::PublishDescriptors",
            "prepare_identity(&mut ebpf",
        ),
        (
            "SessionPreparation::PublishDescriptors",
            "SessionPreparation::PublishAsync",
            "publish_descriptors(",
        ),
        (
            "SessionPreparation::PublishAsync",
            "SessionPreparation::PublishShapes",
            "publish_async_catalog(&mut ebpf)",
        ),
        (
            "SessionPreparation::PublishShapes",
            "SessionPreparation::PublishAttributes",
            "crate::shapes::publish(&mut ebpf",
        ),
        (
            "SessionPreparation::PublishAttributes",
            "SessionPreparation::FreezePublished",
            "publish_attribute_catalog(&mut ebpf",
        ),
        (
            "SessionPreparation::FreezePublished",
            "SessionPreparation::SelectScope",
            "freeze_published_maps(&ebpf)",
        ),
        (
            "SessionPreparation::SelectScope",
            "SessionPreparation::LoadProgram",
            "uprobe_scope = if let Some(pin) = selected",
        ),
        (
            "SessionPreparation::LoadProgram(prog_name)",
            "SessionPreparation::FreezeDeferred(name)",
            "prog.load()",
        ),
        (
            "SessionPreparation::FreezeDeferred(name)",
            "SessionPreparation::PublishTailCalls",
            "freeze_map(name",
        ),
        (
            "SessionPreparation::PublishTailCalls",
            "SessionPreparation::PrepareEventsDomain",
            "publish_and_freeze_tail_calls(&mut ebpf",
        ),
        (
            "SessionPreparation::PrepareEventsDomain",
            "                }\n                Ok(())",
            "events::EventsDomain::from_events(&ebpf)",
        ),
    ] {
        let arm = contract_section(start_inner, step, next)?;
        require_contract_marker(arm, operation, "session preparation operation")?;
    }
    // The PrepareIdentity arm derives the gate from the object (counter
    // sessions load the gate-free counter object even in gate-1 builds);
    // a build-wide LOADER_GATE_BUILD here refused every counter mode.
    let prepare_identity = contract_section(
        start_inner,
        "SessionPreparation::PrepareIdentity",
        "SessionPreparation::PublishDescriptors",
    )?;
    require_contract_marker(
        prepare_identity,
        "identity_gate_required(counter.is_some())",
        "per-object gate requirement",
    )?;
    // A closed selected session pins the probe scope to its owned process;
    // without a selection the scope match below stays the fallback.
    let select_scope = contract_section(
        start_inner,
        "SessionPreparation::SelectScope",
        "SessionPreparation::LoadProgram",
    )?;
    for (marker, contract) in [
        ("NonZeroU32::new(pin.pid())", "selected-process scope pin"),
        ("match scope", "unselected scope fallback"),
        (
            "Scope::Pid(pid) => UProbeScope::OneProcess",
            "pid scope fallback",
        ),
        (
            "Scope::Cgroup { .. } | Scope::System => UProbeScope::AllProcesses",
            "cgroup/system scope fallback",
        ),
    ] {
        require_contract_marker(select_scope, marker, contract)?;
    }
    let dynamic_loader = contract_section(
        attach,
        "pub(crate) fn attach_dynamic_loader(",
        "pub(crate) fn attach_dynamic_export(",
    )?;
    let dynamic_export = contract_section(
        attach,
        "pub(crate) fn attach_dynamic_export(",
        "pub(crate) fn has_dynamic_export(",
    )?;
    let static_targets = contract_section(
        attach,
        "pub(crate) fn attach_targets(",
        "pub fn replace_targets(",
    )?;
    for attach_site in [start_inner, dynamic_loader, dynamic_export, static_targets] {
        if attach_site.contains("interface_list_worker") && attach_site.contains(".attach") {
            return Err("interface-list worker must never be attached".into());
        }
    }
    let tail_helper = contract_section(
        attach,
        "fn publish_tail_calls_with",
        "fn publish_pair_calls_with",
    )?;
    for marker in [
        "if actual_worker != Some(worker_id)",
        "if actual_retired.is_some()",
    ] {
        require_contract_marker(tail_helper, marker, "TAIL_CALLS exact readback")?;
    }
    for pair in [
        (
            "write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
            "read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
        ),
        (
            "read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
            "read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;",
        ),
        (
            "read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;",
            "freeze(state)",
        ),
    ] {
        require_before(tail_helper, pair.0, pair.1, "TAIL_CALLS helper sequence")?;
    }
    let pair_helper = contract_section(
        attach,
        "fn publish_pair_calls_with",
        "fn publish_and_freeze_tail_calls",
    )?;
    require_contract_marker(
        pair_helper,
        "if actual_second != Some(second_id)",
        "PAIR_CALLS exact readback",
    )?;
    for pair in [
        (
            "write(state, PAIR_CALLS_SECOND_SLOT)?;",
            "read(state, PAIR_CALLS_SECOND_SLOT)?;",
        ),
        ("read(state, PAIR_CALLS_SECOND_SLOT)?;", "freeze(state)"),
    ] {
        require_before(pair_helper, pair.0, pair.1, "PAIR_CALLS helper sequence")?;
    }
    let tail_publication = contract_section(
        attach,
        "fn publish_and_freeze_tail_calls(",
        "/// A kernel/environment",
    )?;
    for marker in [
        ".program(\"interface_list_worker\")",
        ".program(\"p11_entry_template_second\")",
        "tails.set(slot, &worker_fd, 0)?;",
        "pairs.set(slot, &second_fd, 0)?;",
        "program_array_id(TAIL_POLICY_MAP, map, slot)",
        "program_array_id(PAIR_POLICY_MAP, map, slot)",
        "require_empty_pair_calls(map)?;",
        "freeze_map(TAIL_POLICY_MAP, map)",
        "freeze_map(PAIR_POLICY_MAP, map)",
    ] {
        require_contract_marker(tail_publication, marker, "tail-call publication")?;
    }
    // The default and Inventory objects have no PAIR_CALLS: only the unsafe
    // object publishes the pair continuation, after the worker array.
    require_before(
        tail_publication,
        "publish_tail_calls_with(",
        "if !enabled {",
        "worker array before the pair gate",
    )?;
    require_before(
        tail_publication,
        "if !enabled {",
        "publish_pair_calls_with(",
        "pair array only for the unsafe object",
    )?;
    Ok(())
}

fn assert_owned_run_pause_internal_contract(
    attach: &str,
    events: &str,
    engine: &str,
    library: &str,
    main: &str,
    pause: &str,
    run: &str,
) -> Result<(), String> {
    for (source, marker, contract) in [
        (library, "pub(crate) mod run;", "crate-private run module"),
        (
            pause,
            "pub(crate) struct PauseCoordinator",
            "crate-private pause coordinator",
        ),
        (
            pause,
            "pub(crate) struct SessionPauseIo",
            "fixed Session/Engine pause adapter",
        ),
        (
            run,
            "pub(crate) struct OwnedChild",
            "crate-private owned child",
        ),
        (
            attach,
            "fn from_owned_child(child: &OwnedChild)",
            "owned-child-only capability",
        ),
        (
            events,
            "pub(crate) enum DiscoveryItem",
            "one-item discovery result",
        ),
        (
            engine,
            "let generation = OwnedPauseGeneration::from_owned_child(child);",
            "sole present-capability construction",
        ),
        (
            pause,
            ".apply_discovery_batch_with(",
            "sole Engine discovery application authority",
        ),
        (
            pause,
            "self.child.pin().send_signal(libc::SIGCONT)",
            "original-pidfd resume authority",
        ),
    ] {
        require_contract_marker(source, marker, contract)?;
    }
    if main.contains("OwnedChild")
        || main.contains("PauseCoordinator")
        || library.contains("pub mod run;")
        || attach.contains("pub struct OwnedPauseGeneration")
        || engine
            .matches("let generation = OwnedPauseGeneration::from_owned_child(child);")
            .count()
            != 1
    {
        return Err("Task 7 machinery must remain internal and owned-child-only".into());
    }
    let timed_dequeue = contract_section(pause, "fn timed_dequeue(", "fn fail_cycle(")?;
    require_before(
        timed_dequeue,
        "let before_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;",
        "let item = io.dequeue().map_err(TimedDequeueError::Failure)?;",
        "clock before each discovery dequeue",
    )?;
    require_before(
        timed_dequeue,
        "let item = io.dequeue().map_err(TimedDequeueError::Failure)?;",
        "let after_ns = io.now_ns().map_err(TimedDequeueError::Failure)?;",
        "clock after each discovery dequeue",
    )
}

fn assert_static_attach_scheduling_contract(attach: &str) -> Result<(), String> {
    let ordinary = contract_section(
        attach,
        "fn attach_targets_observed_with(",
        "fn attach_targets_observed_with_roots(",
    )?;
    require_contract_marker(
        ordinary,
        "attach_targets_observed_with_roots(",
        "ordinary attachment delegates to common root scheduler",
    )?;
    require_contract_marker(
        ordinary,
        "StaticRoots::Detailed,",
        "ordinary attachment selects Detailed roots",
    )?;
    let scheduling = contract_section(
        attach,
        "fn attach_targets_observed_with_roots(",
        "fn standard_async_catalog",
    )?;
    let return_attach = "attach(slot_return, slot, slot_attach_point(slot))";
    require_before(
        scheduling,
        "collect::<Result<Vec<_>>>()?",
        return_attach,
        "ABI resolution before helper-mediated return attachment",
    )?;
    require_contract_marker(
        scheduling,
        "let return_program = if roots == StaticRoots::CounterBanks {\n        \
         \"p11_counter_bank_return\"\n    } else {\n        \"p11_return\"\n    };",
        "selected return root",
    )?;
    require_before(
        scheduling,
        return_attach,
        "for program in entry_programs {",
        "return-before-entry attachment",
    )?;
    require_before(
        scheduling,
        "for program in entry_programs {",
        "attach(program, slot, slot_attach_point(slot))",
        "selected-entry shared slot attach point",
    )?;
    require_contract_marker(
        scheduling,
        "!return_attached.contains(&slot.index)",
        "return failure entry suppression",
    )?;
    Ok(())
}

fn assert_static_descriptor_cookie_contract(
    attach: &str,
    ebpf: &str,
    owner: &str,
    flow: &str,
) -> Result<(), String> {
    const COOKIE: &str = "cookie: Some(attach_cookie(slot.index, slot.descriptor_index)),";

    assert_static_attach_scheduling_contract(attach)?;
    let constructor = contract_section(attach, "fn slot_attach_point(", "fn attach_targets_with(")?;
    if constructor.matches(COOKIE).count() != 1 {
        return Err("slot attach point must construct exactly one shared descriptor cookie".into());
    }
    let attach_targets = contract_section(
        attach,
        "pub(crate) fn attach_targets(",
        "pub fn replace_targets",
    )?;
    // Multi-point call shape since the vendored Aya p2 backport
    // (`UProbe::attach(points, ..)`); the guarded property — the Aya
    // uprobe attachment lives in `attach_targets` — is unchanged.
    require_contract_marker(
        attach_targets,
        "prog.attach([point]",
        "Aya uprobe attachment",
    )?;

    assert_start_owner_seam(ebpf, owner)?;

    let cookie = contract_section(ebpf, "fn slot_of<C>", "/// Decode allowlisted")?;
    require_contract_marker(
        cookie,
        "cookie_slot(cookie_of(ctx))",
        "low cookie word slot decode",
    )?;
    require_contract_marker(
        cookie,
        "DESCRIPTORS\n        .get(cookie_descriptor(cookie_of(ctx)))",
        "high cookie word descriptor lookup",
    )?;
    require_contract_marker(
        cookie,
        ".unwrap_or(SlotSemantics::COUNT_ONLY)",
        "missing descriptor count-only fallback",
    )?;

    let primary_and_templates = contract_section(
        ebpf,
        "pub fn p11_entry(ctx: ProbeContext) -> u32 {",
        "pub fn p11_entry_template_second",
    )?;
    for (marker, contract) in [
        (
            "p11_entry_impl::<0, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "default mixed-ABI p11_entry descriptor consumer",
        ),
        (
            "p11_entry_impl::<0, ENTRY_ABI_LP64, false>(ctx, core::ptr::null_mut())",
            "diagnostic p11_entry LP64 descriptor consumer",
        ),
        (
            "p11_entry_impl::<0, ENTRY_ABI_ILP32, false>(ctx, core::ptr::null_mut())",
            "diagnostic p11_entry_ia32 descriptor consumer",
        ),
        (
            "p11_entry_impl::<1, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "p11_entry_template descriptor consumer",
        ),
        (
            "p11_entry_impl::<2, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "p11_entry_template_types descriptor consumer",
        ),
        (
            "p11_entry_impl::<3, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "p11_entry_template_pair descriptor consumer",
        ),
    ] {
        require_contract_marker(primary_and_templates, marker, contract)?;
    }

    let template_second = contract_section(
        ebpf,
        "pub fn p11_entry_template_second(ctx: ProbeContext) -> u32 {",
        "fn record_aggregate_start(",
    )?;
    for (marker, contract) in [
        ("let slot = slot_of(&ctx);", "template-second low-word slot"),
        (
            "let key = StartKey {\n        pid_tgid: helpers::bpf_get_current_pid_tgid(),\n        slot,\n        _pad: 0,\n    };",
            "template-second START slot",
        ),
        ("owned_start_mut(&key)", "template-second START lookup"),
        ("slot_count_only(slot)", "template-second count-only switch"),
        ("semantics_of(&ctx)", "template-second descriptor consumer"),
    ] {
        require_contract_marker(template_second, marker, contract)?;
    }

    let entry = contract_section(
        ebpf,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(",
        "#[uretprobe]",
    )?;
    for (marker, contract) in [
        ("let slot = slot_of(&ctx);", "entry low-word slot"),
        ("STATS.get_ptr_mut(slot)", "entry STATS slot"),
        (
            "let key = StartKey {\n        pid_tgid: helpers::bpf_get_current_pid_tgid(),\n        slot,\n        _pad: 0,\n    };",
            "entry START slot",
        ),
        ("let semantics = if count_only {", "entry count-only switch"),
        ("semantics_of(&ctx)", "entry descriptor consumer"),
    ] {
        require_contract_marker(entry, marker, contract)?;
    }

    let returned = contract_section(
        ebpf,
        "pub fn p11_return(ctx: RetProbeContext) -> u32 {",
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn p11_link_fork_allowed",
    )?;
    for (marker, contract) in [
        ("let slot = slot_of(&ctx);", "return low-word slot"),
        (
            "let key = StartKey {\n        pid_tgid: helpers::bpf_get_current_pid_tgid(),\n        slot,\n        _pad: 0,\n    };",
            "return START slot",
        ),
        ("p11_owner_start_get(&key, 0)", "return START lookup"),
        ("owned_start_remove(&key, true)", "return START removal"),
        ("STATS.get_ptr_mut(slot)", "return STATS slot"),
        (
            "let rk = RvKey { slot, _pad: 0, rv };",
            "return RV_COUNTS slot",
        ),
        ("rv_count_add(&rk)", "return RV_COUNTS update"),
        (
            "(*raw).event),\n                    &start,\n                    key.slot,\n                    &facts,",
            "ordinary Event.slot",
        ),
        (
            "(*raw).base.event),\n                &*start,\n                key.slot,\n                &facts,",
            "object Event.slot",
        ),
        ("slot_count_only(slot_of(ctx))", "return count-only switch"),
        ("semantics_of(ctx)", "return descriptor consumer"),
    ] {
        require_contract_marker(returned, marker, contract)?;
    }
    // Each of the three return implementations builds its facts
    // through the shared outlined consumer above: dropping any call
    // would bypass descriptor semantics for that implementation's
    // emission. The ordinary half and the monomorphic ordinary object
    // copy capture with the false specialization; the generic
    // (journal) object copy threads its JOURNAL parameter.
    let ordinary_facts =
        contract_section(ebpf, "fn ordinary_return(", "fn object_return_ordinary(")?;
    let object_ordinary_facts = contract_section(
        ebpf,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    )?;
    let object_facts = contract_section(
        ebpf,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn p11_link_fork_allowed",
    )?;
    for (section, specialization, contract) in [
        (
            ordinary_facts,
            "capture_return_facts::<false>",
            "ordinary return",
        ),
        (
            object_ordinary_facts,
            "capture_return_facts::<false>",
            "ordinary object return",
        ),
        (
            object_facts,
            "capture_return_facts::<JOURNAL>",
            "generic object return",
        ),
    ] {
        if section.matches("capture_return_facts::<").count() != 1
            || !section.contains(specialization)
        {
            return Err(format!(
                "{contract} must consume descriptor facts exactly once with its own specialization"
            ));
        }
    }
    // No-new-site guard: exactly the three justified calls above.
    if returned.matches("capture_return_facts::<").count() != 3 {
        return Err("each return implementation must consume descriptor facts exactly once".into());
    }
    // fill_call_event stores its slot parameter into Event.slot: the sink
    // half of the call-site slot markers above.
    require_contract_marker(
        flow,
        "core::ptr::write(core::ptr::addr_of_mut!((*out).slot), slot);",
        "Event.slot sink",
    )?;

    // The RV_COUNTS row for that cookie slot is counted exactly: an existing
    // row takes an in-place atomic add, a missing one is created only with
    // BPF_NOEXIST, and a lost create race retries the in-place add. A
    // get-then-overwrite update would drop concurrent increments.
    let rv_update = contract_section(
        ebpf,
        "fn rv_count_add(key: &RvKey) -> bool {",
        "#[uretprobe]",
    )?;
    for (marker, contract) in [
        (
            "if let Some(cell) = RV_COUNTS.get_ptr_mut(key) {\n        counter_add(cell, 1);",
            "RV_COUNTS in-place atomic add",
        ),
        (
            ".insert(key, &one, aya_ebpf::bindings::BPF_NOEXIST as u64)",
            "RV_COUNTS create only with BPF_NOEXIST",
        ),
        (
            "match RV_COUNTS.get_ptr_mut(key) {\n        Some(cell) => {\n            counter_add(cell, 1);",
            "RV_COUNTS create-race retry",
        ),
    ] {
        require_contract_marker(rv_update, marker, contract)?;
    }
    if rv_update.contains(".insert(key, &one, 0)") || rv_update.contains("RV_COUNTS.get(") {
        return Err("RV_COUNTS must not be read and overwritten".into());
    }
    Ok(())
}

#[test]
fn ordinary_entry_width_specialization_refuses_before_observation() {
    let ebpf = read("crates/ebpf/src/main.rs");
    let entry = between(
        &ebpf,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>",
        "#[uretprobe]\npub fn p11_return",
    );
    let classify = entry
        .find("let Some(actual_layout) = probe_layout(&ctx)")
        .unwrap();
    let lp64 = entry.find("ENTRY_ABI == ENTRY_ABI_LP64").unwrap();
    let ilp32 = entry.find("ENTRY_ABI == ENTRY_ABI_ILP32").unwrap();
    let entered = entry.find("STATS.get_ptr_mut(slot)").unwrap();
    let aggregate = entry.find("FLAG_POLICY_AGGREGATE").unwrap();
    assert!(classify < lp64 && lp64 < ilp32 && ilp32 < entered && entered < aggregate);
    assert_eq!(
        entry[..entered]
            .matches("start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED)")
            .count(),
        3
    );
    assert_eq!(
        entry[..entered]
            .matches("bump_evidence(EVIDENCE_ABI_REFUSALS)")
            .count(),
        3
    );
    assert!(entry.contains("let layout = if ENTRY_ABI == ENTRY_ABI_LP64"));
    assert!(entry.contains("LinuxLayout::Lp64"));
    assert!(entry.contains("LinuxLayout::Ilp32"));

    let attach = read("src/attach.rs");
    let scheduling = between(
        &attach,
        "fn attach_targets_observed_with_roots(",
        "fn standard_async_catalog",
    );
    assert_static_attach_scheduling_contract(&attach).unwrap();
    let return_attach = "attach(slot_return, slot, slot_attach_point(slot))";
    require_before(
        scheduling,
        "collect::<Result<Vec<_>>>()?",
        return_attach,
        "ABI resolution before helper-mediated return attachment",
    )
    .unwrap();
    let direct_return_attach =
        scheduling.replacen(return_attach, "attach(return_program, slot, point)", 1);
    assert!(
        require_before(
            &direct_return_attach,
            "collect::<Result<Vec<_>>>()?",
            return_attach,
            "ABI resolution before helper-mediated return attachment",
        )
        .is_err(),
        "the return attachment must retain the shared slot attach point"
    );
    let late_resolution = scheduling
        .replacen("collect::<Result<Vec<_>>>()?", "unresolved_targets()", 1)
        .replacen(
            return_attach,
            &format!("{return_attach}; collect::<Result<Vec<_>>>()?"),
            1,
        );
    assert_ne!(late_resolution, scheduling);
    assert!(
        require_before(
            &late_resolution,
            "collect::<Result<Vec<_>>>()?",
            return_attach,
            "ABI resolution before helper-mediated return attachment",
        )
        .unwrap_err()
        .contains("out of order"),
        "the common scheduler must resolve every ABI before its first return attachment"
    );
    assert!(scheduling.contains("entry_program(&slot.semantics, policy, object_has_unsafe, *abi)"));
    let production = between(
        &attach,
        "pub(crate) fn attach_targets(",
        "pub fn replace_targets",
    );
    assert!(production.contains("attach_path_for(slot.object)"));
    assert!(production.contains("abi_for(slot.object)"));
    let abi_resolution = "collect::<Result<_>>()?";
    let observed_attachment = "attach_targets_observed_with_roots(";
    require_before(
        production,
        abi_resolution,
        observed_attachment,
        "retained ABI resolution before observed attachment",
    )
    .unwrap();
    let late_abi = production.replacen(abi_resolution, "", 1).replacen(
        observed_attachment,
        &format!("{observed_attachment}{abi_resolution}"),
        1,
    );
    assert!(
        require_before(
            &late_abi,
            abi_resolution,
            observed_attachment,
            "retained ABI resolution before observed attachment",
        )
        .is_err(),
        "ABI resolution after the observed helper must be refused"
    );
}

fn canary_literals(source: &str) -> std::collections::BTreeSet<String> {
    source
        .split('"')
        .filter(|value| value.starts_with("CANARY_"))
        .map(str::to_owned)
        .collect()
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

/// The induced-gaps map pins track the wide default: all four isolated
/// builds keep default features, so the DEFAULT and RING legs pin the
/// wide RV width while the SMALL-state leg keeps its 1/1 pins.
#[test]
fn induced_gaps_map_pins_match_wide_default() {
    let induced = read("scripts/verify-induced-gaps.sh");
    for marker in [
        "\"$DEFAULT_BPF\" EVENTS=33554432 START=16384 RV_COUNTS=8192",
        "\"$RING_BPF\" EVENTS=4096 START=16384 RV_COUNTS=8192",
        "\"$STATE_BPF\" EVENTS=33554432 START=1 RV_COUNTS=1",
    ] {
        assert!(induced.contains(marker), "induced-gaps misses {marker}");
    }
    assert!(
        !induced.contains("RV_COUNTS=4096"),
        "induced-gaps must not pin the FULL-512 RV width on a wide build"
    );
}

/// The official release bytes keep the explicit P0 option (attribute gate
/// shut) for the verifier-budget lane; FULL is the default.
#[test]
fn official_build_is_p0_only() {
    let release = read("scripts/build-release.sh");
    let official = between(
        &release,
        "=== p11scope: isolated safe-only official static build ===",
        "=== p11scope-discover: dynamic glibc + dynamic musl builds ===",
    );
    assert!(
        official.contains("--features stub-object-attributes"),
        "official build must shut the attribute gate"
    );
}

/// Canary builds select FULL or P0 explicitly in both safe and diagnostic
/// lanes. The release caller passes its capture mode through (FULL by
/// default). Behavioral argv/oracle controls live in the dual-build caller
/// suite.
#[test]
fn canary_builds_bind_declared_capture_mode() {
    let canaries = read("scripts/verify-canaries.sh");
    let builds = between(
        &canaries,
        "echo \"=== build ===\"",
        "P11SCOPE_DEFAULT=\"$WORK/default-build/release/p11scope\"",
    );
    for marker in [
        "set -- --release --workspace",
        "[ \"$CAPTURE_MODE\" != p0 ] || set -- \"$@\" --features stub-object-attributes",
        "canary_features=unsafe-unvalidated-metadata",
        "[ \"$CAPTURE_MODE\" != p0 ] || canary_features=$canary_features,stub-object-attributes",
        "--release --workspace --features \"$canary_features\"",
    ] {
        assert!(
            builds.contains(marker),
            "canary capture-mode build misses {marker}"
        );
    }
    assert!(
        read("scripts/build-release.sh")
            .contains("scripts/verify-canaries.sh --capture-mode \"${RELEASE_CAPTURE_MODE-full}\"")
    );
}

/// The attach-e2e lane's explicit P0 option builds P0 bytes (with or
/// without the skip-attribution diagnostic), so live attach qualification
/// can load on 1M-budget kernels.
#[test]
fn attach_e2e_build_is_p0_only() {
    let attach = read("scripts/verify-attach-e2e.sh");
    assert!(
        attach.contains("e2e_features=\"stub-object-attributes\""),
        "attach e2e build must shut the attribute gate"
    );
    assert!(
        attach.contains("e2e_features=\"skip-attribution,stub-object-attributes\""),
        "attach e2e diagnose build must shut the attribute gate"
    );
}

#[test]
fn receipt_receipt_lane14_release_work_is_private_and_single_owner() {
    let release = read("scripts/build-release.sh");
    let canaries = read("scripts/verify-canaries.sh");
    let attach = read("scripts/verify-attach-e2e.sh");

    for public_override in [
        "P11SCOPE_RECEIPT_BODY",
        "P11SCOPE_RECEIPT_DIST",
        "P11SCOPE_RECEIPT_OFFICIAL_TARGET",
    ] {
        assert!(
            !release.contains(public_override),
            "release exposes public re-entry/path override {public_override}"
        );
    }
    for relationship in [
        "WORK=$RECEIPT_ROOT/work",
        "DIST=\"$WORK/dist\"",
        "OFFICIAL_TARGET=\"$WORK/release-official\"",
        "CANARY_WORK=\"$WORK/canaries\"",
        "ATTACH_WORK=$WORK",
        "DISCOVER_BASE=$WORK",
        "DISCOVER_WORK=\"$DISCOVER_BASE/discover\"",
    ] {
        assert!(
            release.contains(relationship),
            "release misses private path relationship {relationship}"
        );
    }
    for invocation in [
        "P11SCOPE_RECEIPT_WORK=\"$CANARY_WORK\" sh scripts/verify-canaries.sh",
        "P11SCOPE_RECEIPT_WORK=\"$ATTACH_WORK\" sh scripts/verify-attach-e2e.sh",
        "P11SCOPE_RECEIPT_WORK=\"$DISCOVER_BASE\" \\\n    sh scripts/verify-discover-containers.sh",
        "\"$CANARY_WORK\"/feature-build/release/build/p11scope-*/out/p11scope-ebpf",
    ] {
        assert!(
            release.contains(invocation),
            "release misses private nested invocation {invocation}"
        );
    }
    assert_eq!(release.matches("trap receipt_finalize EXIT").count(), 1);
    assert_eq!(release.matches("release_body_cleanup").count(), 2);
    assert!(!release.contains(". scripts/cleanup-traps.sh"));
    assert!(!release.contains("$PWD/$WORK"));

    for (script, source, default) in [
        ("verify-canaries", canaries, "target/canaries"),
        ("verify-attach-e2e", attach, "target/e2e"),
    ] {
        assert!(
            source.contains(&format!("WORK=${{P11SCOPE_RECEIPT_WORK-{default}}}")),
            "{script} lost its standalone default"
        );
        assert!(
            source.contains("case $WORK in /*) ;; *)"),
            "{script} accepts a relative supplied work path"
        );
        assert!(
            !source.contains("$PWD/$WORK"),
            "{script} composes an absolute work path with cwd"
        );
    }

    let fixture = tempfile::tempdir().expect("create Lane 14 poisoned-environment fixture");
    let bin = fixture.path().join("bin");
    let protected = fixture.path().join("protected");
    let sentinel = protected.join("sentinel");
    let tripwire = fixture.path().join("tripwire.log");
    fs::create_dir(&bin).unwrap();
    fs::create_dir(&protected).unwrap();
    fs::write(&sentinel, b"must survive\n").unwrap();
    write_executable_stub_via_waited_child(
        &bin.join("rm"),
        b"#!/bin/sh\nprintf '%s\\n' rm >> \"$P11SCOPE_RECEIPT_TRIPWIRE_LOG\"\nexit 97\n",
        0o700,
    );
    let output = Command::new("/bin/sh")
        .arg("scripts/build-release.sh")
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("P11SCOPE_RECEIPT_BODY", "1")
        .env("P11SCOPE_RECEIPT_WORK", protected.join("work"))
        .env("P11SCOPE_RECEIPT_DIST", &protected)
        .env("P11SCOPE_RECEIPT_OFFICIAL_TARGET", &protected)
        .env("P11SCOPE_RECEIPT_TRIPWIRE_LOG", &tripwire)
        .output()
        .expect("run Lane 14 with poisoned public re-entry environment");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        !tripwire.exists(),
        "poisoned rootless invocation reached rm"
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"must survive\n");
}

#[test]
fn lane14_container_ownership_follows_creation_not_names() {
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_prepared_container_driver.py",
            "PreparedContainerDriverTests",
        ])
        .output()
        .expect("run the complete native container-driver suite");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "container-driver suite: {report}");
    let count = report
        .lines()
        .find_map(|line| {
            line.strip_prefix("Ran ")?
                .split_whitespace()
                .next()?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    assert!(
        count > 0 && !report.contains("skipped="),
        "container-driver suite must run nonempty without skips: {report}"
    );
}

#[test]
fn receipt_receipt_lane14_capture_binding_is_literal_and_checker_evidence_framed() {
    let release = read("scripts/build-release.sh");

    // csf_19fb2f: `find … '*observed*.json' | sort | head -n 1` always chose
    // the attach-e2e lane's observed-scan.json (ASCII: `-` < `.`, `c` < `t`),
    // never the release's own observed-static-smoke.json, and whole-body
    // stdout stood in for checker evidence. The ratified receipt architecture
    // forbids glob, find|head, path-order authority, and stdout-as-capture.
    assert!(
        release.contains(
            "cp \"$WORK/observed-static-smoke.json\" \"$RECEIPT_ROOT/artifacts/capture.json\""
        ),
        "capture.json is not bound to the literal static-smoke output path"
    );
    assert!(
        !release.contains("head -n 1"),
        "path-order authority still selects a receipt artifact"
    );
    assert!(
        !release
            .contains("cp \"$RECEIPT_ROOT/stdout.log\" \"$RECEIPT_ROOT/artifacts/checker.log\""),
        "aggregate body stdout still stands in for checker evidence"
    );

    // Review findings (csf_19fb2f): the framed record must also be RETAINED
    // -- the receipt copies $WORK/checker.log, records the three checker
    // facts rows, and the observed-set guard both exists and collates in C
    // so a healthy run cannot false-refuse under a UTF-8 ambient locale.
    assert!(
        release.contains("cp \"$WORK/checker.log\" \"$RECEIPT_ROOT/artifacts/checker.log\""),
        "the framed checker record is not retained as the receipt's checker.log"
    );
    for fact in [
        "receipt_fact checker_argv \"$t4_checker_argv\"",
        "receipt_fact checker_status \"$t4_checker_status\"",
        "receipt_fact checker_log_sha256 \"$(receipt_digest \"$RECEIPT_ROOT/artifacts/checker.log\")\"",
    ] {
        assert!(release.contains(fact), "receipt misses facts row {fact:?}");
    }
    assert!(
        release.contains("-name '*observed*.json' -print | LC_ALL=C sort)"),
        "the observed-set guard must collate in C, not the ambient locale"
    );
    assert!(
        release.contains(
            "|| { echo \"unexpected observed capture set under work: $t4_observed\" >&2; exit 1; }"
        ),
        "the observed-set guard refusal is missing from the receipt step"
    );

    // The framed checker record carries the exact argv line, the checker's
    // own captured stdout/stderr, and a terminal status line. Execute the
    // real framing block from release_body against a stub checker, then
    // parse and validate the structure it wrote.
    let framing = format!(
        "t4_checker_argv={}",
        between(
            &release,
            "\nt4_checker_argv=",
            "\necho \"static p11scope smoke attach OK"
        )
    );
    let fixture = tempfile::tempdir().expect("create checker-framing fixture");
    let work = fixture.path().join("work");
    fs::create_dir(&work).expect("create framing work directory");
    let stub = fixture.path().join("stub-checker");
    write_executable_stub_via_waited_child(
        &stub,
        b"#!/bin/sh\nprintf 'checker-stdout\\n'\nprintf 'checker-stderr\\n' >&2\nexit \"${P11SCOPE_TASK8_CHECKER_STATUS:-0}\"\n",
        0o700,
    );
    let runner = fixture.path().join("run-framing.sh");
    fs::write(
        &runner,
        format!(
            "#!/bin/sh\nset -eu\nT4_TOOL_python3={stub}\nWORK={work}\n{framing}\n",
            stub = stub.display(),
            work = work.display(),
        ),
    )
    .expect("write framing runner");

    let framed_checker_evidence = |log: &str| {
        let lines: Vec<&str> = log.lines().collect();
        if lines.len() < 2 {
            return false;
        }
        let argv_ok = lines[0]
            .strip_prefix("argv\t")
            .is_some_and(|argv| argv.contains("scripts/check-capture-evidence.py"));
        let status_ok = lines[lines.len() - 1]
            .strip_prefix("status\t")
            .is_some_and(|status| !status.is_empty() && status.bytes().all(|b| b.is_ascii_digit()));
        argv_ok && status_ok
    };

    let success = Command::new("/bin/sh")
        .arg(&runner)
        .output()
        .expect("run the checker framing block");
    assert!(
        success.status.success(),
        "framing block failed on a clean checker: stdout={} stderr={}",
        String::from_utf8_lossy(&success.stdout),
        String::from_utf8_lossy(&success.stderr)
    );
    let log = fs::read_to_string(work.join("checker.log")).expect("read framed checker.log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines[0],
        format!(
            "argv\t{} -I scripts/check-capture-evidence.py clean-metrics-manifest-only {}/observed-static-smoke.json spike/expected.txt",
            stub.display(),
            work.display()
        ),
        "framed record must open with the exact checker argv"
    );
    assert!(
        lines.contains(&"checker-stdout"),
        "framed record must capture the checker's stdout: {log:?}"
    );
    assert!(
        lines.contains(&"checker-stderr"),
        "framed record must capture the checker's stderr: {log:?}"
    );
    assert_eq!(
        lines[lines.len() - 1],
        "status\t0",
        "framed record must close with the checker's status"
    );
    assert!(framed_checker_evidence(&log));

    // A checker failure keeps its status in the frame and fails the body
    // with that same status.
    fs::remove_file(work.join("checker.log")).expect("reset framed checker.log");
    let failure = Command::new("/bin/sh")
        .arg(&runner)
        .env("P11SCOPE_TASK8_CHECKER_STATUS", "3")
        .output()
        .expect("run the checker framing block with a failing checker");
    assert_eq!(
        failure.status.code(),
        Some(3),
        "a checker failure must fail the release body with the checker's status"
    );
    let failed_log =
        fs::read_to_string(work.join("checker.log")).expect("read failed framed checker.log");
    assert_eq!(
        failed_log.lines().last(),
        Some("status\t3"),
        "the framed record must retain the checker's failure status: {failed_log:?}"
    );
    assert!(framed_checker_evidence(&failed_log));

    // Non-empty is not the bar: an unframed aggregate stdout log -- the
    // pre-fix checker.log shape -- must be rejected as checker evidence.
    let aggregate = "=== release privacy gate ===\ncanaries OK\n\
        === p11scope: dynamic-build attach correctness ===\n\
        static p11scope smoke attach OK: {}\n=== build-release: ALL OK ===\n";
    assert!(
        !framed_checker_evidence(aggregate),
        "an unframed aggregate stdout log must be rejected as checker evidence"
    );
}

#[test]
fn receipt_receipt_lane14_observed_set_guard_refuses_decoys_in_any_locale() {
    // Execute the real observed-set guard block from receipt_receipt_run.
    // UTF-8 collation orders observed.json BEFORE observed-scan.json (the
    // hyphen is ignored at the primary level), so a guard sorting in the
    // ambient locale false-refuses a healthy release; the guard must accept
    // the exact 3-name set under any locale and refuse a planted 4th decoy
    // and a missing member.
    let release = read("scripts/build-release.sh");
    let guard = format!(
        "t4_observed=$(find{}",
        between(
            &release,
            "\n    t4_observed=$(find",
            "\n    cp \"$WORK/observed-static-smoke.json\""
        )
    );
    let fixture = tempfile::tempdir().expect("create observed-set guard fixture");
    let work = fixture.path().join("work");
    fs::create_dir(&work).expect("create guard work directory");
    let runner = fixture.path().join("run-guard.sh");
    fs::write(
        &runner,
        format!(
            "#!/bin/sh\nset -eu\nRECEIPT_ROOT={root}\n{guard}\necho guard-ok\n",
            root = fixture.path().display(),
        ),
    )
    .expect("write guard runner");
    let run = |locale: &str| {
        Command::new("/bin/sh")
            .arg(&runner)
            .env("LC_ALL", locale)
            .output()
            .expect("run the observed-set guard block")
    };

    for name in [
        "observed-scan.json",
        "observed-static-smoke.json",
        "observed.json",
    ] {
        fs::write(work.join(name), b"evidence\n").expect("populate guard work directory");
    }
    for locale in ["C", "en_US.UTF-8"] {
        let output = run(locale);
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("guard-ok"),
            "guard refused the exact observed set under LC_ALL={locale}: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fs::write(work.join("observed-decoy.json"), b"decoy\n").expect("plant decoy");
    let decoy = run("en_US.UTF-8");
    assert_eq!(
        decoy.status.code(),
        Some(1),
        "guard accepted a planted 4th *observed*.json"
    );
    assert!(
        String::from_utf8_lossy(&decoy.stderr)
            .contains("unexpected observed capture set under work"),
        "guard refusal must name the unexpected observed set"
    );
    fs::remove_file(work.join("observed-decoy.json")).expect("remove decoy");

    fs::remove_file(work.join("observed.json")).expect("remove a set member");
    let missing = run("C");
    assert_eq!(
        missing.status.code(),
        Some(1),
        "guard accepted a missing observed-set member"
    );
}

/// The build inputs the release driver refuses to inherit. Cargo and rustup
/// read every one of them, so a non-empty inherited value silently re-steers
/// the official build away from the recorded source tree.
const TASK7_BUILD_INPUT_VARIABLES: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTC_WRAPPER",
    "CC",
    "CFLAGS",
];

/// A one-commit repository holding the driver under test. The driver `cd`s to
/// its own parent and demands a fully clean worktree, so the preflight must be
/// exercised against a tree it owns rather than against this checkout.
fn task7_pristine_driver_repo() -> tempfile::TempDir {
    let repo = tempfile::tempdir().expect("create pristine release-driver repository");
    fs::create_dir(repo.path().join("scripts")).expect("create pristine scripts directory");
    for name in [
        "build-release.sh",
        "lib.sh",
        "check-capture-evidence.py",
        "lane-build-release-oracle-1.py",
        "lane-build-release-oracle-2.py",
        "lane-build-release-oracle-3.py",
    ] {
        fs::copy(
            format!("scripts/{name}"),
            repo.path().join("scripts").join(name),
        )
        .unwrap_or_else(|error| panic!("copy scripts/{name} into the pristine repo: {error}"));
    }
    for arguments in [
        vec!["init", "--quiet", "-b", "task7"],
        vec!["add", "-A"],
        vec![
            "-c",
            "user.email=task7@example.invalid",
            "-c",
            "user.name=task7",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "pristine release driver",
        ],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            // No auto maintenance: git >= 2.47 runs it detached after a
            // commit, and its lock files race the temp-dir cleanup.
            .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
            .args(&arguments)
            .status()
            .unwrap_or_else(|error| panic!("run git {arguments:?}: {error}"));
        assert!(status.success(), "git {arguments:?} failed");
    }
    repo
}

/// Tripwires for the mutating and build commands a preflight refusal reaches,
/// or must never reach. The log path is baked into each stub rather than read
/// from the environment: the seal drops every variable a stub could inherit,
/// so an environment-driven tripwire would pass vacuously.
fn task7_tripwire_bin(log: &std::path::Path) -> tempfile::TempDir {
    let bin = tempfile::tempdir().expect("create release preflight tripwires");
    for command in [
        "cargo", "docker", "file", "jq", "rm", "rustup", "setpriv", "sudo",
    ] {
        let path = bin.path().join(command);
        let completion = if command == "rm" {
            let prefix = std::env::temp_dir()
                .join("p11scope-receipt-seal-")
                .display()
                .to_string()
                .replace('\'', "'\"'\"'");
            format!(
                "[ \"$#\" -eq 2 ] && [ \"$1\" = -rf ] || exit 97\n\
                 prefix='{prefix}'\n\
                 case \"$2\" in \"$prefix\"??????) ;; *) exit 97 ;; esac\n\
                 suffix=${{2#\"$prefix\"}}\n\
                 case \"$suffix\" in *[!A-Za-z0-9]*) exit 97 ;; esac\n\
                 exec /bin/rm -rf -- \"$2\"\n"
            )
        } else {
            "exit 97\n".to_string()
        };
        write_executable_stub_via_waited_child(
            &path,
            format!(
                "#!/bin/sh\necho \"${{0##*/}}\" >> {log}\n{completion}",
                log = log.display()
            )
            .as_bytes(),
            0o700,
        );
    }
    bin
}

/// The one command a sealed refusal does legitimately reach: `receipt_finalize`
/// removes the sealed bin directory before publishing terminal status. Any other
/// name in the log is a command that escaped the refusal.
const TASK7_EXPECTED_TRIPWIRES: &str = "rm\n";

/// Runs the pristine driver against an absent evidence root, with every
/// refused build input cleared and only `inherited` restored.
fn task7_run_preflight(
    repo: &tempfile::TempDir,
    home: Option<&std::path::Path>,
    bin: &tempfile::TempDir,
    root: &std::path::Path,
    inherited: &[(&str, &str)],
) -> std::process::Output {
    let mut command = Command::new("/bin/sh");
    command
        .arg(repo.path().join("scripts/build-release.sh"))
        .arg(root)
        // Match the exact temporary root used by the cleanup tripwire.
        // The release driver otherwise defaults an unset TMPDIR to /var/tmp.
        .env("TMPDIR", std::env::temp_dir())
        // The whole reached-command inventory must resolve through the
        // caller's PATH for the seal to be built at all; the tripwires only
        // shadow the build and mutating commands ahead of it.
        .env(
            "PATH",
            format!(
                "{}:{}:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin",
                bin.path().display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
    match home {
        Some(home) => command.env("HOME", home),
        None => command.env_remove("HOME"),
    };
    for name in TASK7_BUILD_INPUT_VARIABLES {
        command.env_remove(name);
    }
    for (name, value) in inherited {
        command.env(name, value);
    }
    command
        .output()
        .expect("run the release driver input-trust preflight")
}

/// A mode-0700 campaign parent the driver accepts, plus its tripwire log path.
fn task7_campaign() -> tempfile::TempDir {
    let campaign = tempfile::tempdir().expect("create release preflight campaign parent");
    fs::set_permissions(campaign.path(), fs::Permissions::from_mode(0o700))
        .expect("make the campaign parent private");
    campaign
}

#[test]
fn release_preflight_refuses_an_untracked_cargo_config_before_the_body() {
    // An untracked `.cargo/config.toml` is invisible to `git ls-files`, to the
    // source ledger, and to the tracked-cleanliness gate, yet Cargo obeys it.
    // The driver must refuse it before it touches a build command.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let tripwire = campaign.path().join("tripwire.log");
    let bin = task7_tripwire_bin(&tripwire);
    let home = tempfile::tempdir().expect("create release preflight home");
    fs::create_dir(home.path().join(".cargo")).expect("create untracked cargo home");
    fs::write(
        home.path().join(".cargo/config.toml"),
        b"[build]\nrustflags = [\"-C\", \"target-feature=-crt-static\"]\n",
    )
    .expect("write the untracked cargo config");

    let output = task7_run_preflight(
        &repo,
        Some(home.path()),
        &bin,
        &campaign.path().join("evidence"),
        &[],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(77),
        "untracked cargo config must refuse with 77: stderr={stderr:?}"
    );
    assert!(
        stderr.contains("untracked cargo config"),
        "refusal must name the untracked cargo config: stderr={stderr:?}"
    );
    assert_eq!(
        fs::read_to_string(&tripwire).unwrap_or_default(),
        TASK7_EXPECTED_TRIPWIRES,
        "refusal reached a command beyond the finalizer's sealed-directory removal"
    );
    let residue = Command::new("git")
        .arg("-C")
        .arg(repo.path())
        .args(["status", "--porcelain=v1", "--untracked-files=all"])
        .output()
        .expect("inspect the pristine repository after the refusal");
    assert!(
        residue.stdout.is_empty(),
        "refusal mutated its own worktree: {:?}",
        String::from_utf8_lossy(&residue.stdout)
    );
}

#[test]
fn release_preflight_refuses_every_inherited_build_input_variable() {
    // Each of the ten re-steers Cargo, rustup, or the C toolchain. One shared
    // clean fixture proves the refusal is per-variable and not an accident of
    // the earlier untracked-config gate.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let tripwire = campaign.path().join("tripwire.log");
    let bin = task7_tripwire_bin(&tripwire);
    let home = tempfile::tempdir().expect("create release preflight home");

    for (index, variable) in TASK7_BUILD_INPUT_VARIABLES.iter().enumerate() {
        let output = task7_run_preflight(
            &repo,
            Some(home.path()),
            &bin,
            &campaign.path().join(format!("evidence-{index}")),
            &[(variable, "/task7/poisoned")],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);

        assert_eq!(
            output.status.code(),
            Some(77),
            "inherited {variable} must refuse with 77: stderr={stderr:?}"
        );
        assert!(
            stderr.contains(&format!("refusing inherited {variable}")),
            "refusal must name {variable}: stderr={stderr:?}"
        );
        assert!(
            !stderr.contains("untracked cargo config"),
            "{variable} refusal was preempted by the cargo-config gate: stderr={stderr:?}"
        );
        assert!(
            !tripwire.exists(),
            "inherited {variable} reached a command: {:?}",
            fs::read_to_string(&tripwire).unwrap_or_default()
        );
        assert!(
            !campaign.path().join(format!("evidence-{index}")).exists(),
            "inherited {variable} was refused only after the evidence root existed"
        );
    }
}

#[test]
fn release_preflight_refuses_an_unevaluable_cargo_home() {
    // Without HOME the preflight cannot name the effective cargo home, while
    // Cargo can still reach one through the passwd database. Checking
    // `/.cargo` instead would vouch for a location Cargo never reads.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let tripwire = campaign.path().join("tripwire.log");
    let bin = task7_tripwire_bin(&tripwire);
    let output = task7_run_preflight(&repo, None, &bin, &campaign.path().join("evidence"), &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        output.status.code(),
        Some(77),
        "an unevaluable cargo home must refuse with 77: stderr={stderr:?}"
    );
    assert!(
        stderr.contains("cannot evaluate the effective cargo home"),
        "refusal must name the unevaluable cargo home: stderr={stderr:?}"
    );
    assert_eq!(
        fs::read_to_string(&tripwire).unwrap_or_default(),
        TASK7_EXPECTED_TRIPWIRES,
        "unevaluable cargo home reached a command beyond the sealed-directory removal"
    );
}

#[test]
fn release_finalizer_rechecks_cargo_configs_with_pinned_tools() {
    let release = read("scripts/build-release.sh");
    let finalize = between(
        &release,
        "\nreceipt_finalize() {",
        "\nreceipt_receipt_run() {",
    );

    // The finalizer writes the terminal receipt. A PATH-priority shadow
    // dropped mid-run must never be the binary that decides, or writes, it --
    // it runs even once the ledger recheck has already failed the run.
    assert!(
        finalize.contains(
            "\"$T4_TOOL_python3\" -I scripts/lane-build-release-oracle-3.py \"$RECEIPT_ROOT\""
        ),
        "finalizer validates the evidence root through an unpinned or unisolated interpreter"
    );
    for tool in [
        "cargo",
        "docker",
        "file",
        "jq",
        "python3",
        "rustup",
        "setpriv",
        "sudo",
        "sha256sum",
    ] {
        for indent in ["\n    ", "\n        "] {
            assert!(
                !finalize.contains(&format!("{indent}{tool} ")),
                "receipt_finalize invokes bare {tool} instead of its pinned path"
            );
        }
    }

    // Out-of-repo cargo configs are a TOCTOU: the body is long and the
    // effective cargo home stays writable throughout it. A `[build]`
    // rustc-wrapper or a target linker planted there is honoured by the
    // pinned cargo and overridden by none of the command-local values, so
    // the scan has to run again before the receipt is published.
    assert!(
        finalize.contains("receipt_cargo_config_scan"),
        "finalizer never re-scans for cargo configs planted during the body"
    );
    assert!(
        !release.contains("receipt_refuse_cargo_config"),
        "cargo-config check still exits from inside its helper, so finalization cannot reuse it"
    );
    assert_eq!(
        release.matches("receipt_cargo_config_scan").count(),
        3,
        "cargo-config scan must be one definition with a preflight and a finalization call site"
    );
}

#[test]
fn release_preflight_pins_its_tools_before_the_first_digest() {
    // Every recorded digest must come from the pinned sha256sum, including
    // the driver/checker hashes and the source input ledger.
    let release = read("scripts/build-release.sh");
    let pinned = release
        .find("receipt_pin_tool \"$t4_found\" \"T4_TOOL_$t4_tool\"")
        .expect("preflight pins the nine recorded tools");
    let first_digest = release
        .find("RECEIPT_DRIVER_HASH=$(receipt_digest")
        .expect("preflight digests the driver");
    assert!(
        pinned < first_digest,
        "the first digest runs before the tool-pinning loop, so it resolves sha256sum through PATH"
    );
}

// Shared native expectations preserve the two residual Rust contracts while
// the complete actual-CLI fixture lives in tests/fixtures/release-seal.
fn task11_expected_values(name: &str) -> Vec<String> {
    let mut expected: BTreeMap<String, Vec<String>> =
        serde_json::from_str(&read("tests/fixtures/release-seal/expected.json"))
            .expect("read the shared Task11 expectations");
    expected
        .remove(name)
        .unwrap_or_else(|| panic!("missing Task11 expectation: {name}"))
}

#[test]
fn release_seal_denies_the_caller_path_to_every_reached_command() {
    // Like every other native suite: this ~55 s, ~1000-exec class must not
    // run concurrently with sibling heavy suites (self-inflicted contention).
    let _native_suite_guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_release_seal.py",
            "ReleaseSealTests",
            "ReleaseArtifactLedgerTests",
        ])
        .output()
        .expect("run the complete native release-seal suite");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "release-seal suite: {report}");
    let count = report
        .lines()
        .find_map(|line| {
            line.strip_prefix("Ran ")?
                .split_whitespace()
                .next()?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    assert!(
        count > 0 && !report.contains("skipped="),
        "release-seal suite must run nonempty without skips: {report}"
    );
}

#[test]
fn release_runs_every_python3_in_isolated_mode() {
    // Shadow finding 6's independent carrier: the pinned interpreter was
    // launched without isolated mode, so an external `sitecustomize` or a
    // shadowed module on PYTHONPATH executed inside both capture approval and
    // the inline finalizer. The seal drops those variables; `-I` also refuses
    // them for any invocation that ever runs outside it, and drops the user
    // site directory and the script directory from sys.path as well.
    let release = read("scripts/build-release.sh");
    assert!(
        release.contains("    python3 -I scripts/lane-build-release-oracle-1.py \"$REPORT\""),
        "the --self-test model runner is not isolated"
    );
    let sites: Vec<&str> = release
        .match_indices("T4_TOOL_python3")
        .map(|(at, _)| &release[at..])
        .collect();
    // Eleven since the official journal object gained its map-policy check.
    assert_eq!(
        sites.len(),
        11,
        "the pinned-interpreter call sites moved; re-check each one for -I"
    );
    for site in sites {
        let rest = site
            .strip_prefix("T4_TOOL_python3")
            .and_then(|rest| rest.strip_prefix('"').or(Some(rest)))
            .unwrap();
        assert!(
            rest.starts_with(" -I "),
            "an unisolated pinned python3 invocation: {:?}",
            &site[..site.len().min(90)]
        );
    }
    // The framed checker record names the argv it actually ran.
    assert!(
        release.contains("t4_checker_argv=\"$T4_TOOL_python3 -I scripts/check-capture-evidence.py"),
        "the framed checker argv does not match the isolated invocation"
    );

    // Production mutation caught: removing `-I` from
    // `scripts/verify-attach-e2e.sh:16` must fail this contract. Strip shell
    // comments before checking so documentation does not count as a command;
    // `command -v python3` is a lookup, not an interpreter invocation.
    for path in [
        "scripts/lib.sh",
        "scripts/verify-canaries.sh",
        "scripts/verify-attach-e2e.sh",
        "scripts/verify-discover-containers.sh",
    ] {
        let source = read(path);
        assert_python3_isolated(path, &source).unwrap();
        if path == "scripts/verify-discover-containers.sh" {
            assert_lane14_selected_python_isolated(&source).unwrap();
            for invocation in [
                "\"$LANE14_PYTHON\" -I scripts/prepared-dependency-evidence.py capture \\",
                "\"$LANE14_PYTHON\" -I scripts/prepared-dependency-evidence.py recheck \\",
            ] {
                assert!(
                    source.contains(invocation),
                    "selected Lane 14 Python call is not isolated"
                );
                let unisolated = source.replacen(invocation, &invocation.replace(" -I", ""), 1);
                assert!(
                    assert_lane14_selected_python_isolated(&unisolated).is_err(),
                    "removing isolation from either selected Lane 14 call must fail"
                );
            }
        }
    }
    assert_python3_isolated("lookup", "command -v python3").unwrap();
    assert_python3_isolated("lookup", "LANE14_PYTHON=$(command -v python3) || exit 77").unwrap();
    assert!(
        assert_python3_isolated("compound", "command -v python3; python3 script.py").is_err(),
        "a lookup must not exempt an unisolated execution on the same line"
    );
}

#[test]
fn release_root_with_a_real_tab_is_refused_before_creation() {
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let home = tempfile::tempdir().expect("create release preflight home");
    let bin = task7_tripwire_bin(&campaign.path().join("tripwire.log"));
    let root = campaign.path().join("evidence\troot");
    let output = task7_run_preflight(&repo, Some(home.path()), &bin, &root, &[]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(77),
        "a real tab in the root path must refuse with 77: stderr={stderr:?}"
    );
    assert!(!root.exists(), "the tabbed root was created before refusal");
}

#[test]
fn release_refuses_a_forged_seal_marker() {
    // A caller who merely exports the marker must not skip the seal: the
    // exact-name-set self-check refuses the extra variables it inherited.
    let repo = task7_pristine_driver_repo();
    let campaign = task7_campaign();
    let home = tempfile::tempdir().expect("create forged-marker home");
    let root = campaign.path().join("evidence");
    let mut command = Command::new("/bin/sh");
    command
        .arg(repo.path().join("scripts/build-release.sh"))
        .arg(&root)
        .env("HOME", home.path())
        .env("P11SCOPE_RECEIPT_SEALED", "1");
    for name in TASK7_BUILD_INPUT_VARIABLES {
        command.env_remove(name);
    }
    let output = command
        .output()
        .expect("run the driver with a forged marker");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(77),
        "a forged seal marker must refuse: stderr={stderr:?}"
    );
    assert!(
        stderr.contains("unsealed or forged"),
        "the refusal must name the forged seal: stderr={stderr:?}"
    );
    assert!(
        !root.exists(),
        "the forged marker created an evidence root before refusing"
    );

    // The forgery that matters: a caller who reproduces the seal's shape --
    // a private 0700 directory holding exactly the inventory as symlinks,
    // PATH pointing at it, all four markers set -- but keeps one variable of
    // its own. Only the exact-name-set check separates that from the real
    // seal, and it must refuse before any root exists.
    let forged_bin = campaign.path().join("forged-bin");
    fs::create_dir(&forged_bin).expect("create the forged sealed bin");
    fs::set_permissions(&forged_bin, fs::Permissions::from_mode(0o700)).unwrap();
    for tool in task11_expected_values("tool_inventory") {
        let resolved = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("command -v {tool}"))
            .output()
            .expect("resolve an inventory tool");
        assert!(
            resolved.status.success(),
            "inventory member {tool} is absent from this host's PATH"
        );
        std::os::unix::fs::symlink(
            String::from_utf8_lossy(&resolved.stdout).trim(),
            forged_bin.join(tool),
        )
        .expect("link the forged sealed bin");
    }
    let forged_root = campaign.path().join("forged-evidence");
    let forged = Command::new("/bin/sh")
        .env_clear()
        .arg(repo.path().join("scripts/build-release.sh"))
        .arg(&forged_root)
        .env("PATH", &forged_bin)
        .env("HOME", home.path())
        .env("TMPDIR", campaign.path())
        .env("LC_ALL", "C")
        .env("P11SCOPE_RECEIPT_SEALED", "1")
        .env("P11SCOPE_RECEIPT_SEALED_BIN", &forged_bin)
        .env("P11SCOPE_RECEIPT_CALLER_PATH", "/forged")
        .env("P11SCOPE_RECEIPT_CALLER_ARGV0", "forged")
        .env("PYTHONPATH", "/task11/forged-python")
        .output()
        .expect("run the driver with a reproduced seal plus one extra variable");
    let forged_stderr = String::from_utf8_lossy(&forged.stderr);
    assert_eq!(
        forged.status.code(),
        Some(77),
        "one variable outside the allowlist must refuse: stderr={forged_stderr:?}"
    );
    assert!(
        forged_stderr.contains("unsealed or forged"),
        "the refusal must name the forged seal: stderr={forged_stderr:?}"
    );
    assert!(
        !forged_root.exists(),
        "the forged seal created an evidence root before refusing"
    );
}

#[test]
fn release_pins_its_reached_command_inventory_and_sealed_environment() {
    let release = read("scripts/build-release.sh");
    let expected_inventory = task11_expected_values("tool_inventory");
    let expected_environment = task11_expected_values("sealed_environment");

    let inventory: Vec<&str> = between(&release, "\nRECEIPT_TOOL_INVENTORY='", "'")
        .split_whitespace()
        .collect();
    assert_eq!(
        inventory, expected_inventory,
        "the driver's reached-command inventory drifted from the contract"
    );
    let mut ordered = expected_inventory.clone();
    ordered.sort_unstable();
    assert_eq!(
        ordered, expected_inventory,
        "the inventory must stay in LC_ALL=C order: the seal compares it to `ls -A1` directly"
    );
    assert_eq!(
        between(&release, "\nRECEIPT_SEALED_ENVIRONMENT='", "'")
            .lines()
            .collect::<Vec<_>>(),
        expected_environment,
        "the driver's sealed-environment allowlist drifted from the contract"
    );

    // The seal is built in the unsealed parent, before any root, lock, git,
    // tool, or cargo-config decision -- and after the ten explicit refusals,
    // which stay recognisable named signals rather than becoming a silent drop.
    let bootstrap = between(&release, "\nreceipt_seal_and_reexec() {", "\n}\n");
    let refusal = bootstrap
        .find("echo \"refusing inherited $t4_var\" >&2; exit 77;")
        .expect("the bootstrap refuses each inherited build input by name");
    let reexec = bootstrap
        .find("exec \"$t4_seal_env\" -i")
        .expect("the bootstrap re-execs under an emptied environment");
    assert!(
        refusal < reexec,
        "the inherited-build-input refusals must precede the re-exec"
    );
    let seal = release
        .find("receipt_seal_and_reexec \"$1\"")
        .expect("the driver seals its environment before the receipt chain");
    for later in [
        "\n    receipt_prepare_root \"$1\"",
        "RECEIPT_HEAD=$(git rev-parse HEAD)",
        "RECEIPT_CONFIGS=$(receipt_cargo_config_scan)",
        "\"$T4_TOOL_sudo\" -n true",
    ] {
        assert!(
            seal < release
                .find(later)
                .unwrap_or_else(|| panic!("missing {later}")),
            "the seal must precede {later}"
        );
    }

    // The ledger covers every inventory member, not the nine-name floor.
    assert!(
        release.contains("for t4_tool in $RECEIPT_TOOL_INVENTORY; do"),
        "the tool ledger still walks a hand-maintained name list"
    );
    assert!(
        release.contains("PATH=\"$P11SCOPE_RECEIPT_CALLER_PATH\" command -v"),
        "the ledger never re-resolves the caller's PATH, so a divergence cannot refuse"
    );
    // The nightly closure is rechecked at finalization, so it lives in the
    // ledger the finalizer compares, not in a one-shot preflight block.
    let ledger = between(&release, "\nreceipt_tool_ledger() {", "\n}\n");
    assert!(
        ledger.contains("receipt_nightly_closure || return 1"),
        "the rechecked tool ledger does not bind the nightly closure"
    );
    let ledger = between(&release, "\nreceipt_nightly_closure() {", "\n}\n");
    for row in [
        "toolchain_nightly_cargo",
        "toolchain_nightly_rustc",
        "toolchain_nightly_sysroot",
        "toolchain_nightly_rust_src",
        "toolchain_bpf_linker",
    ] {
        assert!(
            ledger.contains(row),
            "the rechecked tool ledger omits {row}"
        );
    }
    assert!(
        ledger.contains("nightly-2026-05-20"),
        "the ledger does not name the pinned nightly toolchain"
    );
    assert!(
        ledger.contains("receipt_tree_digest \"$t4_src\""),
        "the rust-src closure does not use the typed tree digest"
    );
    assert!(
        ledger.contains("librustc_driver*.so"),
        "the sysroot closure does not require the top-level compiler driver"
    );

    // Complete every fallible cleanup before publishing a successful receipt.
    let finalize = between(
        &release,
        "\nreceipt_finalize() {",
        "\nreceipt_receipt_run() {",
    );
    let status = finalize
        .find("\"$T4_TOOL_mv\" -T -- \"$t4_pending\" \"$RECEIPT_ROOT/status\"")
        .expect("finalization atomically publishes the synchronized status");
    let removal = finalize
        .find("\"$T4_TOOL_rm\" -rf \"$P11SCOPE_RECEIPT_SEALED_BIN\"")
        .expect("finalization removes the sealed bin directory");
    let sync = finalize
        .find("\"$T4_TOOL_sync\" -f \"$t4_pending\"")
        .expect("finalization synchronizes staged status before publication");
    assert!(
        sync < removal && removal < status,
        "status publication must follow synchronization and sealed tool cleanup"
    );
}

#[test]
fn container_provider_streams_are_byte_capped() {
    // A hostile image controls how many bytes the copy step reads. Under the
    // cap succeeds; reaching the cap and an empty stream both refuse, so a
    // truncated archive can never become an attach plan.
    let status = Command::new("sh")
        .args([
            "-c",
            ". scripts/lib.sh; \
             out=$(mktemp) || exit 1; \
             MAX_CONTAINER_TAR_BYTES=64; \
             capped_container_tar \"$out\" printf 'small' 2>/dev/null && \
             ! capped_container_tar \"$out\" sh -c 'head -c 4096 /dev/zero' 2>/dev/null && \
             ! capped_container_tar \"$out\" true 2>/dev/null; \
             result=$?; rm -f \"$out\"; exit $result",
        ])
        .status()
        .expect("exercise the container stream cap");
    assert!(status.success(), "container tar cap rejected its contract");

    // Only the knative lane still copies anything out of a container, because
    // it attaches before the pod exists and the memory scan has nothing to
    // read. Every other container lane discovers by scanning the container's
    // own mapped bytes, so it must not copy a provider at all.
    let path = "scripts/matrix/verify-knative.sh";
    let script = read(path);
    assert!(script.contains("capped_container_tar"), "{path}");
    assert!(!script.contains(". > \"$WORK/provider.tar\""), "{path}");
    for path in [
        "scripts/matrix/verify-docker.sh",
        "scripts/matrix/verify-shared-layer.sh",
        "scripts/matrix/verify-kind-pod.sh",
        "scripts/attach-pod.sh",
    ] {
        let script = read(path);
        for banned in [
            "capped_container_tar",
            "discover_copied_provider",
            "--manifest",
        ] {
            assert!(
                !script.contains(banned),
                "{path} still uses {banned}: the scan reads the container's own memory"
            );
        }
    }
}

#[test]
fn capture_readiness_is_rechecked_after_observer_exit() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
log=$(mktemp)
trap 'rm -f "$log"' EXIT
grep_calls=0
grep() {
    grep_calls=$((grep_calls + 1))
    if [ "$grep_calls" -eq 1 ]; then
        printf '%s\n' 'capture - privacy=aggregate-only' > "$log"
        return 1
    fi
    command grep "$@"
}
kill() { return 1; }
SPID=42
wait_for_capture_ready "$log" aggregate-only metrics
[ "$grep_calls" -eq 2 ]
"#,
        ])
        .output()
        .expect("exercise capture readiness exit race");
    assert!(
        output.status.success(),
        "final readiness recheck failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn capture_readiness_accepts_the_attach_complete_line() {
    // Since cb59e2e the profile/metrics live frame (and its ` - privacy=`
    // marker) is drawn only on a terminal, so an observer logging to a file
    // announces readiness with `capture_ready_line` alone. Lanes without a
    // pty (build-release.sh, verify-attach-e2e.sh) must synchronize on it.
    let ready = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
log=$(mktemp)
trap 'rm -f "$log"' EXIT
printf '%s\n' 'p11scope: discovery: 1 module(s), 68 attach slot(s), scan 8ms, conflicts 0, uncorroborated 0' \
    'p11scope: capturing: 136 probes attached; stop with Ctrl-C' > "$log"
wait_for_capture_ready "$log" aggregate-only metrics
"#,
        ])
        .output()
        .expect("exercise attach-complete readiness");
    assert!(
        ready.status.success(),
        "attach-complete line is not readiness: {}",
        String::from_utf8_lossy(&ready.stderr)
    );
    // Discovery alone is not readiness: an observer that exits before it
    // attaches still fails the barrier.
    let not_ready = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
log=$(mktemp)
trap 'rm -f "$log"' EXIT
printf '%s\n' 'p11scope: discovery: 1 module(s), 68 attach slot(s), scan 8ms, conflicts 0, uncorroborated 0' > "$log"
kill() { return 1; }
SPID=42
wait_for_capture_ready "$log" aggregate-only metrics
"#,
        ])
        .output()
        .expect("exercise discovery-only readiness");
    assert!(
        !not_ready.status.success(),
        "a discovery-only log passed the readiness barrier"
    );
}

#[test]
fn container_manifest_rewrite_refuses_escapes_and_rewrites_paths() {
    // Discovery runs on a host copy of the container's provider directory, so
    // every attach path must be rewritten into the container's mount view --
    // and a path that escapes the copy must never become an attach plan.
    let status = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
root=$(mktemp -d) || exit 1
trap 'rm -rf "$root"' EXIT
mkdir "$root/copy"
: > "$root/copy/provider.so"
: > "$root/copy/dep.so"
: > "$root/escape.so"
manifest() {
    printf '{"schema":"p11scope-manifest/5","module_path":"%s","objects":[{"id":0,"path":"%s"},{"id":1,"path":"%s"}]}\n' \
        "$root/copy/provider.so" "$root/copy/provider.so" "$1" > "$root/in.json"
}
manifest "$root/copy/dep.so"
rewrite_container_manifest "$root/in.json" "$root/out.json" "$root/copy" /proc/42/root/usr/lib
grep -Fq '"module_path": "/proc/42/root/usr/lib/provider.so"' "$root/out.json"
grep -Fq '"path": "/proc/42/root/usr/lib/dep.so"' "$root/out.json"
# set -e ignores a `!`-negated command, so every refusal is an explicit branch.
if grep -Fq "$root/copy" "$root/out.json"; then echo "copy path leaked"; exit 1; fi
manifest "$root/copy/../escape.so"
if rewrite_container_manifest "$root/in.json" "$root/bad.json" "$root/copy" /proc/42/root/usr/lib 2>/dev/null; then echo "escape accepted"; exit 1; fi
printf '{"schema":"p11scope-manifest/3","module_path":"x","objects":[]}\n' > "$root/in.json"
if rewrite_container_manifest "$root/in.json" "$root/bad.json" "$root/copy" /proc/42/root/usr/lib 2>/dev/null; then echo "schema v3 accepted"; exit 1; fi
"#,
        ])
        .status()
        .expect("exercise the container manifest rewrite");
    assert!(
        status.success(),
        "container manifest rewrite broke its contract"
    );
}

#[test]
fn pidfd_signal_is_bound_to_recorded_identity() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
sleep 30 & pinned_pid=$!
trap 'kill -KILL "$pinned_pid" 2>/dev/null || true; wait "$pinned_pid" 2>/dev/null || true' EXIT
pinned_start=$(process_starttime "$pinned_pid")
pinned_sid=$(process_session_id "$pinned_pid")
if signal_verified_process TERM "$pinned_pid" "$((pinned_start + 1))" 2>/dev/null; then
    exit 1
fi
if signal_verified_process TERM "$pinned_pid" "$pinned_start" "$((pinned_sid + 1))" 2>/dev/null; then
    exit 1
fi
kill -0 "$pinned_pid"
signal_verified_process STOP "$pinned_pid" "$pinned_start" "$pinned_sid"
attempt=0
while [ "$attempt" -lt 100 ]; do
    state=$(awk '$1 == "State:" { print $2; exit }' "/proc/$pinned_pid/status")
    [ "$state" = T ] && break
    attempt=$((attempt + 1))
    sleep 0.01
done
[ "$state" = T ]
signal_verified_process CONT "$pinned_pid" "$pinned_start" "$pinned_sid"
signal_verified_process TERM "$pinned_pid" "$pinned_start" "$pinned_sid"
if wait "$pinned_pid"; then exit 1; else status=$?; fi
[ "$status" -eq 143 ]
pinned_pid=
trap - EXIT
"#,
        ])
        .output()
        .expect("exercise pidfd identity signal helper");
    assert!(
        output.status.success(),
        "pidfd helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn body_signal_reaches_the_pinned_leader_before_session_inventory() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let signal = between(
        &gate,
        "lane13_signal_body_group() {",
        "\n\nlane13_outer_terminal_failure() {",
    );
    let directory = tempfile::tempdir().expect("temporary body-signal directory");
    let script = directory.path().join("body-signal.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
LANE13_BODY_PID=41
LANE13_BODY_STARTTIME=42
LANE13_BODY_SID=41
process_matches_session() {{ return 0; }}
process_matches_starttime() {{ return 0; }}
signal_verified_process() {{ printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >> {signals}; }}
snapshot_user_process_session() {{ return 1; }}
lane13_signal_body_group() {{{signal}
set +e
lane13_signal_body_group TERM
status=$?
set -e
[ "$status" -ne 0 ]
grep -Fqx 'TERM 41 42 41' {signals}
"#,
            signal = signal,
            signals = directory.path().join("signals").display(),
        ),
    )
    .expect("write body-signal regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise body signal before inventory");
    assert!(
        output.status.success(),
        "body leader was not signalled first: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn body_signal_never_authorizes_a_reused_sid_without_its_recorded_leader() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let signal = between(
        &gate,
        "lane13_signal_body_group() {",
        "\n\nlane13_outer_terminal_failure() {",
    );
    let directory = tempfile::tempdir().expect("temporary reused-SID directory");
    let script = directory.path().join("reused-sid.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
LANE13_BODY_PID=41
LANE13_BODY_STARTTIME=42
LANE13_BODY_SID=41
process_matches_session() {{ return 1; }}
process_matches_starttime() {{ return 1; }}
signal_verified_process() {{ printf '%s %s %s %s\n' "$1" "$2" "$3" "${{4-}}" >> {signals}; }}
snapshot_user_process_session() {{ printf '%s\n' '[{{"pid":999993,"starttime":100,"ppid":1,"pgid":999993,"sid":41,"exe_sha256":"foreign","argv":["foreign"]}}]'; }}
lane13_signal_body_group() {{{signal}
set +e
lane13_signal_body_group TERM
status=$?
set -e
[ "$status" -ne 0 ]
[ ! -e {signals} ]
"#,
            signal = signal,
            signals = directory.path().join("signals").display(),
        ),
    )
    .expect("write reused-SID regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise body SID authorization");
    assert!(
        output.status.success(),
        "body signal authorized a reused SID: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn subset_oracle_requires_independent_calls_and_clean_capture() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_subset_oracle.py",
            "SubsetOracleTests",
        ],
    );
}

#[test]
fn loss_share_measure_oracle_pins_trace_burst_capacity_and_window() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_loss_share_measure.py",
            "-v",
            "TraceStreamTests",
            "BurstParseTests",
            "EventPathTests",
            "RingBytesTests",
            "TraceMatchTests",
            "WindowValidityTests",
            "LoadavgTests",
            "SchedulingEvidenceCheckTests",
            "LossAttributionTests",
            "CancelProbeTests",
        ],
    );
}

#[test]
fn audit_oracle_regressions_pin_owned_coverage_and_phase_timers() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_audit_oracle.py",
            "-v",
            "OwnedCoverageTests",
            "PhaseTimerTests",
        ],
    );
}

#[test]
fn native_helper_suite_recorded_launcher_requires_authenticated_generations_and_bounded_cleanup() {
    run_native_python_suite(
        "tests/python/test_root_recorded_launcher.py",
        "RecordedLauncherTests",
    );
}

#[test]
fn owned_process_group_native_cases_preserve_bounded_authenticated_cleanup() {
    let cases = ["OwnedProcessGroupTests"];
    let mut args = vec!["-I", "tests/python/test_owned_process_group.py", "-v"];
    args.extend(cases);
    run_ok("python3", &args);
}

#[test]
fn native_helper_suite_abi_routing_driver_preserves_runtime_ownership_and_failure_evidence() {
    let shell = read("tests/shell/test_abi_routing_driver.sh");
    assert!(
        !shell.contains("test_prepared_abi_driver.py"),
        "the ABI shell lifecycle suite must not embed the prepared ABI Python suite"
    );
    let _native_suite_guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // SLACK hang guard for the whole shell suite; the 2 s forced-cleanup
    // grace stays literal.
    let bound = slack_timeout(40);
    let output = run_ok(
        "timeout",
        &[
            "--signal=TERM",
            "--kill-after=2",
            &bound,
            "sh",
            "tests/shell/test_abi_routing_driver.sh",
        ],
    );
    assert!(
        output.lines().any(|line| {
            line == "PASS: abi-routing production-path driver custody and launcher behavior"
        }),
        "the ABI shell lifecycle suite must emit its explicit PASS marker: {output}"
    );
}

#[test]
fn abi_routing_example_prepares_unowned_identity_before_either_attach() {
    let attach = read("src/attach.rs");
    let example = read("examples/abi-routing.rs");
    assert_abi_routing_identity_contract(&attach, &example).unwrap();

    let swallowed = attach.replacen(
        "    prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD)\n",
        "    let _ = prepare_identity(ebpf, &Scope::Pid(pid.get()), None, LOADER_GATE_BUILD);\n    Ok(())\n",
        1,
    );
    assert_ne!(attach, swallowed, "swallowed-error mutation must apply");
    assert!(
        assert_abi_routing_identity_contract(&swallowed, &example).is_err(),
        "qualification identity wrapper must return preparation failures"
    );

    let preparation = "    p11scope::attach::prepare_qualification_identity(&mut ebpf, child_pid)\n        .context(\"preparing qualification identity maps\")?;\n";
    let omitted = example.replacen(preparation, "", 1);
    assert_ne!(example, omitted, "omitted-preparation mutation must apply");
    assert!(
        assert_abi_routing_identity_contract(&attach, &omitted).is_err(),
        "ABI-routing must prepare identity maps"
    );

    let late = omitted.replacen(
        "    runtime.entry_link = Some((spec.entry, entry_link));\n",
        &format!("    runtime.entry_link = Some((spec.entry, entry_link));\n{preparation}"),
        1,
    );
    assert_ne!(omitted, late, "late-preparation mutation must apply");
    assert!(
        assert_abi_routing_identity_contract(&attach, &late).is_err(),
        "ABI-routing identity preparation must precede both attachments"
    );
}

#[test]
fn native_helper_suite_prepared_abi_driver_binds_admission_build_handoff_and_finalization() {
    run_native_python_suite(
        "tests/python/test_prepared_abi_driver.py",
        "PreparedAbiDriverTests",
    );
}

#[test]
fn ia32_lifecycle_native_cases_preserve_owned_launch_and_cleanup() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_ia32_lifecycle.py",
            "Ia32LifecycleTests",
        ],
    );
}

#[test]
fn oracle_lifecycle_uses_owned_bounded_cleanup_and_failure_receipts() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_oracle_lifecycle.py",
            "OracleLifecycleTests",
        ],
    );
}

#[test]
fn user_process_session_snapshot_only_tolerates_initial_disappearance() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_process_session_snapshot.py",
            "ProcessSessionSnapshotTests",
        ],
    );
}

#[test]
fn user_process_session_snapshot_dying_members() {
    run_ok(
        "python3",
        &[
            "-I",
            "tests/python/test_process_session_dying_members.py",
            "DyingMemberSnapshotTests",
        ],
    );
}

#[test]
fn snapshot_omits_a_zombie_member_and_lists_the_live_leader() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
launch_user_recorded_process_group "$work/leader.pid" "$work/leader.log" \
    sh -c 'sleep 0.2 & echo $! > "$1/zombie.pid"; exec sleep 30' sh "$work"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
attempt=0
while [ ! -s "$work/zombie.pid" ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "zombie pid file never appeared" >&2; exit 1; }
    sleep 0.05
done
zombie=$(cat "$work/zombie.pid")
attempt=0
while [ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$zombie/status")" != Z ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "child never became a zombie" >&2; exit 1; }
    sleep 0.05
done
snapshot_user_process_session "$sid" > "$work/members.json"
python3 - "$work/members.json" "$leader" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(members) == 1, members
assert members[0]["pid"] == int(sys.argv[2])
assert members[0]["argv"] == ["sleep", "30"]
assert set(members[0]) == {"pid", "starttime", "ppid", "pgid", "sid", "exe_sha256", "argv"}
PY
[ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$zombie/status")" = Z ]
kill -KILL "$leader"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
leader=
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$sid")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.05
done
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
trap - EXIT
rm -rf "$work"
"#,
        ])
        .output()
        .expect("exercise zombie-member snapshot");
    assert!(
        output.status.success(),
        "zombie-member snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// The zombie-member snapshot with a gated pidfile writer: the writer
// publishes zombie.pid only after the reader creates the gate, so a read
// without a wait fails deterministically with the CI signature (cat ENOENT
// on zombie.pid, ci 43404056467). The gate precedes the fork: the loop's
// own foreground sleeps would reap the zombie before the exec. The launcher
// records leader.pid before it
// execs the child, so launch return never synchronizes with the child's own
// pidfile write; the wait below (the live-member sibling's pattern) is that
// synchronization point. This twin pins that the snapshot oracle holds even
// when the writer runs late.
#[test]
fn snapshot_tolerates_a_delayed_zombie_pidfile() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
launch_user_recorded_process_group "$work/leader.pid" "$work/leader.log" \
    sh -c 'until [ -e "$1/gate" ]; do sleep 0.05; done; sleep 0.2 & echo $! > "$1/zombie.pid"; exec sleep 30' sh "$work"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
: > "$work/gate"
attempt=0
while [ ! -s "$work/zombie.pid" ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "zombie pid file never appeared" >&2; exit 1; }
    sleep 0.05
done
zombie=$(cat "$work/zombie.pid")
attempt=0
while [ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$zombie/status")" != Z ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "child never became a zombie" >&2; exit 1; }
    sleep 0.05
done
snapshot_user_process_session "$sid" > "$work/members.json"
python3 - "$work/members.json" "$leader" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(members) == 1, members
assert members[0]["pid"] == int(sys.argv[2])
assert members[0]["argv"] == ["sleep", "30"]
assert set(members[0]) == {"pid", "starttime", "ppid", "pgid", "sid", "exe_sha256", "argv"}
PY
[ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$zombie/status")" = Z ]
kill -KILL "$leader"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
leader=
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$sid")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.05
done
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
trap - EXIT
rm -rf "$work"
"#,
        ])
        .output()
        .expect("exercise delayed-pidfile zombie-member snapshot");
    assert!(
        output.status.success(),
        "delayed-pidfile zombie-member snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_lists_live_members_with_exact_argv() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
sleeper=
trap 'for victim in "$leader" "$sleeper"; do [ -n "$victim" ] && kill -KILL "$victim" 2>/dev/null || true; done; rm -rf "$work"' EXIT
launch_user_recorded_process_group "$work/leader.pid" "$work/leader.log" \
    sh -c 'sleep 30 & echo $! > "$1/sleeper.pid"; wait' sh "$work"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
attempt=0
while [ ! -s "$work/sleeper.pid" ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "sleeper pid file never appeared" >&2; exit 1; }
    sleep 0.05
done
sleeper=$(cat "$work/sleeper.pid")
snapshot_user_process_session "$sid" > "$work/members.json"
python3 - "$work/members.json" "$leader" "$sleeper" <<'PY'
import json
import re
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
leader, sleeper = int(sys.argv[2]), int(sys.argv[3])
assert len(members) == 2, members
by_pid = {member["pid"]: member for member in members}
assert set(by_pid) == {leader, sleeper}
for member in members:
    assert set(member) == {"pid", "starttime", "ppid", "pgid", "sid", "exe_sha256", "argv"}
    assert member["pgid"] == leader and member["sid"] == leader
    assert re.fullmatch(r"[0-9a-f]{64}", member["exe_sha256"])
assert by_pid[sleeper]["argv"] == ["sleep", "30"]
assert by_pid[leader]["argv"][0:2] == ["sh", "-c"]
assert len(by_pid[leader]["argv"]) == 5
assert by_pid[leader]["exe_sha256"] != by_pid[sleeper]["exe_sha256"]
PY
kill -TERM "$sleeper"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
leader=
sleeper=
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$sid")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.05
done
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
trap - EXIT
rm -rf "$work"
"#,
        ])
        .output()
        .expect("exercise live-member snapshot");
    assert!(
        output.status.success(),
        "live-member snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_never_omits_a_live_execing_member_and_still_fails() {
    let directory = tempfile::tempdir().expect("temporary exec-race directory");
    let script = directory.path().join("exec-race.sh");
    let exec_a = directory.path().join("exec_a.py");
    let exec_b = directory.path().join("exec_b.py");
    fs::write(
        &exec_a,
        format!(
            "import os\nimport sys\nos.execv(sys.executable, [\"python3\", \"{}\", \"marker-b\"])\n",
            exec_b.display(),
        ),
    )
    .expect("write exec-a leg");
    fs::write(
        &exec_b,
        format!(
            "import os\nimport sys\nos.execv(sys.executable, [\"python3\", \"{}\", \"marker-a\"])\n",
            exec_a.display(),
        ),
    )
    .expect("write exec-b leg");
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
. scripts/lib.sh
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; fi' EXIT
launch_user_recorded_process_group "$WORK/leader.pid" "$WORK/leader.log" \
    python3 "$WORK/exec_a.py"
leader=$USER_PROCESS_PID
starttime=$USER_PROCESS_STARTTIME
sid=$USER_PROCESS_SID
attempt=0
while ! tr '\0' ' ' < "/proc/$leader/cmdline" 2>/dev/null | grep -Fq marker; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "leader never started execing" >&2; exit 1; }
    sleep 0.05
done
failures=0
successes=0
attempt=0
while [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    if snapshot_user_process_session "$sid" > "$WORK/members.json"; then
        successes=$((successes + 1))
        python3 - "$WORK/members.json" "$leader" "$starttime" "$WORK" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
leader, starttime, work = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
assert len(members) == 1, members
member = members[0]
assert (member["pid"], member["starttime"], member["sid"]) == (leader, starttime, leader)
shapes = (
    ["python3", work + "/exec_a.py", "marker-a"],
    ["python3", work + "/exec_b.py", "marker-b"],
)
assert member["argv"] in shapes, member["argv"]
PY
    else
        failures=$((failures + 1))
    fi
done
[ "$failures" -ge 1 ]
[ "$successes" -ge 1 ]
process_matches_starttime "$leader" "$starttime"
kill -KILL "$leader"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
leader=
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$sid")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.05
done
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
trap - EXIT
"#,
    )
    .expect("write exec-race script");
    // SLACK hang guard: the script's own waits are event-driven or bounded,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(30);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .env("WORK", directory.path())
        .output()
        .expect("exercise exec-race snapshot");
    assert!(
        output.status.success(),
        "exec-race snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_fails_for_zombie_leader_with_live_thread() {
    let directory = tempfile::tempdir().expect("temporary thread-group directory");
    let script = directory.path().join("thread-group.sh");
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; wait "$leader" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
cat > "$work/thread-leader.c" <<'C'
#include <pthread.h>
#include <unistd.h>
static void *sleeper(void *arg) {
    (void)arg;
    sleep(30);
    return NULL;
}
int main(void) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, sleeper, NULL) != 0) return 1;
    sleep(1);
    pthread_exit(NULL);
    return 0;
}
C
cc -pthread -O2 -o "$work/thread-leader" "$work/thread-leader.c"
launch_user_recorded_process_group "$work/leader.pid" "$work/leader.log" "$work/thread-leader"
leader=$USER_PROCESS_PID
sid=$USER_PROCESS_SID
attempt=0
while :; do
    tgid_state=$(awk '$1 == "State:" { print $2; exit }' "/proc/$leader/status")
    task_count=$(ls -d "/proc/$leader/task/"[0-9]* 2>/dev/null | wc -l)
    live_tasks=$(for task in "/proc/$leader/task/"[0-9]*; do awk '$1 == "State:" { print $2; exit }' "$task/status" 2>/dev/null; done | grep -Ev '^(Z|X|x)$' | wc -l)
    [ "$tgid_state" = Z ] && [ "$task_count" = 2 ] && [ "$live_tasks" = 1 ] && break
    attempt=$((attempt + 1))
    [ "$attempt" -lt 100 ] || { echo "thread-group never reached zombie-leader/live-thread state" >&2; exit 1; }
    sleep 0.05
done
python3 -c 'import sys; open(f"/proc/{sys.argv[1]}/exe", "rb")' "$leader" 2>/dev/null && { echo "zombie leader exe unexpectedly readable" >&2; exit 1; } || true
if snapshot_user_process_session "$sid" > "$work/members.json" 2> "$work/snapshot.err"; then
    echo "snapshot unexpectedly succeeded for zombie leader with live thread" >&2
    cat "$work/members.json" >&2
    exit 1
fi
[ "$(cat "$work/members.json")" != "[]" ]
grep -Fq "cannot close process-group member $leader" "$work/snapshot.err"
[ "$(awk '$1 == "State:" { print $2; exit }' "/proc/$leader/status")" = Z ]
live_after=$(for task in "/proc/$leader/task/"[0-9]*; do awk '$1 == "State:" { print $2; exit }' "$task/status" 2>/dev/null; done | grep -Ev '^(Z|X|x)$' | wc -l)
[ "$live_after" = 1 ]
kill -KILL "$leader"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
leader=
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$sid")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.05
done
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
trap - EXIT
rm -rf "$work"
"#,
    )
    .expect("write thread-group script");
    // SLACK hang guard: the script's own waits are event-driven or bounded,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(20);
    let output = Command::new("timeout")
        .args(["--kill-after=2s", bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise thread-group snapshot");
    assert!(
        output.status.success(),
        "thread-group snapshot failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn user_process_session_lifecycle_is_identity_pinned() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
. scripts/lib.sh
work=$(mktemp -d)
leader=
trap 'if [ -n "$leader" ]; then kill -KILL "$leader" 2>/dev/null || true; wait "$leader" 2>/dev/null || true; fi; rm -rf "$work"' EXIT
launch_user_recorded_process_group "$work/portforward.pid" "$work/portforward.log" \
    sh -c 'trap "" TERM; sleep 30 & wait'
leader=$USER_PROCESS_PID
[ "$USER_PROCESS_LAUNCH_PID" = "$leader" ]
[ "$USER_PROCESS_PGID" = "$leader" ]
[ "$USER_PROCESS_SID" = "$leader" ]
env | grep -Fqx "USER_PROCESS_SID=$leader"
python3 - "$work/portforward.pid" "$leader" "$USER_PROCESS_STARTTIME" <<'PY'
import json
import sys

record = json.load(open(sys.argv[1], encoding="utf-8"))
assert record["pid"] == int(sys.argv[2])
assert record["starttime"] == int(sys.argv[3])
assert set(record) == {"pid", "starttime", "pgid", "sid", "argv"}
assert record["pid"] == record["pgid"] == record["sid"]
assert record["argv"] == ["sh", "-c", 'trap "" TERM; sleep 30 & wait']
PY
# The leader record appears before its background child is forked, so a
# snapshot taken immediately can see one member instead of two. Wait
# (bounded) for the child to join before the exact assertions below; if
# it never does, those assertions still fail with their full output.
snapshot_attempt=0
while [ "$snapshot_attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$USER_PROCESS_SID" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" = "2" ] && break
    snapshot_attempt=$((snapshot_attempt + 1))
    sleep 0.1
done
snapshot_user_process_session "$USER_PROCESS_SID" > "$work/ready.json"
python3 - "$work/ready.json" "$leader" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(members) == 2
assert {member["pgid"] for member in members} == {int(sys.argv[2])}
assert {member["sid"] for member in members} == {int(sys.argv[2])}
assert any(member["pid"] == int(sys.argv[2]) for member in members)
assert all(member["exe_sha256"] and isinstance(member["argv"], list) for member in members)
PY
if signal_verified_process TERM "$leader" "$((USER_PROCESS_STARTTIME + 1))" 2>/dev/null; then
    exit 1
fi
kill -0 "$leader"
signal_verified_process TERM "$leader" "$USER_PROCESS_STARTTIME"
sleep 0.05
kill -0 "$leader"
signal_verified_process KILL "$leader" "$USER_PROCESS_STARTTIME"
if wait "$USER_PROCESS_LAUNCH_PID"; then exit 1; else status=$?; fi
[ "$status" -eq 137 ]
leader=
snapshot_user_process_session "$USER_PROCESS_SID" > "$work/after-leader.json"
python3 - "$work/after-leader.json" <<'PY' | while read -r pid starttime; do
import json
import sys

for member in json.load(open(sys.argv[1], encoding="utf-8")):
    print(member["pid"], member["starttime"])
PY
    signal_verified_process KILL "$pid" "$starttime"
done
attempt=0
while [ "$attempt" -lt 100 ]; do
    [ "$(snapshot_user_process_session "$USER_PROCESS_SID")" = "[]" ] && break
    attempt=$((attempt + 1))
    sleep 0.01
done
[ "$(snapshot_user_process_session "$USER_PROCESS_SID")" = "[]" ]
trap - EXIT
rm -rf "$work"
"#,
        ])
        .output()
        .expect("exercise user process-group lifecycle helpers");
    assert!(
        output.status.success(),
        "user process-group lifecycle failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn failed_user_process_group_validation_never_reauthorizes_a_pid() {
    let output = Command::new("sh")
        .args([
            "-c",
            r#"
set -eu
real_python=$(command -v python3)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3() {
    if [ "$1" = -I ] && [ "$2" = scripts/lane-lib-oracle-3.py ]; then
        case ${4-} in
            ''|*[!0-9]*) command "$real_python" "$@"; return ;;
        esac
        "$real_python" -I - "$3" <<'PY'
import json
import sys

path = sys.argv[1]
record = json.load(open(path, encoding="utf-8"))
record["starttime"] += 1
open(path, "w", encoding="utf-8").write(json.dumps(record) + "\n")
PY
    fi
    command "$real_python" "$@"
}
. scripts/lib.sh
# Bounded poll (200 x 50ms): the child below always exits (done file appears,
# work dir is removed, or its own 200 x 50ms bound), so a slow host delays but
# never hangs this capture behind the background launcher subshell's wait.
if launch_user_recorded_process_group "$work/identity.json" "$work/child.log" \
    sh -c '(sleep 0.2; : > "$1") & trap "printf killed; exit 9" TERM; n=0; while [ ! -e "$1" ] && [ -d "${1%/*}" ] && [ "$n" -lt 200 ]; do n=$((n + 1)); sleep 0.05; done; [ -e "$1" ] && printf survived' \
    sh "$work/done"; then
    exit 1
fi
attempt=0
while [ "$attempt" -lt 200 ]; do
    grep -Fqx survived "$work/child.log" 2>/dev/null && break
    attempt=$((attempt + 1))
    sleep 0.05
done
grep -Fqx survived "$work/child.log"
"#,
        ])
        .output()
        .expect("exercise failed process-group validation");
    assert!(
        output.status.success(),
        "failed process-group validation signalled a new identity: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_port_forward_snapshot_requires_authenticated_identity() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let validator = between(
        &gate,
        "lane13_validate_port_forward_snapshot() {",
        "\nlane13_preserve_diagnostics() {",
    )
    .trim_end()
    .strip_suffix('}')
    .expect("port-forward snapshot validator closing brace");
    let directory = tempfile::tempdir().expect("temporary snapshot fixture directory");
    let ordinary = directory.path().join("ordinary.json");
    fs::write(
        &ordinary,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write ordinary snapshot fixture");
    let snap = directory.path().join("snap.json");
    fs::write(
        &snap,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","argv":["/snap/kubectl/3833/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write Snap snapshot fixture");
    let wrong_digest = directory.path().join("wrong-digest.json");
    fs::write(
        &wrong_digest,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","argv":["/snap/kubectl/3833/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write wrong-digest fixture");
    let another_revision = directory.path().join("another-revision.json");
    fs::write(
        &another_revision,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","argv":["/snap/kubectl/4000/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write another-revision fixture");
    let tmp = directory.path().join("tmp.json");
    fs::write(
        &tmp,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["/tmp/kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write temporary-path fixture");
    let altered_tail = directory.path().join("altered-tail.json");
    fs::write(
        &altered_tail,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:81"]}]"#,
    )
    .expect("write altered-tail fixture");
    let extra_member = directory.path().join("extra-member.json");
    fs::write(
        &extra_member,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]},{"pid":999992,"starttime":101,"ppid":999991,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["child"]}]"#,
    )
    .expect("write extra-member fixture");
    let changed_pid = directory.path().join("changed-pid.json");
    fs::write(
        &changed_pid,
        r#"[{"pid":999992,"starttime":100,"ppid":1,"pgid":999992,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write changed-PID fixture");
    let changed_starttime = directory.path().join("changed-starttime.json");
    fs::write(
        &changed_starttime,
        r#"[{"pid":999991,"starttime":101,"ppid":1,"pgid":999991,"sid":41,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write changed-starttime fixture");
    let changed_sid = directory.path().join("changed-sid.json");
    fs::write(
        &changed_sid,
        r#"[{"pid":999991,"starttime":100,"ppid":1,"pgid":999991,"sid":42,"exe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","argv":["kubectl","port-forward","-n","kourier-system","svc/kourier-internal","31234:80"]}]"#,
    )
    .expect("write changed-SID fixture");
    let script = directory.path().join("snapshot-contract.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
lane13_validate_port_forward_snapshot() {{{validator}
}}
run() {{
    fixture=$1
    expected_status=$2
    expected_argv0=$3
    expected_digest=$4
    leader_pid=$5
    leader_starttime=$6
    leader_sid=$7
    set +e
    lane13_validate_port_forward_snapshot "$fixture" "$leader_pid" "$leader_starttime" "$leader_sid" "$expected_argv0" "$expected_digest" 31234
    actual_status=$?
    set -e
    [ "$actual_status" -eq "$expected_status" ]
}}
ordinary_digest=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
snap_digest=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
run {ordinary} 0 kubectl "$ordinary_digest" 999991 100 41
run {snap} 0 /snap/kubectl/3833/kubectl "$snap_digest" 999991 100 41
run {wrong_digest} 1 /snap/kubectl/3833/kubectl "$snap_digest" 999991 100 41
run {another_revision} 1 /snap/kubectl/3833/kubectl "$snap_digest" 999991 100 41
run {tmp} 1 kubectl "$ordinary_digest" 999991 100 41
run {altered_tail} 1 kubectl "$ordinary_digest" 999991 100 41
run {extra_member} 1 kubectl "$ordinary_digest" 999991 100 41
run {changed_pid} 1 kubectl "$ordinary_digest" 999991 100 41
run {changed_starttime} 1 kubectl "$ordinary_digest" 999991 100 41
run {changed_sid} 1 kubectl "$ordinary_digest" 999991 100 41
"#,
            validator = validator,
            ordinary = ordinary.display(),
            snap = snap.display(),
            wrong_digest = wrong_digest.display(),
            another_revision = another_revision.display(),
            tmp = tmp.display(),
            altered_tail = altered_tail.display(),
            extra_member = extra_member.display(),
            changed_pid = changed_pid.display(),
            changed_starttime = changed_starttime.display(),
            changed_sid = changed_sid.display(),
        ),
    )
    .expect("write snapshot contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise port-forward snapshot validator");
    assert!(
        output.status.success(),
        "snapshot validator contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_port_forward_resolver_binds_launch_and_validator() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let resolver = between(
        &gate,
        "lane13_resolve_port_forward() {",
        "\nlane13_validate_port_forward_snapshot() {",
    )
    .trim_end()
    .strip_suffix('}')
    .expect("port-forward resolver closing brace");
    let launch_binding = between(
        &gate,
        "lane13_resolve_port_forward\nset +e\n",
        "pf_launch_status=$?",
    );
    let validator_binding = between(
        &gate,
        "lane13_validate_port_forward_snapshot \"$PF_GROUP_SNAPSHOT\"",
        "\nprocess_matches_starttime",
    );
    let directory = tempfile::tempdir().expect("temporary resolver fixture directory");
    let calls = directory.path().join("calls");
    fs::create_dir(&calls).expect("create resolver call directory");
    let script = directory.path().join("resolver-contract.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={work}
CALLS={calls}
SNAP_PATH=/snap/kubectl/3833/kubectl
RESOLUTION=
PF_COMMAND=
PF_EXPECTED_ARGV0=
PF_EXPECTED_EXE_SHA256=
lane13_sha256() {{
    case "$1" in
        /tmp/ordinary-kubectl) printf '%s\n' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
        "$SNAP_PATH") printf '%s\n' bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ;;
        *) return 1 ;;
    esac
}}
command() {{
    case "$1:$RESOLUTION" in
        -v:ordinary) printf '%s\n' /tmp/ordinary-kubectl ;;
        -v:snap|-v:snap-invalid) printf '%s\n' /snap/bin/kubectl ;;
        *) return 1 ;;
    esac
}}
readlink() {{
    case "$RESOLUTION" in
        ordinary) printf '%s\n' /tmp/ordinary-kubectl ;;
        snap) printf '%s\n' "$SNAP_PATH" ;;
        snap-invalid) printf '%s\n' /snap/kubectl/not-a-revision/kubectl ;;
        *) return 1 ;;
    esac
}}
test() {{
    case "$1:$2" in
        -f:/tmp/ordinary-kubectl|-f:$SNAP_PATH) return 0 ;;
        -L:*) return 1 ;;
        *) return 1 ;;
    esac
}}
lane13_resolve_port_forward() {{{resolver}
}}
assert() {{
    expected=$1
    actual=$2
    case "$actual" in
        "$expected") ;;
        *) echo "assertion failed: expected=$expected actual=$actual" >&2; exit 1 ;;
    esac
}}
resolve() {{
    RESOLUTION=$1
    set +e
    lane13_resolve_port_forward
    status=$?
    set -e
    assert "$2" "$status"
}}
resolve ordinary 0
assert kubectl "$PF_COMMAND"
assert kubectl "$PF_EXPECTED_ARGV0"
assert aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "$PF_EXPECTED_EXE_SHA256"
resolve snap 0
assert /snap/bin/kubectl "$PF_COMMAND"
assert "$SNAP_PATH" "$PF_EXPECTED_ARGV0"
assert bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb "$PF_EXPECTED_EXE_SHA256"
snap_argv0=$PF_EXPECTED_ARGV0
snap_digest=$PF_EXPECTED_EXE_SHA256
resolve snap-invalid 1
launch_user_recorded_process_group() {{ printf '%s\n' "$*" > "$CALLS/launch"; }}
PORT=31234
{launch_binding}
assert "$WORK/portforward.pid $WORK/portforward.log /snap/bin/kubectl port-forward -n kourier-system svc/kourier-internal 31234:80" "$(cat "$CALLS/launch")"
lane13_validate_port_forward_snapshot() {{ printf '%s\n' "$*" > "$CALLS/validator"; }}
PF_GROUP_SNAPSHOT=$WORK/portforward.group.before.json
PF_PID=999991
PF_STARTTIME=100
PF_SID=41
PF_EXPECTED_ARGV0=$snap_argv0
PF_EXPECTED_EXE_SHA256=$snap_digest
lane13_validate_port_forward_snapshot "$PF_GROUP_SNAPSHOT"{validator_binding}
assert "$PF_GROUP_SNAPSHOT 999991 100 41 $snap_argv0 $snap_digest 31234" "$(cat "$CALLS/validator")"
"#,
            work = directory.path().display(),
            calls = calls.display(),
            resolver = resolver,
            launch_binding = launch_binding,
            validator_binding = validator_binding,
        ),
    )
    .expect("write resolver contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise resolver and binding contract");
    assert!(
        output.status.success(),
        "resolver and binding contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_never_signals_a_member_absent_from_its_authorization_snapshot() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {");
    let terminate = terminate
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary lifecycle test directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
PF_LAUNCH_PID=
sleep 0.01 & PF_LAUNCH_PID=$!
PF_PID=999991
PF_STARTTIME=10
PF_PGID=20
PF_SID=30
PF_GROUP_SNAPSHOT=
match_live=1
snapshot_count=0
process_matches_starttime() {{ [ "$match_live" -eq 1 ]; }}
signal_verified_process() {{
    printf '%s %s %s\n' "$1" "$2" "$3" >> "$WORK/signals"
    [ "$1" != TERM ] || match_live=0
}}
snapshot_user_process_session() {{
    snapshot_count=$((snapshot_count + 1))
    if [ "$snapshot_count" -eq 1 ] && [ "$match_live" -eq 1 ]; then
        printf '%s\n' '[{{"pid":999991,"starttime":10,"ppid":1,"pgid":20,"sid":30,"exe_sha256":"leader","argv":["kubectl"]}}]'
    else
        printf '%s\n' '[{{"pid":999992,"starttime":11,"ppid":1,"pgid":20,"sid":31,"exe_sha256":"late","argv":["foreign"]}}]'
    fi
}}
terminate_port_forward() {{
{terminate}
}}
set +e
terminate_port_forward
status=$?
set -e
[ "$status" -ne 0 ]
grep -Fqx 'TERM 999991 10' "$WORK/signals"
! grep -Fq '999992' "$WORK/signals"
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write lifecycle test script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise port-forward authorization lifecycle");
    assert!(
        output.status.success(),
        "late process-group member was signalled: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_uses_live_leader_snapshot_after_leader_exit_without_reauthorizing_sid() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary vanished-leader directory");
    fs::write(
        directory.path().join("authorized.json"),
        r#"[{"pid":999991,"starttime":10,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"leader","argv":["kubectl"]},{"pid":999992,"starttime":11,"ppid":999991,"pgid":30,"sid":30,"exe_sha256":"child","argv":["child"]}]"#,
    )
    .expect("write immutable authorization snapshot");
    let script = directory.path().join("vanished-leader.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={work}
PF_LAUNCH_PID=999991
PF_PID=999991
PF_STARTTIME=10
PF_PGID=30
PF_SID=30
PF_GROUP_SNAPSHOT=$WORK/authorized.json
PF_GROUP_SNAPSHOT_AFTER=
process_matches_starttime() {{ return 1; }}
process_matches_session() {{ [ "$1" = 999992 ]; }}
signal_verified_process() {{ printf '%s %s %s %s\n' "$1" "$2" "$3" "${{4-}}" >> "$WORK/signals"; }}
snapshot_user_process_session() {{
    [ -e "$WORK/signals" ] || {{ printf '%s\n' '[{{"pid":999993,"starttime":12,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"foreign","argv":["foreign"]}}]'; return; }}
    printf '[]'
}}
wait() {{ return 0; }}
sleep() {{ :; }}
terminate_port_forward() {{{terminate}
}}
set +e
terminate_port_forward
status=$?
set -e
[ "$status" -ne 0 ]
grep -Fqx 'TERM 999992 11 30' "$WORK/signals"
! grep -Fq '999993' "$WORK/signals"
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write vanished-leader regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise immutable port-forward authorization");
    assert!(
        output.status.success(),
        "port-forward reauthorized a reused SID: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_leader_exit_race_does_not_abort_under_nounset() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary leader-race directory");
    fs::write(
        directory.path().join("authorized.json"),
        r#"[{"pid":999991,"starttime":10,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"leader","argv":["kubectl"]}]"#,
    )
    .expect("write leader authorization snapshot");
    let script = directory.path().join("leader-race.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={work}
PF_LAUNCH_PID=999991
PF_PID=999991
PF_STARTTIME=10
PF_PGID=30
PF_SID=30
PF_GROUP_SNAPSHOT=$WORK/authorized.json
PF_GROUP_SNAPSHOT_AFTER=
matches=0
process_matches_starttime() {{ matches=$((matches + 1)); [ "$matches" -le 2 ]; }}
process_matches_session() {{ return 0; }}
signal_verified_process() {{ printf '%s\n' "$1" >> "$WORK/signals"; }}
snapshot_user_process_session() {{ printf '[]'; }}
wait() {{ return 0; }}
sleep() {{ :; }}
terminate_port_forward() {{{terminate}
}}
terminate_port_forward
: > "$WORK/after"
[ -e "$WORK/after" ]
grep -Fqx TERM "$WORK/signals"
! grep -Fqx KILL "$WORK/signals"
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write leader-race regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise leader exit race");
    assert!(
        output.status.success(),
        "leader exit triggered nounset abort: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_term_during_launch_reaps_the_trap_visible_generation() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let cleanup = between(&gate, "cleanup() {", "\n. scripts/cleanup-traps.sh")
        .trim_end()
        .strip_suffix('}')
        .expect("cleanup function closing brace");
    let directory = tempfile::tempdir().expect("temporary launch-interrupt directory");
    let gate_script = directory.path().join("gate.sh");
    let check_script = directory.path().join("check.sh");
    let bin = directory.path().join("bin");
    fs::create_dir(&bin).expect("create Python wrapper directory");
    let python_wrapper = bin.join("python3");
    write_executable_stub_via_waited_child(
        &python_wrapper,
        r#"#!/bin/sh
if [ "$1" = -I ] && [ "$2" = scripts/lane-lib-oracle-3.py ] && [ "$#" -gt 6 ]; then
    case ${4-} in
        ''|*[!0-9]*) ;;
        *)
            [ -e "$PF_TEST_WORK/validation" ] || : > "$PF_TEST_WORK/validation"
            while [ ! -e "$PF_TEST_WORK/release" ]; do :; done
            ;;
    esac
fi
exec "$PF_TEST_REAL_PYTHON" "$@"
"#
        .as_bytes(),
        0o755,
    );
    fs::write(
        &gate_script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
KUBECONFIG="$WORK/kubeconfig"
SPID=
SUPERVISOR_PID=
SUPERVISOR_STARTTIME=
ROOT_LAUNCH_PID=
ROOT_PROCESS_PID=
ROOT_PROCESS_STARTTIME=
PF_LAUNCH_PID=
PF_PID=
PF_STARTTIME=
PF_PGID=
PF_SID=
PF_GROUP_SNAPSHOT=
CLUSTER_CREATED=
IMAGE_CREATED=
PATH="$WORK/bin:$PATH"
export PATH
PF_TEST_WORK="$WORK"
PF_TEST_REAL_PYTHON="{python}"
export PF_TEST_WORK PF_TEST_REAL_PYTHON
terminate_port_forward() {{
{terminate}
}}
cleanup() {{
{cleanup}
}}
. scripts/cleanup-traps.sh
( while [ ! -e "$WORK/validation" ]; do :; done; : > "$WORK/term-sent"; kill -TERM "$$"; : > "$WORK/release" ) &
PF_PENDING_STATUS=
trap 'PF_PENDING_STATUS=${{PF_PENDING_STATUS:-130}}' INT
trap 'PF_PENDING_STATUS=${{PF_PENDING_STATUS:-143}}' TERM
set +e
launch_user_recorded_process_group "$WORK/identity.json" "$WORK/portforward.log" \
    sh -c 'trap "exit 0" TERM; while :; do :; done'
launch_status=$?
set -e
PF_LAUNCH_PID=$USER_PROCESS_LAUNCH_PID
PF_PID=$USER_PROCESS_PID
PF_STARTTIME=$USER_PROCESS_STARTTIME
PF_PGID=$USER_PROCESS_PGID
PF_SID=$USER_PROCESS_SID
PF_GROUP_SNAPSHOT=
. scripts/cleanup-traps.sh
[ -z "$PF_PENDING_STATUS" ] || exit "$PF_PENDING_STATUS"
exit "$launch_status"
"#,
            work = directory.path().display(),
            terminate = terminate,
            cleanup = cleanup,
            python = Command::new("sh")
                .args(["-c", "command -v python3"])
                .output()
                .expect("locate system Python")
                .stdout
                .strip_suffix(b"\n")
                .expect("system Python newline")
                .iter()
                .map(|&byte| char::from(byte))
                .collect::<String>(),
        ),
    )
    .expect("write launch-interrupt gate");
    fs::write(
        &check_script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
sh "$WORK/gate.sh" & gate=$!
attempt=0
while [ ! -e "$WORK/term-sent" ] && [ "$attempt" -lt 1000 ]; do
    attempt=$((attempt + 1))
    sleep 0.01
done
[ -e "$WORK/term-sent" ]
if wait "$gate"; then exit 1; else status=$?; fi
[ "$status" -eq 143 ]
set -- $(python3 - "$WORK/identity.json" <<'PY'
import json
import sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
assert set(record) == {{"pid", "starttime", "pgid", "sid", "argv"}}
assert record["pid"] == record["pgid"] == record["sid"]
print(record["pid"], record["starttime"], record["sid"])
PY
)
! process_matches_starttime "$1" "$2"
[ "$(snapshot_user_process_group "$3")" = "[]" ]
"#,
            work = directory.path().display(),
        ),
    )
    .expect("write launch-interrupt check");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(10);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&check_script)
        .output()
        .expect("exercise launch-interrupt cleanup");
    assert!(
        output.status.success(),
        "launch-interrupt cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn mutated_process_group_record_never_signals_the_live_decoy_or_unvalidated_owner() {
    let directory = tempfile::tempdir().expect("temporary record-mutation directory");
    let bin = directory.path().join("bin");
    fs::create_dir(&bin).expect("create Python wrapper directory");
    let python_wrapper = bin.join("python3");
    write_executable_stub_via_waited_child(
        &python_wrapper,
        r#"#!/bin/sh
if [ "$1" = -I ] && [ "$2" = scripts/lane-lib-oracle-3.py ] && [ "$#" -gt 6 ]; then
    case ${4-} in
        ''|*[!0-9]*) ;;
        *) [ -e "$PF_TEST_WORK/mutated" ||
    "$PF_TEST_REAL_PYTHON" -I - "$3" "$PF_TEST_WORK" <<'PY'
import json
import os
import subprocess
import sys


def stat(pid):
    raw = open(f"/proc/{pid}/stat", "rb").read()
    _, separator, tail = raw.rpartition(b") ")
    if not separator:
        raise ValueError("malformed proc stat")
    fields = tail.split()
    return int(fields[19]), int(fields[2])


record_path, work = sys.argv[1:]
original = json.load(open(record_path, encoding="utf-8"))
json.dump(original, open(os.path.join(work, "original.json"), "w", encoding="utf-8"))
decoy = subprocess.Popen(
    [
        "sh",
        "-c",
        'trap "printf decoy > \\\"$1\\\"; exit 0" TERM; while :; do :; done',
        "sh",
        os.path.join(work, "decoy-signalled"),
    ],
    start_new_session=True,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
starttime, pgid = stat(decoy.pid)
replacement = {"pid": decoy.pid, "starttime": starttime, "pgid": pgid, "argv": ["decoy"]}
json.dump(replacement, open(os.path.join(work, "decoy.json"), "w", encoding="utf-8"))
json.dump(replacement, open(record_path, "w", encoding="utf-8"))
open(os.path.join(work, "mutated"), "w", encoding="utf-8").close()
PY
        ;;
    esac
fi
exec "$PF_TEST_REAL_PYTHON" "$@"
"#
        .as_bytes(),
        0o755,
    );
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
PATH="$WORK/bin:$PATH"
PF_TEST_WORK="$WORK"
PF_TEST_REAL_PYTHON="{python}"
export PATH PF_TEST_WORK PF_TEST_REAL_PYTHON
real_pid=
real_starttime=
decoy_pid=
decoy_starttime=
cleanup() {{
    [ -z "$real_pid" ] || signal_verified_process KILL "$real_pid" "$real_starttime" 2>/dev/null || true
    [ -z "$decoy_pid" ] || signal_verified_process KILL "$decoy_pid" "$decoy_starttime" 2>/dev/null || true
    [ -z "${{USER_PROCESS_LAUNCH_PID-}}" ] || wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
}}
trap cleanup EXIT
if launch_user_recorded_process_group "$WORK/identity.json" "$WORK/portforward.log" \
    sh -c 'trap "printf real > \"$1\"; exit 0" TERM; while :; do :; done' sh "$WORK/real-signalled"; then
    exit 1
fi
[ -e "$WORK/mutated" ]
set -- $(python3 - "$WORK/original.json" "$WORK/decoy.json" <<'PY'
import json
import sys
for path in sys.argv[1:]:
    record = json.load(open(path, encoding="utf-8"))
    print(record["pid"], record["starttime"], record["pgid"])
PY
)
real_pid=$1
real_starttime=$2
real_pgid=$3
decoy_pid=$4
decoy_starttime=$5
decoy_pgid=$6
process_matches_starttime "$real_pid" "$real_starttime"
process_matches_starttime "$decoy_pid" "$decoy_starttime"
[ ! -e "$WORK/real-signalled" ]
[ ! -e "$WORK/decoy-signalled" ]
signal_verified_process KILL "$real_pid" "$real_starttime"
wait "$USER_PROCESS_LAUNCH_PID" 2>/dev/null || true
signal_verified_process KILL "$decoy_pid" "$decoy_starttime"
owners_live() {{
    process_matches_starttime "$real_pid" "$real_starttime" || process_matches_starttime "$decoy_pid" "$decoy_starttime"
}}
attempt=0
while owners_live && [ "$attempt" -lt 100 ]; do
    attempt=$((attempt + 1))
    sleep 0.01
done
! process_matches_starttime "$real_pid" "$real_starttime"
! process_matches_starttime "$decoy_pid" "$decoy_starttime"
[ "$(snapshot_user_process_group "$real_pgid")" = "[]" ]
[ "$(snapshot_user_process_group "$decoy_pgid")" = "[]" ]
real_pid=
decoy_pid=
trap - EXIT
"#,
            work = directory.path().display(),
            python = run_ok("sh", &["-c", "command -v python3"]).trim(),
        ),
    )
    .expect("write record-mutation lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(10);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise record-mutation failure path");
    assert!(
        output.status.success(),
        "record mutation signalled an unvalidated process: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn partial_owner_signal_failures_are_bounded_and_do_not_skip_cleanup() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary partial-owner directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -u
. scripts/lib.sh
WORK={work}
PF_LAUNCH_PID=999991
PF_PID=999991
PF_STARTTIME=10
PF_PGID=
PF_SID=30
PF_GROUP_SNAPSHOT=
process_matches_starttime() {{ return 0; }}
signal_verified_process() {{ printf '%s %s %s\n' "$1" "$2" "$3" >> "$WORK/signals"; return 1; }}
snapshot_user_process_session() {{ printf '%s\n' '[{{"pid":999991,"starttime":10,"ppid":1,"pgid":30,"sid":30,"exe_sha256":"x","argv":["x"]}}]'; }}
sleep() {{ :; }}
wait() {{ : > "$WORK/waited"; return 0; }}
terminate_port_forward() {{
{terminate}
}}
after_cleanup() {{ : > "$WORK/after"; }}
CLEANUP_STATUS=0
cleanup_step terminate_port_forward
cleanup_step after_cleanup
[ "$CLEANUP_STATUS" -ne 0 ]
grep -Fqx 'TERM 999991 10' "$WORK/signals"
grep -Fqx 'KILL 999991 10' "$WORK/signals"
[ ! -e "$WORK/waited" ]
[ -e "$WORK/after" ]
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write partial-owner lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(5);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise partial-owner signal failures");
    assert!(
        output.status.success(),
        "partial-owner signal failure skipped cleanup: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_reaps_an_authorized_child_after_its_leader_exits() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let directory = tempfile::tempdir().expect("temporary leader-exit directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
. scripts/lib.sh
WORK={work}
launch_user_recorded_process_group "$WORK/portforward.pid" "$WORK/portforward.log" \
    sh -c 'trap "" HUP; sleep 30 & : > "$1/ready"; while [ ! -e "$1/release" ]; do :; done' sh "$WORK"
PF_LAUNCH_PID=$USER_PROCESS_LAUNCH_PID
PF_PID=$USER_PROCESS_PID
PF_STARTTIME=$USER_PROCESS_STARTTIME
PF_PGID=$USER_PROCESS_PGID
PF_SID=$USER_PROCESS_SID
sid=$PF_SID
[ -e "$WORK/ready" ] || {{
    attempt=0
    while [ ! -e "$WORK/ready" ] && [ "$attempt" -lt 1000 ]; do
        attempt=$((attempt + 1))
        sleep 0.01
    done
}}
[ -e "$WORK/ready" ]
snapshot_user_process_session "$PF_SID" > "$WORK/authorized.json"
PF_GROUP_SNAPSHOT="$WORK/authorized.json"
python3 - "$PF_GROUP_SNAPSHOT" "$PF_PID" <<'PY'
import json
import sys

members = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(members) == 2
assert any(member["pid"] == int(sys.argv[2]) for member in members)
PY
: > "$WORK/release"
wait "$PF_LAUNCH_PID"
! process_matches_starttime "$PF_PID" "$PF_STARTTIME"
[ "$(snapshot_user_process_session "$PF_SID")" != "[]" ]
terminate_port_forward() {{
{terminate}
}}
set +e
terminate_port_forward
status=$?
set -e
[ "$status" -ne 0 ]
[ "$(snapshot_user_process_session "$sid")" = "[]" ]
[ -z "$PF_PID" ]
[ -z "$PF_SID" ]
[ -z "$USER_PROCESS_LAUNCH_PID" ]
[ -z "$USER_PROCESS_PID" ]
[ -z "$USER_PROCESS_STARTTIME" ]
[ -z "$USER_PROCESS_PGID" ]
[ -z "$USER_PROCESS_INITIAL_STARTTIME" ]
[ -z "$USER_PROCESS_PIDFILE" ]
"#,
            work = directory.path().display(),
            terminate = terminate,
        ),
    )
    .expect("write leader-exit lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(10);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise leader-exit cleanup");
    assert!(
        output.status.success(),
        "leader-exit cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn port_forward_term_ignoring_leader_is_nonpass_without_skipping_cleanup() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let terminate = between(&gate, "terminate_port_forward() {", "\ncleanup() {")
        .trim_end()
        .strip_suffix('}')
        .expect("terminate function closing brace");
    let cleanup = between(&gate, "cleanup() {", "\n. scripts/cleanup-traps.sh")
        .trim_end()
        .strip_suffix('}')
        .expect("cleanup function closing brace");
    let directory = tempfile::tempdir().expect("temporary forced-kill directory");
    let script = directory.path().join("lifecycle.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -u
WORK={work}
(
    set -eu
    . scripts/lib.sh
    WORK={work}
    KUBECONFIG="$WORK/kubeconfig"
    SPID=1
    SUPERVISOR_PID=123
    SUPERVISOR_STARTTIME=456
    ROOT_LAUNCH_PID=
    ROOT_PROCESS_PID=
    ROOT_PROCESS_STARTTIME=
    CLUSTER_CREATED=
    IMAGE_CREATED=
    launch_user_recorded_process_group "$WORK/identity.json" "$WORK/portforward.log" \
        sh -c 'trap "" TERM; while :; do :; done'
    PF_LAUNCH_PID=$USER_PROCESS_LAUNCH_PID
    PF_PID=$USER_PROCESS_PID
    PF_STARTTIME=$USER_PROCESS_STARTTIME
    PF_PGID=$USER_PROCESS_PGID
    PF_SID=$USER_PROCESS_SID
    snapshot_user_process_session "$PF_SID" > "$WORK/authorized.json"
    PF_GROUP_SNAPSHOT="$WORK/authorized.json"
    signal_verified_root_process() {{ : > "$WORK/root-cleanup"; }}
    terminate_port_forward() {{
{terminate}
}}
    cleanup() {{
{cleanup}
}}
    cleanup
) > "$WORK/cleanup.log" 2>&1
status=$?
[ "$status" -ne 0 ]
grep -Fqx 'port-forward required or received SIGKILL' "$WORK/cleanup.log"
[ -e "$WORK/root-cleanup" ]
. scripts/lib.sh
set -- $(python3 - "$WORK/identity.json" <<'PY'
import json
import sys
record = json.load(open(sys.argv[1], encoding="utf-8"))
print(record["pid"], record["starttime"], record["pgid"])
PY
)
! process_matches_starttime "$1" "$2"
    [ "$(snapshot_user_process_session "$3")" = "[]" ]
"#,
            work = directory.path().display(),
            terminate = terminate,
            cleanup = cleanup,
        ),
    )
    .expect("write forced-kill lifecycle");
    // SLACK hang guard: the script's own waits are event-driven or faked,
    // so expiry can only mean a hang, never a slow pass.
    let bound = slack_timeout(20);
    let output = Command::new("timeout")
        .args([bound.as_str(), "sh"])
        .arg(&script)
        .output()
        .expect("exercise forced-kill cleanup");
    assert!(
        output.status.success(),
        "forced-kill cleanup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn capture_evidence_checker_self_test() {
    let output = Command::new("python3")
        .args(["scripts/check-capture-evidence.py", "--self-test"])
        .output()
        .expect("run capture-evidence checker self-test");
    assert!(
        output.status.success(),
        "capture-evidence checker self-test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 checker output");
    for marker in [
        "unexpected positive function rejected: OK",
        "scan-only SoftHSM2 names are export-linked and exact: OK",
        "scan-only per-name exact count required: OK",
        "function rows carry an exact target and sorted unique ordinals: OK",
        "verdict_detail and gap_classes are recomputed from the counters: OK",
        "clean metrics multiplier is exact: OK",
        "clean metrics discovery source is exact in all three lanes: OK",
        "lane13 manifest-only shared overlay is exact: OK",
        "lane13 rejects widened skips, discovery, modes, and concrete gaps: OK",
        "lane13 rejects nested skips, provenance, malformed scalars, and aliases: OK",
        "lane13 rejects nested overlays and malformed build IDs: OK",
        "lane13 rejects a multiplier argument: OK",
        // The scan contributes three per-source table records, while exact
        // target occurrences remain deduplicated across scan and manifest.
        "canary baseline matrix 1056/104/208 with 16 mixed surfaces: OK",
        "canary scan contribution is required: OK",
        "canary freeze lane is manifest-only 1056/104/208 with 13 surfaces: OK",
        "canary safe exact allowances: OK",
        "canary unsafe exact allowances: OK",
        "canary aggregate exact baseline: OK",
        "canary retired version skip fails closed: OK",
        "induced G1 exact allowances: OK",
        "induced G2 exact allowances: OK",
        "induced G3 exact allowances: OK",
        "induced G3 rejects state-map contamination: OK",
        "induced G3 exact function counts required: OK",
        "induced G4 exact allowances: OK",
        "induced G5 exact allowances: OK",
        "induced G5 exact 11 calls and 9 RV failures: OK",
        "induced G4/G5 require no discovery skip: OK",
        "induced lanes require disclosed ring_bytes/drain_interval_ms: OK",
        "unrelated evidence gap rejected: OK",
    ] {
        assert!(stdout.contains(marker), "checker self-test misses {marker}");
    }
}

#[test]
fn knative_lane_uses_the_exact_manifest_only_shared_overlay_oracle() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let invocation = [
        "python3 scripts/check-capture-evidence.py lane13-knative-metrics \\",
        "    \"$WORK/observed.json\" spike/expected.txt",
    ]
    .join("\n");
    assert!(
        gate.contains(&invocation),
        "lane 13 must use its exact manifest-only shared-overlay oracle"
    );
    assert!(
        !gate.contains("clean-metrics-manifest-only"),
        "lane 13 must not silently discard the required shared-overlay uncertainty"
    );

    let checker = read("scripts/check-capture-evidence.py");
    let lane13_dispatch = between(
        &checker,
        "if argv[0] == \"lane13-knative-metrics\"",
        "elif argv[0] == \"shared-layer-metrics\"",
    );
    assert!(
        checker.contains("validate_lane13_knative_metrics(lane13, {\"C_Initialize\": 1})"),
        "checker self-test must exercise the lane-13 oracle"
    );
    assert!(
        lane13_dispatch.contains("len(argv) == 3"),
        "lane 13 dispatch must accept exactly output and expected arguments"
    );
    assert!(
        !lane13_dispatch.contains("multiplier"),
        "lane 13 must not accept a multiplier"
    );
}

#[test]
fn every_script_parses_with_sh_n() {
    for path in [
        "scripts/lib.sh",
        "scripts/gates.sh",
        "scripts/cleanup-traps.sh",
        "scripts/bench-overhead.sh",
        "scripts/bench-stagea-overhead.sh",
        "scripts/bench-count-overhead.sh",
        "scripts/bench-discovery.sh",
        "scripts/build-release.sh",
        "scripts/attach-pod.sh",
        "scripts/tsprobe.sh",
        "scripts/verify-attach-e2e.sh",
        "scripts/verify-inspect-doctor.sh",
        "scripts/verify-canaries.sh",
        "scripts/verify-induced-gaps.sh",
        "scripts/verify-discover-containers.sh",
        "scripts/verify-capability-tier.sh",
        "scripts/verify-receipt-lane02.sh",
        "scripts/matrix/verify-docker.sh",
        "scripts/matrix/verify-fork-scope.sh",
        "scripts/matrix/verify-oracle.sh",
        "scripts/matrix/verify-shared-layer.sh",
        "scripts/matrix/verify-kind-pod.sh",
        "scripts/matrix/verify-knative.sh",
        "scripts/matrix/verify-proxy-stack.sh",
    ] {
        let status = Command::new("sh")
            .args(["-n", path])
            .status()
            .unwrap_or_else(|error| panic!("sh -n {path}: {error}"));
        assert!(status.success(), "sh -n failed for {path}");
    }
}

#[test]
fn lane02_initial_set_uses_a_direct_needed_harness() {
    let driver = read("scripts/verify-receipt-lane02.sh");
    assert!(driver.contains("HARNESS_INITIAL=$ROOT/bin/harness-initial"));
    assert!(driver.contains("-Wl,--no-as-needed"));
    assert!(driver.contains("set -- \"$@\" \"$HARNESS_INITIAL\" \"$MODULE\" \"$go\""));
    assert!(!driver.contains("set -- \"$@\" /usr/bin/env \"LD_PRELOAD=$MODULE\""));
}

#[test]
fn lane02_cleanup_covers_both_harness_executables() {
    let driver = read("scripts/verify-receipt-lane02.sh");
    assert_eq!(
        driver.matches("\"$HARNESS\" \"$HARNESS_INITIAL\"").count(),
        2,
        "absence and termination must inspect both exact harness paths"
    );
    for site in [
        "sudo -n python3 -I scripts/lane-receipt-lane02-oracle-6.py \"$HARNESS\" \"$HARNESS_INITIAL\"",
        "sudo -n python3 -I scripts/lane-receipt-lane02-oracle-7.py \"$HARNESS\" \"$HARNESS_INITIAL\"",
    ] {
        assert!(
            driver.contains(site),
            "missing isolated harness oracle call site: {site}"
        );
    }
    for oracle in [
        read("scripts/lane-receipt-lane02-oracle-6.py"),
        read("scripts/lane-receipt-lane02-oracle-7.py"),
    ] {
        assert!(oracle.contains("argv[0] in wanted"));
        assert!(oracle.contains("os.fsencode(exe) == argv[0]"));
    }
    // The oracle's refusal check: without it, `exit 77` alone is ambiguous
    // between the env-hygiene refusal and a missing prerequisite, and reordering
    // the two loops would silently restore that masking.
    assert!(
        driver.contains(r#"grep -Fq "refusing inherited RUSTFLAGS" "$self_root/early.err""#),
        "the lane02 self-test must assert which refusal it reached"
    );
}

#[test]
fn lane02_checker_and_driver_self_tests_execute() {
    let checker = run_ok(
        "python3",
        &["scripts/check-capture-evidence.py", "--self-test"],
    );
    assert!(
        checker.contains("lane02 owned-run metrics self-test: OK"),
        "checker self-test misses Lane02 marker: {checker}"
    );
    let driver = run_ok("sh", &["scripts/verify-receipt-lane02.sh", "--self-test"]);
    assert!(
        driver.contains("verify-receipt-lane02 self-test: OK"),
        "driver self-test misses marker: {driver}"
    );
}

#[test]
fn receipt_receipt_drivers_execute_behavioral_self_tests() {
    const COMMON_CASES: &[&str] = &[
        "complete-success-status-0-last-once",
        "input-mutation-rejected-nonzero-status-last-once",
        "cleanup-query-failure-rejected-nonzero-status-last-once",
        "existing-root-rejected-status-77-no-touch-before-body",
        "nonprivate-parent-rejected-status-77-no-touch-before-body",
        "symlink-root-rejected-status-77-no-touch-before-body",
        "foreign-root-rejected-status-77-no-touch-before-body",
        "canonical-caller-owned-0700-parent-and-absent-root-required",
        "campaign-is-canonical-root-dirname-not-env-override",
        "missing-ephemeral-identity-rejected-nonzero-status-last-once",
        "root-artifacts-work-device-inode-mutation-rejected",
        "exact-root-tree-and-0700-directory-modes-accepted",
        "unexpected-top-level-entry-rejected",
        "0600-evidence-config-and-retained-executables-validated",
        "0700-private-executable-only-while-run-validated",
        "status-0-written-once-last",
        "missing-status-rejected",
        "early-status-rejected",
        "duplicate-status-rejected",
        "changed-head-rejected",
        "changed-input-ledger-rejected",
        "foreign-terminal-artifact-rejected",
        "missing-capture-evidence-rejected",
        "missing-checker-evidence-rejected",
        "root-preflight-blocks-body-cargo-runtime",
        "lock-contention-status-77-blocks-body-cargo-runtime",
        "released-exact-lock-success-status-0",
        "0600-lock-identity-held-through-status-validated",
        "retained-fixture-tree-validated",
        "retained-status-sequence-validated",
        "retained-source-input-ledgers-validated",
    ];
    const LANE07_CASES: &[&str] = &[
        "freeze-CONFIG-PID_FILTER-CGROUP_FILTER-DESCRIPTORS-ASYNC_FUNCTIONS-MECH_SHAPE-ATTR_BOOL_BITS-TEMPLATE_TAIL-exact-accepted",
        "freeze-missing-rejected",
        "freeze-duplicate-rejected",
        "freeze-inventory-mutation-rejected",
        "g1-161-93-186-exact-accepted",
        "g1-missing-rejected",
        "g1-duplicate-rejected",
        "g1-cardinality-mutation-rejected",
        "g2-68-2-4-exact-accepted",
        "g2-missing-rejected",
        "g2-duplicate-rejected",
        "g2-cardinality-mutation-rejected",
        "g3-68-68-136-C_GenerateRandom-200000-exact-accepted",
        "g3-missing-rejected",
        "g3-duplicate-rejected",
        "g3-cardinality-mutation-rejected",
        "g3-call-mutation-rejected",
        "g4-988-104-208-inflight-9-start-failures-8-exact-accepted",
        "g4-missing-rejected",
        "g4-duplicate-rejected",
        "g4-cardinality-mutation-rejected",
        "g4-counter-mutation-rejected",
        "g5-988-104-208-calls-11-rv-failures-9-unregistered-6-async-orphans-1-exact-accepted",
        "g5-missing-rejected",
        "g5-duplicate-rejected",
        "g5-cardinality-mutation-rejected",
        "g5-counter-mutation-rejected",
    ];
    const LANE09_CASES: &[&str] = &[
        "broad-and-a-only-b-only-68-68-136-exact-accepted",
        "broad-cardinality-mutation-rejected",
        "leaf-cardinality-mutation-rejected",
        "broad-2-C_GetFunctionList-2-uncertainty-2-leaves-1-C_GetFunctionList-1-uncertainty-0-exact-accepted",
        "multiplier-function-uncertainty-mutation-rejected",
        "image-container-identity-mutation-rejected",
    ];
    const LANE10_CASES: &[&str] = &[
        "fork-68-68-136-C_CloseSession-4-C_Digest-20-C_DigestInit-20-C_Finalize-5-C_GetInfo-1-C_GetSlotList-4-C_Initialize-5-C_OpenSession-4-and-four-capability-rows-exact-accepted",
        "fork-cardinality-mutation-rejected",
        "fork-function-count-mutation-rejected",
        "C_GetFunctionList-bootstrap-relation-exact-accepted",
        "capability-row-cardinality-mutation-rejected",
        "scan-uncorroborated-1-relationship-exact-accepted",
        "scan-uncorroborated-relationship-mutation-rejected",
    ];
    const LANE11_CASES: &[&str] = &[
        "subset-oracle-and-both-state-files-absent-start-end-exact-accepted",
        "initial-isolation-state-rejected",
        "terminal-isolation-state-rejected",
        "equal-sibling-head-tree-clean-ledgers-exact-accepted",
        "sibling-head-tree-clean-ledger-mutation-rejected",
        "equal-venv-package-ledgers-exact-accepted",
        "venv-package-ledger-mutation-rejected",
        "nonoracle-total-change-accepted",
    ];
    const LANE14_CASES: &[&str] = &[
        "single-terminal-owner-and-bound-child-facts-exact-accepted",
        "nested-lane14-facts-interface-without-second-status-exact-accepted",
        "second-terminal-owner-rejected",
        "missing-nested-facts-rejected",
        "replaced-nested-facts-rejected",
        "p11scope-p11scope-discover-p11scope-discover-glibc-p11scope-discover-musl-exact-accepted",
        "executable-inventory-mutation-rejected",
        "softhsm-record-count-68-exact-accepted",
        "softhsm-record-count-mutation-rejected",
        "fixture-68-92-104-exact-accepted",
        "fixture-cardinality-mutation-rejected",
        "static-smoke-68-68-136-exact-accepted",
        "static-smoke-cardinality-mutation-rejected",
        "fixed-private-work-descendants-exact-accepted",
        "caller-path-overrides-rejected-before-mutation",
        "same-shell-single-finalizer-exact-accepted",
        "cleanup-failure-upgrades-one-status-written-last",
        "absolute-nested-work-and-legacy-defaults-exact-accepted",
        "untracked-build-input-rejected-status-77-no-touch-before-body",
        "recorded-tool-replaced-between-preflight-and-finalization-rejected",
        "path-change-resolving-a-different-binary-rejected",
        "literal-static-smoke-capture-path-exact-accepted",
        "decoy-observed-json-under-work-rejected",
        "aggregate-stdout-as-checker-evidence-rejected",
        "sealed-command-inventory-pinned-before-root-and-git-decisions",
        "sealed-environment-allowlist-exact-accepted",
        "forged-seal-marker-rejected",
        "inventory-wide-tool-ledger-exact-accepted",
        "sealed-bin-removed-before-terminal-status",
        "nightly-toolchain-closure-exact-accepted",
        "isolated-python-invocations-exact-accepted",
        "tab-or-newline-root-rejected-status-77",
    ];
    let lane16_compiler_refusal = format!(
        "cargo-not-Rust-{}-rejected",
        read(".release-rust-version").trim()
    );
    let lane16_cases: &[&str] = &[
        "never-68-68-136-one-timing-zero-loss-ambiguity-inflight-child-false-none-0-0-0-exact-accepted",
        "auto-68-68-136-one-timing-zero-loss-ambiguity-inflight-child-false-sigstop-confirmed-positive-partial-0-exact-accepted",
        "never-structural-row-mutation-rejected",
        "auto-structural-row-mutation-rejected",
        "never-call-timing-performance-change-accepted",
        "auto-call-timing-performance-change-accepted",
        "bare-observer-rejected",
        "path-observer-rejected",
        "outside-ROOT-work-target-release-observer-rejected",
        lane16_compiler_refusal.as_str(),
        "cargo-without-locked-workspace-release-rejected",
        "private-CARGO_TARGET_DIR-ROOT-work-target-exact-accepted",
        "missing-observer-identity-ledger-rejected",
        "missing-cargo-identity-ledger-rejected",
    ];

    let drivers = [
        (
            "lane02",
            "scripts/verify-receipt-lane02.sh",
            "verify-receipt-lane02 self-test: OK",
            None,
        ),
        (
            "lane07",
            "scripts/verify-induced-gaps.sh",
            "verify-induced-gaps Task 4 receipt self-test: OK",
            Some(LANE07_CASES),
        ),
        (
            "lane09",
            "scripts/matrix/verify-shared-layer.sh",
            "verify-shared-layer Task 4 receipt self-test: OK",
            Some(LANE09_CASES),
        ),
        (
            "lane10",
            "scripts/matrix/verify-fork-scope.sh",
            "verify-fork-scope Task 4 receipt self-test: OK",
            Some(LANE10_CASES),
        ),
        (
            "lane11",
            "scripts/matrix/verify-oracle.sh",
            "verify-oracle Task 4 receipt self-test: OK",
            Some(LANE11_CASES),
        ),
        (
            "lane14",
            "scripts/build-release.sh",
            "build-release Task 4 receipt self-test: OK",
            Some(LANE14_CASES),
        ),
        (
            "lane16",
            "scripts/verify-receipt-lane16.sh",
            "verify-receipt-lane16 Task 4 receipt self-test: OK",
            Some(lane16_cases),
        ),
    ];
    let mut failures = Vec::new();

    let guard = tempfile::tempdir().expect("create unconditional Task 4 command tripwires");
    for command in [
        "bpftool",
        "cargo",
        "docker",
        "file",
        "p11scope",
        "p11scope-discover",
        "rustup",
        "setpriv",
        "sudo",
        "systemctl",
        "systemd-run",
    ] {
        let path = guard.path().join(command);
        write_executable_stub_via_waited_child(
            &path,
            b"#!/bin/sh\nprintf '%s\\n' \"${0##*/}\" >> \"$P11SCOPE_RECEIPT_TRIPWIRE_LOG\"\nexit 97\n",
            0o700,
        );
    }
    let lane14_guard = tempfile::tempdir().expect("create Lane 14 first-mutator tripwire");
    let lane14_rm = lane14_guard.path().join("rm");
    write_executable_stub_via_waited_child(
        &lane14_rm,
        b"#!/bin/sh\nprintf '%s\\n' \"${0##*/}\" >> \"$P11SCOPE_RECEIPT_TRIPWIRE_LOG\"\nexit 97\n",
        0o700,
    );

    // A comment or unreachable branch containing `--self-test` must not turn
    // off the guard. The first mutator is caught, its sentinel survives, and
    // set -e proves the later Cargo/product runtime commands are unreachable.
    let bypass = tempfile::tempdir().expect("create unreachable-dispatch fixture");
    let bypass_script = bypass.path().join("comment-only-self-test.sh");
    let bypass_log = bypass.path().join("tripwire.log");
    let protected = bypass.path().join("protected");
    let sentinel = protected.join("sentinel");
    fs::create_dir(&protected).expect("create protected fixture directory");
    fs::write(&sentinel, b"must survive byte-identical\n").expect("write protected sentinel");
    fs::write(
        &bypass_script,
        b"#!/bin/sh\nset -eu\n# --self-test\n[ \"${1-}\" = --unreachable ] && exit 0\nrm -rf \"$P11SCOPE_RECEIPT_PROTECTED\"\ncargo build\np11scope run\n",
    )
    .expect("write unreachable-dispatch fixture");
    let bypass_output = Command::new("/bin/sh")
        .arg(&bypass_script)
        .arg("--self-test")
        .env(
            "PATH",
            format!(
                "{}:{}:/usr/bin:/bin",
                lane14_guard.path().display(),
                guard.path().display()
            ),
        )
        .env("P11SCOPE_RECEIPT_TRIPWIRE_LOG", &bypass_log)
        .env("P11SCOPE_RECEIPT_PROTECTED", &protected)
        .output()
        .expect("run unreachable-dispatch fixture");
    assert_eq!(bypass_output.status.code(), Some(97));
    assert_eq!(read(bypass_log.to_str().unwrap()), "rm\n");
    assert_eq!(
        fs::read(&sentinel).unwrap(),
        b"must survive byte-identical\n"
    );

    for (lane, script, marker, lane_cases) in drivers {
        let fixture = tempfile::tempdir().expect("create retained Task 4 self-test fixture");
        let report = fixture.path().join("report.tsv");
        let tripwire_log = fixture.path().join("tripwire.log");
        let mut command = Command::new("/bin/sh");
        command.args([script, "--self-test"]);
        let path = if lane == "lane14" {
            format!(
                "{}:{}:/usr/bin:/bin",
                lane14_guard.path().display(),
                guard.path().display()
            )
        } else {
            format!("{}:/usr/bin:/bin", guard.path().display())
        };
        command
            .env("PATH", path)
            .env("P11SCOPE_RECEIPT_TRIPWIRE_LOG", &tripwire_log)
            .env("P11SCOPE_RECEIPT_SELF_TEST_REPORT", &report)
            .env("CARGO", guard.path().join("cargo"))
            .env("DOCKER", guard.path().join("docker"))
            .env("RUSTUP", guard.path().join("rustup"))
            .env("SUDO", guard.path().join("sudo"));
        let output = command
            .output()
            .unwrap_or_else(|error| panic!("run {lane} self-test: {error}"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tripped = fs::read_to_string(&tripwire_log).unwrap_or_default();
        if !tripped.is_empty() {
            failures.push(format!(
                "{lane} ({script}) crossed the self-test boundary: {tripped:?}"
            ));
        }
        if !output.status.success() || !(stdout.contains(marker) || stderr.contains(marker)) {
            failures.push(format!(
                "{lane} ({script}): status={:?}, marker={marker:?}, stdout={stdout:?}, stderr={stderr:?}",
                output.status.code()
            ));
        }
        if let Some(lane_cases) = lane_cases {
            match fs::symlink_metadata(&report) {
                Ok(metadata) => {
                    if !metadata.file_type().is_file()
                        || metadata.nlink() != 1
                        || metadata.permissions().mode() & 0o777 != 0o600
                    {
                        failures.push(format!(
                            "{lane} retained report must be one mode-0600 regular file"
                        ));
                    }
                    let contents = fs::read_to_string(&report).unwrap_or_default();
                    let mut observed = BTreeMap::new();
                    for line in contents.lines() {
                        *observed.entry(line).or_insert(0usize) += 1;
                    }
                    for case in COMMON_CASES.iter().chain(lane_cases.iter()) {
                        let row = format!("{case}\tOK");
                        if observed.remove(row.as_str()) != Some(1) {
                            failures.push(format!(
                                "{lane} report must retain exactly one {row:?} result"
                            ));
                        }
                    }
                    if !observed.is_empty() {
                        failures.push(format!(
                            "{lane} report contains duplicate or uncontracted rows: {observed:?}"
                        ));
                    }
                }
                Err(error) => failures.push(format!(
                    "{lane} did not retain its fixture/status/ledger report: {error}"
                )),
            }
        }
    }

    assert!(
        failures.is_empty(),
        "Task 4 receipt self-test contract failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn linux_permission_denial_classifier_accepts_eacces_and_eperm_only() {
    let status = Command::new("sh")
        .args([
            "-c",
            ". scripts/lib.sh; \
             printf '%s\n' 'open failed: Permission denied' | is_linux_permission_denial && \
             printf '%s\n' 'BPF_MAP_CREATE failed: Operation not permitted' | is_linux_permission_denial && \
             ! printf '%s\n' 'BPF_MAP_CREATE failed: Invalid argument' | is_linux_permission_denial",
        ])
        .status()
        .expect("exercise the Linux permission-denial classifier");
    assert!(
        status.success(),
        "the denial classifier rejected its contract"
    );
}

/// `scripts/attach-pod.sh` runs `p11scope profile --cgroup` against a pod the
/// operator names, so every name it accepts reaches a kubectl JSONPath filter
/// and a cgroup search. Its refusals are the contract, and they must hold with
/// no cluster, no sudo and no privileges.
#[test]
fn attach_pod_refuses_bad_arguments() {
    let output = Command::new("sh")
        .args(["scripts/attach-pod.sh", "--self-test"])
        .output()
        .expect("run attach-pod self-test");
    assert!(
        output.status.success(),
        "attach-pod self-test failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("attach-pod argument self-test: OK"));

    let script = read("scripts/attach-pod.sh");
    // The rewritten script attaches by cgroup and copies nothing: no provider
    // directory leaves the pod, and no manifest is rewritten into its mount view.
    assert!(
        script.contains("profile --cgroup"),
        "attach-pod must attach by cgroup"
    );
    for gone in [
        "rewrite_container_manifest",
        "provider-safe",
        "--trusted-workload",
    ] {
        assert!(!script.contains(gone), "attach-pod still references {gone}");
    }
}

/// F1 (Sol-full): `scripts/attach-pod.sh` must resolve the pod cgroup through
/// the shared kubelet-anchored resolver, never first-match-anywhere. A foreign
/// subtree with a colliding scope name is created FIRST so an unanchored
/// traversal meets it first (the hijack shape); the wrapper must still select
/// exactly the UID-bound kubelet pod cgroup, report the decoy, and refuse
/// ambiguity and absence loudly. The healthy twin (no decoy) proves the
/// harness and the normal path. Driven end to end with stub kubectl/timeout/
/// sudo/observer against a fabricated `P11SCOPE_CGROUP_ROOT`; a stub `find`
/// remaps the legacy hardcoded `/sys/fs/cgroup` lookup onto the fixture so a
/// first-match-anywhere regression fails by selecting the foreign scope.
/// Needs no cluster, no sudo and no privileges; the script refuses root
/// callers, so there is no drivable positive as root.
#[test]
fn attach_pod_selects_only_the_validated_pod_cgroup() {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("attach-pod scope selection needs a non-root caller (the script refuses root)");
        return;
    }
    const CID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const UID: &str = "0123abcd-4567-89ef-0123-456789abcdef";
    const OTHER_UID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let work = tempfile::tempdir().expect("create attach-pod scope fixture");
    let stub = work.path().join("stub");
    let cg = work.path().join("cg");
    let argv_path = work.path().join("argv");
    fs::create_dir(&stub).expect("create stub bin directory");
    let scope_name = format!("cri-containerd-{CID}.scope");
    // The foreign subtree is created first so an unanchored traversal meets it
    // first, exactly the hijack shape.
    let foreign_scope = cg.join("aaa-foreign.slice").join(&scope_name);
    let real_pod = cg
        .join("kubepods.slice")
        .join(format!("kubepods-pod{}.slice", UID.replace('-', "_")));
    fs::create_dir_all(&foreign_scope).expect("create foreign decoy scope");
    fs::create_dir_all(real_pod.join(&scope_name)).expect("create real pod scope");
    fs::write(cg.join("cgroup.controllers"), "").expect("write cgroup v2 sentinel");

    let real_find = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v find"])
            .output()
            .expect("locate the real find")
            .stdout,
    )
    .expect("real find path is UTF-8");
    let real_find = real_find.trim().to_string();
    assert!(
        !real_find.is_empty() && !real_find.contains([' ', '\'', '\n']),
        "unsafe real find path: {real_find:?}"
    );
    let write_stub = |name: &str, body: &str| {
        write_executable_stub_via_waited_child(
            &stub.join(name),
            format!("#!/bin/sh\n{body}").as_bytes(),
            0o700,
        );
    };
    write_stub(
        "timeout",
        r#"while [ $# -gt 0 ]; do
    case $1 in
        --signal=*|--kill-after=*) shift ;;
        --signal|--kill-after) shift 2 ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
exec "$@"
"#,
    );
    write_stub(
        "sudo",
        r#"[ "${1-}" = "-n" ] && shift
exec "$@"
"#,
    );
    // The legacy lookup hardcodes /sys/fs/cgroup; remap it onto the fixture so
    // a first-match-anywhere regression selects the foreign scope instead of
    // failing on absence. The resolver passes $CGROUP_ROOT (never the literal
    // /sys/fs/cgroup), so this stub passes its calls through untouched.
    write_stub(
        "find",
        &format!(
            r#"if [ "${{1-}}" = /sys/fs/cgroup ]; then shift; exec {real_find} "$P11SCOPE_CGROUP_ROOT" "$@"; fi
exec {real_find} "$@"
"#
        ),
    );
    write_stub(
        "kubectl",
        r#"case " $* " in
    *"containerStatuses[0].name"*) printf '%s' "good-name" ;;
    *"metadata.uid"*) printf '%s' "$FETCH_UID" ;;
    *"containerID"*) printf '%s' "containerd://$FETCH_CID" ;;
esac
"#,
    );
    write_stub(
        "observer",
        r#"printf '%s\n' "$@" > "$OBSERVER_ARGV"
exit 0
"#,
    );
    let stub_path = format!(
        "{}:{}",
        stub.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |fetch_uid: &str| {
        let _ = fs::remove_file(&argv_path);
        Command::new("sh")
            .args([
                "scripts/attach-pod.sh",
                "--pod",
                "good",
                "--namespace",
                "default",
                "--",
                "--mode",
                "metrics",
            ])
            .env("PATH", &stub_path)
            .env("P11SCOPE_OBSERVER", stub.join("observer"))
            .env("P11SCOPE_CGROUP_ROOT", &cg)
            .env("FETCH_UID", fetch_uid)
            .env("FETCH_CID", CID)
            .env("OBSERVER_ARGV", &argv_path)
            .output()
            .expect("run attach-pod.sh")
    };
    let selected_cgroup = || {
        let argv = fs::read_to_string(&argv_path).expect("observer must record its argv");
        let argv: Vec<&str> = argv.lines().collect();
        let position = argv
            .iter()
            .position(|line| *line == "--cgroup")
            .expect("observer argv has no --cgroup");
        argv.get(position + 1).expect("--cgroup value").to_string()
    };
    let log_of = |output: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };

    // Hijack refused: the foreign decoy is reported and ignored, and the
    // wrapper selects exactly the UID-bound kubelet pod cgroup.
    let hijacked = run(UID);
    let log = log_of(&hijacked);
    assert!(
        hijacked.status.success(),
        "a foreign decoy must not block the real pod: {log}"
    );
    let selected = selected_cgroup();
    assert!(
        !selected.contains("aaa-foreign"),
        "the foreign scope hijacked the observation: {selected}"
    );
    assert_eq!(
        selected,
        real_pod.display().to_string(),
        "the wrapper must select the validated pod cgroup"
    );
    assert!(
        log.contains("ignored 1 match"),
        "the foreign decoy was not reported: {log}"
    );

    // Healthy twin: with no decoy the same single match is selected.
    fs::remove_dir_all(cg.join("aaa-foreign.slice")).expect("remove the foreign decoy");
    let healthy = run(UID);
    let log = log_of(&healthy);
    assert!(
        healthy.status.success(),
        "the single valid match must be selected: {log}"
    );
    assert_eq!(
        selected_cgroup(),
        real_pod.display().to_string(),
        "the healthy twin must select the same pod cgroup"
    );

    // Ambiguity refused: the requested UID itself matching two valid kubelet
    // pod cgroups is never guessed.
    let ambiguous_pod = cg
        .join("kubelet.slice/kubelet-kubepods.slice")
        .join(format!(
            "kubelet-kubepods-pod{}.slice",
            UID.replace('-', "_")
        ));
    fs::create_dir_all(ambiguous_pod.join(&scope_name)).expect("create the ambiguous pod");
    let ambiguous = run(UID);
    let log = log_of(&ambiguous);
    assert_eq!(
        ambiguous.status.code(),
        Some(1),
        "an ambiguous container id must be refused: {log}"
    );
    assert!(
        log.contains("refusing"),
        "the ambiguous match was not refused loudly: {log}"
    );

    // Absence refused: the same container id under pods carrying other UIDs is
    // not the requested pod.
    let missing = run(OTHER_UID);
    let log = log_of(&missing);
    assert_eq!(
        missing.status.code(),
        Some(1),
        "a uid mismatch must be refused: {log}"
    );
    assert!(
        log.contains("could not locate the pod cgroup"),
        "the uid mismatch was not refused as absent: {log}"
    );
}

#[test]
fn immutable_policy_maps() {
    const BPF_F_RDONLY_PROG: u32 = 1 << 7;
    const FLAGS: usize = 4;
    let definitions = embedded_map_definitions();

    for name in [
        "CONFIG",
        "PID_FILTER",
        "DESCRIPTORS",
        "ASYNC_FUNCTIONS",
        "MECH_SHAPE",
    ] {
        assert_eq!(definitions[name][FLAGS], BPF_F_RDONLY_PROG, "{name}");
    }
    assert!(
        !definitions.contains_key("SLOT_SEMANTICS"),
        "the static slot policy must be selected by attach cookie"
    );
    assert_eq!(definitions["CGROUP_FILTER"][FLAGS], 0);
    assert_eq!(definitions["TAIL_CALLS"][FLAGS], 0);
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        // docs/privacy/allowlist-v1.md: the policy-boolean lookup is
        // "Unsafe diagnostic only", so the diagnostic object carries
        // ATTR_BOOL_BITS — still immutable like every other policy map.
        assert!(
            definitions.contains_key("ATTR_BOOL_BITS"),
            "diagnostic object misses unsafe-only map ATTR_BOOL_BITS"
        );
        assert_eq!(
            definitions["ATTR_BOOL_BITS"][FLAGS], BPF_F_RDONLY_PROG,
            "ATTR_BOOL_BITS"
        );
    } else {
        assert!(!definitions.contains_key("ATTR_BOOL_BITS"));
    }
    for name in [
        "STATS",
        "START",
        "RV_COUNTS",
        "EVENTS",
        "EVIDENCE",
        "DISCOVERY",
        "DISCOVERY_STATE",
        "COUNTERS",
        "PAUSE_PIDS",
    ] {
        assert_eq!(definitions[name][FLAGS], 0, "dynamic map {name}");
    }
}

/// In-place count-only downgrade (A′): the Detailed/journal object
/// carries a per-slot `SLOT_COUNT_ONLY` switch the entry/return
/// programs read. It is a plain `Array<u32>` over the slot universe,
/// flags 0, never frozen: userspace flips 0->1 while the slot's link
/// is live instead of detaching and reattaching.
#[test]
fn slot_count_only_switch_is_a_never_frozen_u32_array() {
    const BPF_MAP_TYPE_ARRAY: u32 = 2;
    const ENTRIES: usize = 3;
    const FLAGS: usize = 4;
    let definitions = embedded_map_definitions();
    let wide = cfg!(feature = "wide-detailed-2112");
    let switch = definitions
        .get("SLOT_COUNT_ONLY")
        .expect("the Detailed/journal object carries SLOT_COUNT_ONLY");
    assert_eq!(switch[0], BPF_MAP_TYPE_ARRAY, "map type");
    assert_eq!(switch[1], 4, "key size");
    assert_eq!(switch[2], 4, "value size");
    assert_eq!(
        switch[ENTRIES],
        if wide { 2_112 } else { 512 },
        "one cell per slot"
    );
    assert_eq!(switch[FLAGS], 0, "never frozen");
}

/// Independent marker expectation from the switch requests and the build
/// inputs, never from the build's own output.
fn artifact_expected_marker_enabled() -> bool {
    fn small_requested() -> bool {
        option_env!("P11SCOPE_SMALL_RING").is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_STATE_MAPS")
                .is_some_and(|value| value == "1" || value == "true")
            || option_env!("P11SCOPE_SMALL_DISCOVERY_RING")
                .is_some_and(|value| value == "1" || value == "true")
    }
    let journal_selected = match option_env!("P11SCOPE_JOURNAL") {
        None => {
            !cfg!(feature = "unsafe-unvalidated-metadata")
                && !small_requested()
                && option_env!("P11SCOPE_JOURNAL_PROOF") != Some("1")
                && option_env!("P11SCOPE_IMAGE_BANK_PROOF") != Some("1")
                && option_env!("P11SCOPE_COUNTER_ARTIFACTS") != Some("1")
        }
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_JOURNAL request {other:?}"),
    };
    match option_env!("P11SCOPE_BIRTH_MARKER") {
        None => journal_selected,
        Some("1") => true,
        Some("0") => false,
        Some(other) => panic!("malformed P11SCOPE_BIRTH_MARKER request {other:?}"),
    }
}

/// The frozen inventory in `scripts/check-bpf-map-defs.py` is what the G3
/// privacy lane, the induced-gaps lane, and the Lane 14 receipt compare a built
/// object against, so it must match the object this crate embeds — `--self-test`
/// only ever checked the freeze against itself. Under
/// `unsafe-unvalidated-metadata` the embedded object is the diagnostic one.
#[test]
fn frozen_policy_inventory_matches_embedded_object() {
    if cfg!(feature = "unsafe-unvalidated-metadata") {
        let parsed = aya_obj::Object::parse(p11scope::EBPF_OBJECT)
            .expect("parse the embedded diagnostic object");
        let btf = parsed.btf.expect("diagnostic global helpers require BTF");
        assert!(
            parsed.btf_ext.is_some(),
            "diagnostic function info is missing"
        );
        for helper in [
            "p11_decode_params",
            "p11_walk_template",
            "p11_walk_template_types",
        ] {
            btf.id_by_type_name_kind(helper, aya_obj::btf::BtfKind::Func)
                .unwrap_or_else(|error| {
                    panic!("missing diagnostic BTF function {helper}: {error}")
                });
        }
    }
    let directory = tempfile::tempdir().expect("temporary inventory directory");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let wide = cfg!(feature = "wide-detailed-2112");
    let unsafe_build = cfg!(feature = "unsafe-unvalidated-metadata");
    let marker = artifact_expected_marker_enabled();
    // The loader-gate selection is read from the embedded object
    // itself (the bank-B map is present only in gate builds), never
    // from ambient build environment.
    let gate = aya_obj::Object::parse(p11scope::EBPF_OBJECT)
        .expect("parse embedded object for gate selection")
        .maps
        .contains_key("TASK_COOKIE_B");
    if marker && unsafe_build {
        eprintln!(
            "explicit-marker test shape on a journalless unsafe build; no frozen variant covers it"
        );
        return;
    }
    if gate && (wide || unsafe_build) {
        eprintln!("gate test shape on a wide/diagnostic build; no frozen variant covers it");
        return;
    }
    let (variant, other_metadata, other_capacity) = if gate {
        ("default-gate", "default", "diagnostic")
    } else {
        match (wide, unsafe_build) {
            (false, false) if marker => ("default", "diagnostic", "wide-default"),
            (false, false) => ("default-no-marker", "default", "wide-default"),
            (false, true) => ("diagnostic", "default", "wide-diagnostic"),
            (true, false) if marker => ("wide", "wide-default", "default"),
            (true, false) => ("wide-default", "wide", "default"),
            (true, true) => ("wide-diagnostic", "wide-default", "diagnostic"),
        }
    };
    // Stage A plus image continuity: four additional private maps, one
    // pre-mm hook and one same-object task iterator. H7 slice B adds the
    // three subordinate-custody maps (OBJECT_START, OBJECT_DESCRIPTORS,
    // OBJECT_ZERO) with no new programs. Selected detailed adds the
    // three SELECTED_* maps and the bootstrap/cgroup-migrate programs.
    // The birth-marker control map and the PID-scope start-time witness
    // (PID_START_TICK) add two maps without a new program in carriable
    // builds; journalless builds omit them, and the unsafe
    // decoder maps add two more maps with five extra programs.
    // The 7.3+ exec-release and 6/7-argument copy_vma variants add one
    // program each; one of each pair loads. The loader gate adds five
    // maps (bank B, select word, gate rows/control) with no new program.
    // The ring cross-check adds the PRODUCED submitted-counter map to
    // every object, so every count below is one above its pre-ringcheck
    // value; the gate count also repairs its birth off-by-one (the
    // comment always said default plus five, the tuple said 48). The
    // in-place downgrade adds the SLOT_COUNT_ONLY switch map to every
    // Detailed/journal object, so every count below is one above its
    // pre-switch value.
    let (maps, programs) = if gate {
        (51, 22)
    } else if unsafe_build {
        (46, 27)
    } else if wide {
        if marker { (46, 22) } else { (44, 22) }
    } else if marker {
        (46, 22)
    } else {
        (44, 22)
    };
    let report = run_ok(
        "python3",
        &[
            "-I",
            "scripts/check-bpf-map-defs.py",
            "--inventory",
            variant,
            object.to_str().unwrap(),
        ],
    );
    // Printed, not just carried in the assert message: the hosted step runs with
    // --nocapture so this line is the wave's exit evidence in the job log.
    println!("{report}");
    assert!(
        report.contains(&format!(
            "inventory {variant}: maps={maps} programs={programs} OK"
        )),
        "{report}"
    );
    // The count line alone would still print if `--inventory` stopped validating.
    // Both the metadata shape and the capacity profile must reject this object.
    for other in [other_metadata, other_capacity] {
        let control = Command::new("python3")
            .args([
                "-I",
                "scripts/check-bpf-map-defs.py",
                "--inventory",
                other,
                object.to_str().unwrap(),
            ])
            .output()
            .expect("run the inventory negative control");
        let reason = String::from_utf8_lossy(&control.stderr);
        assert!(
            !control.status.success() && reason.contains(&format!("{other} map inventory differs")),
            "the {other} freeze must reject the {variant} object BY COMPARING IT: any other \
             non-zero exit (an unknown variant, a missing file) would satisfy a bare status \
             check while nothing was compared. stderr was: {reason}"
        );
    }
}

/// The Detailed programs gate every capture access on the STOP_GATE
/// admission discipline: a STOP_GATE relocation, a compare-exchange read
/// before the first capture-map or native-helper access, and a balancing
/// decrement on every exit path. The static entry/return programs and the
/// discovery, lifecycle and native fork programs enter through the gate;
/// the template continuation and the interface-list worker carry admission
/// across their tail calls instead of re-checking. Under
/// `unsafe-unvalidated-metadata` the embedded object is the diagnostic one.
#[test]
fn static_detailed_programs_honor_the_stop_gate() {
    let directory = tempfile::tempdir().expect("temporary stop-gate object");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let variant = if cfg!(feature = "unsafe-unvalidated-metadata") {
        "unsafe"
    } else {
        "default"
    };
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "tests/python/test_stop_gate_object.py", "--object"])
        .arg(&object)
        .args(["--variant", variant])
        .output()
        .expect("execute stop-gate object contracts");
    assert!(
        output.status.success(),
        "stop-gate contracts: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The diagnostic decoder/walkers are verified once per load only as
/// GLOBAL functions; a STATIC helper would be re-explored per caller
/// state and could exceed the oldest supported verifier's budget again.
/// The inventory freeze pins their names, this pins their linkage, with
/// negative controls for a STATIC ELF binding and BTF record. Under
/// `unsafe-unvalidated-metadata` the embedded object is the diagnostic one.
#[test]
fn diagnostic_helpers_require_global_linkage() {
    let directory = tempfile::tempdir().expect("temporary linkage object");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let variant = if cfg!(feature = "unsafe-unvalidated-metadata") {
        "unsafe"
    } else {
        "default"
    };
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["-I", "tests/python/test_diagnostic_linkage.py", "--object"])
        .arg(&object)
        .args(["--variant", variant])
        .output()
        .expect("execute diagnostic linkage contracts");
    assert!(
        output.status.success(),
        "diagnostic linkage contracts: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn descriptor_cookie_and_consumers_source_guard_rejects_contract_regressions() {
    let attach = read("src/attach.rs");
    let ebpf = read("crates/ebpf/src/main.rs");
    let owner = read("crates/ebpf/native/task_owner.c");
    let flow = read("crates/ebpf-common/src/object_flow.rs");

    assert_static_descriptor_cookie_contract(&attach, &ebpf, &owner, &flow).unwrap();
    let scheduling = between(
        &attach,
        "fn attach_targets_observed_with_roots(",
        "fn standard_async_catalog",
    );
    let return_attach = "attach(slot_return, slot, slot_attach_point(slot))";
    let entry_attach = "attach(program, slot, slot_attach_point(slot))";
    let late_return = scheduling
        .replacen(return_attach, "missing_return()", 1)
        .replacen(entry_attach, &format!("{entry_attach}; {return_attach}"), 1);
    for (mutant, reason) in [
        (late_return, "return-before-entry attachment"),
        (
            scheduling.replacen("\"p11_return\"", "\"p11_entry\"", 1),
            "selected return root",
        ),
        (
            scheduling.replacen("!return_attached.contains(&slot.index)", "false", 1),
            "return failure entry suppression",
        ),
    ] {
        assert_ne!(
            mutant, scheduling,
            "{reason} mutation changes the scheduler"
        );
        let changed = attach.replacen(scheduling, &mutant, 1);
        let error = assert_static_descriptor_cookie_contract(&changed, &ebpf, &owner, &flow)
            .expect_err("the actual scheduler mutation must violate its contract");
        assert!(error.contains(reason), "{reason}: {error}");
    }
    let remove_start = between(
        &owner,
        "static __always_inline long start_remove_reason",
        "__attribute__((noinline)) long p11_owner_start_remove(",
    );
    let slot_bound = "key->slot >= P11SCOPE_OWNER_SLOT_BOUND || key->pad";
    for (marker, replacement, reason) in [
        (slot_bound, "key->pad", "omitted slot bound"),
        (
            slot_bound,
            "key->slot >= P11SCOPE_OWNER_SLOT_BOUND && key->pad",
            "bypassed slot bound",
        ),
        (
            slot_bound,
            "key->slot >= P11SCOPE_OWNER_SLOT_BOUND",
            "omitted key pad check",
        ),
        (
            "if (!start_key_valid(owner, key)) {",
            "if (0) {",
            "bypassed key validation",
        ),
        (
            "long rc = remove_start(ctl, owner, key, reason);",
            "long rc = 0;",
            "skipped START retirement",
        ),
        (
            "long rc = remove_start(ctl, owner, key, reason);",
            "long rc = remove_start(ctl, owner, key, P11_OWNER_START_REASON_RETURN);",
            "discarded retirement reason",
        ),
    ] {
        assert_eq!(
            remove_start.matches(marker).count(),
            1,
            "{reason} must target the actual shared removal helper"
        );
        let changed_remove = remove_start.replacen(marker, replacement, 1);
        assert_ne!(
            changed_remove, remove_start,
            "{reason} mutation must change the remover"
        );
        let changed_owner = owner.replacen(remove_start, &changed_remove, 1);
        assert_ne!(changed_owner, owner, "{reason} must change the real source");
        assert!(
            assert_static_descriptor_cookie_contract(&attach, &ebpf, &changed_owner, &flow)
                .is_err(),
            "native START remover must reject {reason}"
        );
    }
    for (forwarding, replacements, contract) in [
        (
            "return start_remove_reason(key, required, P11_OWNER_START_REASON_RETURN);",
            [
                "return 0;",
                "return start_remove_reason(key, P11_OWNER_START_REASON_RETURN, required);",
                "return start_remove_reason(key, required, P11_OWNER_START_REASON_EXEC_EXIT);",
            ],
            "ordinary START remove forwarding",
        ),
        (
            "return start_remove_reason(key, required, reason);",
            [
                "return 0;",
                "return start_remove_reason(key, reason, required);",
                "return start_remove_reason(key, required, P11_OWNER_START_REASON_RETURN);",
            ],
            "journal START remove forwarding",
        ),
    ] {
        assert_eq!(owner.matches(forwarding).count(), 1, "{contract} is unique");
        for replacement in replacements {
            let changed_owner = owner.replacen(forwarding, replacement, 1);
            assert_ne!(
                changed_owner, owner,
                "{contract} mutation changes real code"
            );
            let error =
                assert_static_descriptor_cookie_contract(&attach, &ebpf, &changed_owner, &flow)
                    .expect_err("bypassed or swapped START forwarding must fail");
            assert!(error.contains(contract), "{contract}: {error}");
        }
    }
    let dropped_return_descriptor = attach.replacen(
        "cookie: Some(attach_cookie(slot.index, slot.descriptor_index)),",
        "cookie: Some(attach_cookie(slot.index, 0)),",
        1,
    );
    assert!(
        assert_static_descriptor_cookie_contract(&dropped_return_descriptor, &ebpf, &owner, &flow)
            .is_err(),
        "the return attach site must carry the descriptor word"
    );

    let overwrite = ebpf.replacen(
        ".insert(key, &one, aya_ebpf::bindings::BPF_NOEXIST as u64)",
        ".insert(key, &one, 0)",
        1,
    );
    assert_ne!(
        overwrite, ebpf,
        "RV_COUNTS overwrite mutation must change the source"
    );
    assert!(
        assert_static_descriptor_cookie_contract(&attach, &overwrite, &owner, &flow).is_err(),
        "an RV_COUNTS create that may overwrite a concurrent row must be rejected"
    );
    let high_word_stats = ebpf.replacen(
        "if let Some(stats) = STATS.get_ptr_mut(slot) {",
        "if let Some(stats) = STATS.get_ptr_mut(cookie_descriptor(cookie_of(&ctx))) {",
        1,
    );
    assert!(
        assert_static_descriptor_cookie_contract(&attach, &high_word_stats, &owner, &flow).is_err(),
        "a slot consumer must not use the descriptor word"
    );

    let no_count_only_fallback =
        ebpf.replacen(".unwrap_or(SlotSemantics::COUNT_ONLY)", ".unwrap()", 1);
    assert!(
        assert_static_descriptor_cookie_contract(&attach, &no_count_only_fallback, &owner, &flow)
            .is_err(),
        "a missing descriptor must remain count-only"
    );

    let template_second_start = ebpf
        .find("pub fn p11_entry_template_second(ctx: ProbeContext) -> u32 {")
        .expect("template-second entry must exist");
    let template_second_end = ebpf[template_second_start..]
        .find("fn record_aggregate_start(")
        .map(|offset| template_second_start + offset)
        .expect("template-second entry must end before record_aggregate_start");
    let template_second = &ebpf[template_second_start..template_second_end];
    let low_word_slot = "        slot,\n        _pad: 0,";
    assert_eq!(
        template_second.matches(low_word_slot).count(),
        1,
        "the negative control must target exactly the template-second key"
    );
    let mutated_template_second = template_second.replacen(
        low_word_slot,
        "        slot: cookie_descriptor(cookie_of(&ctx)),\n        _pad: 0,",
        1,
    );
    assert_ne!(
        template_second, mutated_template_second,
        "the template-second negative control must actually change the source"
    );
    let template_second_high_word_slot = format!(
        "{}{}{}",
        &ebpf[..template_second_start],
        mutated_template_second,
        &ebpf[template_second_end..]
    );
    let bypassed_primary_semantics = ebpf.replacen(
        "    let semantics = if count_only {\n        SlotSemantics::COUNT_ONLY\n    } else {\n        semantics_of(&ctx)\n    };\n    if let Some(value) = capture_scalar(&ctx, semantics.session_arg, layout, start) {",
        "    let semantics = SlotSemantics::COUNT_ONLY;\n    if let Some(value) = capture_scalar(&ctx, semantics.session_arg, layout, start) {",
        1,
    );
    assert_eq!(
        [
            assert_static_descriptor_cookie_contract(
                &attach,
                &template_second_high_word_slot,
                &owner,
                &flow,
            )
            .is_err(),
            assert_static_descriptor_cookie_contract(
                &attach,
                &bypassed_primary_semantics,
                &owner,
                &flow,
            )
            .is_err(),
        ],
        [true, true],
        "the template-tail slot and every descriptor consumer must use the shared cookie path"
    );
}

#[test]
fn compiled_birth_and_interface_name_contracts() {
    let directory = tempfile::tempdir().expect("temporary discovery-flow object");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let variant = if cfg!(feature = "unsafe-unvalidated-metadata") {
        "unsafe"
    } else {
        "default"
    };
    let output = Command::new("python3")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "-I",
            "tests/python/test_discovery_flow_object.py",
            "--object",
        ])
        .arg(&object)
        .args(["--variant", variant])
        .output()
        .expect("execute compiled birth and interface-name contracts");
    assert!(
        output.status.success(),
        "discovery-flow contracts: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn live_discovery_host_contract_is_opaque_fixed_purpose_and_owned_child_only() {
    let attach = read("src/attach.rs");
    let scope = read("src/scope.rs");
    let events = read("src/events.rs");
    let hooks = read("src/discovery/hooks.rs");
    let engine = read("src/discovery/engine.rs");
    let library = read("src/lib.rs");
    let main = read("src/main.rs");
    let pause = read("src/discovery/pause.rs");
    let run = read("src/run.rs");

    assert_live_discovery_host_contract(&attach, &scope, &events, &hooks, &engine, &main, &run)
        .unwrap();
    assert_owned_run_pause_internal_contract(
        &attach, &events, &engine, &library, &main, &pause, &run,
    )
    .unwrap();

    let assert_rejects_attach_mutation = |source: &str, message: &str| {
        assert!(
            assert_live_discovery_host_contract(
                source, &scope, &events, &hooks, &engine, &main, &run,
            )
            .is_err(),
            "{message}"
        );
    };
    let missing_pair_slot_set = attach.replacen(
        "write(state, PAIR_CALLS_SECOND_SLOT)?;",
        "write(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
        1,
    );
    assert_rejects_attach_mutation(
        &missing_pair_slot_set,
        "PAIR_CALLS slot 0 publication must be required",
    );
    let missing_retired_slot_read = attach.replacen(
        "read(state, TAIL_CALLS_TEMPLATE_SECOND_SLOT)?;",
        "read(state, TAIL_CALLS_INTERFACE_WORKER_SLOT)?;",
        1,
    );
    assert_rejects_attach_mutation(
        &missing_retired_slot_read,
        "TAIL_CALLS retired slot readback must be required",
    );
    let missing_worker_readback = attach.replacen(
        "if actual_worker != Some(worker_id)",
        "if actual_second != Some(worker_id)",
        1,
    );
    assert_rejects_attach_mutation(
        &missing_worker_readback,
        "TAIL_CALLS worker readback must be required",
    );
    let unpinned_selected_scope =
        attach.replacen("NonZeroU32::new(pin.pid())", "NonZeroU32::new(0)", 1);
    assert_rejects_attach_mutation(
        &unpinned_selected_scope,
        "selected scope must come from the owned-process pin",
    );
    let worker_attach = attach.replacen(
        "attach(program, slot, slot_attach_point(slot))",
        "attach(\"interface_list_worker\", slot, slot_attach_point(slot))",
        1,
    );
    assert_ne!(
        attach, worker_attach,
        "worker attach-site mutation must apply"
    );
    assert_eq!(
        assert_live_discovery_host_contract(
            &worker_attach,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
            &run,
        )
        .unwrap_err(),
        "interface-list worker must be loaded but never attached"
    );
    let benign_worker_comment = attach.replacen(
        "fn attach_targets_with(",
        "fn attach_targets_with(/* interface_list_worker remains unattached */",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &benign_worker_comment,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
            &run,
        )
        .is_ok(),
        "a benign worker comment must not count as an attachment"
    );
    let swapped_worker_fd = attach.replacen(
        "tails.set(slot, &worker_fd, 0)?;",
        "tails.set(slot, &second_fd, 0)?;",
        1,
    );
    assert_ne!(
        attach, swapped_worker_fd,
        "worker FD swap mutation must apply"
    );
    assert_rejects_attach_mutation(
        &swapped_worker_fd,
        "TAIL_CALLS slot 0 must retain the loaded worker FD",
    );
    let swapped_second_fd = attach.replacen(
        "pairs.set(slot, &second_fd, 0)?;",
        "pairs.set(slot, &worker_fd, 0)?;",
        1,
    );
    assert_ne!(
        attach, swapped_second_fd,
        "second FD swap mutation must apply"
    );
    assert_rejects_attach_mutation(
        &swapped_second_fd,
        "PAIR_CALLS slot 0 must retain the loaded template-second FD",
    );

    let public_run = library.replacen("pub(crate) mod run;", "pub mod run;", 1);
    assert!(
        assert_owned_run_pause_internal_contract(
            &attach,
            &events,
            &engine,
            &public_run,
            &main,
            &pause,
            &run,
        )
        .is_err(),
        "Task 7 must not broaden the public library surface"
    );

    let public_ebpf = attach.replacen("pub(crate) ebpf: Ebpf,", "pub ebpf: Ebpf,", 1);
    assert!(
        assert_live_discovery_host_contract(
            &public_ebpf,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
            &run,
        )
        .is_err(),
        "a mutable Ebpf must not escape to the binary or external callers"
    );
    let fabricated = attach.replacen("    tgid: u32,", "    pub tgid: u32,", 1);
    assert!(
        assert_live_discovery_host_contract(
            &fabricated,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
            &run,
        )
        .is_err(),
        "the owned capability fields must remain opaque"
    );
    let armed_engine = engine.replacen(
        "self.start_session_with(policy, None, None, ring_bytes, backend)",
        "self.start_owned_session(policy, child, backend)",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &attach,
            &scope,
            &events,
            &hooks,
            &armed_engine,
            &main,
            &run,
        )
        .is_err(),
        "ordinary start must not gain an owned pause capability"
    );
    let shared_malformed = events.replacen(
        "pub(crate) type OwnedDiscoveryDrain = DiscoveryDrain<aya::maps::RingBuf<MapData>>;",
        "pub(crate) type OwnedDiscoveryDrain = GenericDrain<aya::maps::RingBuf<MapData>>;",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &attach,
            &scope,
            &shared_malformed,
            &hooks,
            &engine,
            &main,
            &run,
        )
        .is_err(),
        "DISCOVERY must keep its own retained fixed-purpose drain owner"
    );
    let drifted_cgroup_metadata = attach.replacen(
        "map_metadata(MapType::CgroupArray, 4, 4, 1, 0)",
        "map_metadata(MapType::CgroupArray, 4, 8, 1, 0)",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &drifted_cgroup_metadata,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
            &run,
        )
        .is_err(),
        "CGROUP_FILTER value-width drift must fail the exact metadata contract"
    );
    let skipped_policy_barrier = attach.replacen(
        "        validate_policy_maps(&ebpf, object_has_unsafe)",
        "        skip_policy_validation(&ebpf, object_has_unsafe)",
        1,
    );
    assert!(
        assert_live_discovery_host_contract(
            &skipped_policy_barrier,
            &scope,
            &events,
            &hooks,
            &engine,
            &main,
            &run,
        )
        .is_err(),
        "policy-map metadata must be validated before publication"
    );
    let build_wide_gate = attach.replacen(
        "identity_gate_required(counter.is_some())",
        "LOADER_GATE_BUILD",
        1,
    );
    assert_ne!(
        attach, build_wide_gate,
        "build-wide gate mutation must apply"
    );
    assert_rejects_attach_mutation(
        &build_wide_gate,
        "the PrepareIdentity arm must derive the gate per object",
    );
    let second_start_route = engine.replacen(
        "                Session::start_for_capture(\n",
        "                Session::start_for_capture(\n                Session::start_for_capture(\n",
        1,
    );
    assert_ne!(
        engine, second_start_route,
        "second start-route mutation must apply"
    );
    assert_eq!(
        assert_live_discovery_host_contract(
            &attach,
            &scope,
            &events,
            &hooks,
            &second_start_route,
            &main,
            &run,
        )
        .unwrap_err(),
        "Engine must own one shared Session::start route and one owned-child capability caller"
    );
    let escaped_counter_route = main.replacen(
        "fn main() {",
        "fn main() {\n    let _ = Session::start_counter(",
        1,
    );
    assert_ne!(
        main, escaped_counter_route,
        "escaped counter-route mutation must apply"
    );
    assert_eq!(
        assert_live_discovery_host_contract(
            &attach,
            &scope,
            &events,
            &hooks,
            &engine,
            &escaped_counter_route,
            &run,
        )
        .unwrap_err(),
        "Engine must own one shared Session::start route and one owned-child capability caller"
    );
}

#[test]
fn live_discovery_bpf_classification_is_exact_and_output_only() {
    let source = read("crates/ebpf/src/main.rs");
    let owner = read("crates/ebpf/native/task_owner.c");
    let engine = read("src/discovery/engine.rs");
    assert_discovery_owner_seam(&source, &owner).unwrap();
    let classifier = between(
        &source,
        "fn classify_direct_interface(",
        "#[inline(never)]\nfn emit_export(",
    );
    assert!(
        classifier.contains("let mut bytes = [0u8; 9];"),
        "the ninth byte must distinguish an exact standard name from a longer prefix"
    );
    assert!(
        classifier.contains("read == 8 && bytes[..8] == *b\"PKCS 11\\0\""),
        "interface classification must require the exact eight-byte string"
    );

    let export_symbol = between(
        &source,
        "fn export_symbol_id(cookie: u64)",
        "fn export_state_key<",
    );
    assert!(export_symbol.contains("decode_export_attach_cookie(cookie)?"));
    assert!(!export_symbol.contains("as u32"));
    let export_key = between(&source, "fn export_state_key<", "fn insert_export_state(");
    assert_eq!(export_key.matches("bpf_get_attach_cookie").count(), 1);
    assert!(export_key.contains("export_symbol_id(attach_cookie)?"));
    assert!(export_key.contains("attach_cookie,"));
    let export_planning = between(
        &engine,
        "let cookie = if let Some(binding) = selection_binding",
        "collected.dynamic.push(DynamicExportWork",
    );
    assert!(export_planning.contains("export_attach_cookie(object.0, context_case_id, hook_id)"));
    assert!(export_planning.contains("collected.required_seed_complete = false"));
    assert!(export_planning.contains("self.mark_partial("));
    assert!(!export_planning.contains("unwrap_or(u64::from(hook_id))"));

    let function_return = between(
        &source,
        "pub fn function_list_return(ctx: RetProbeContext) -> u32 {",
        "#[uprobe]\npub fn interface_list_entry",
    );
    assert!(function_return.contains("export_symbol_id(key.attach_cookie)"));
    assert!(!function_return.contains("key.attach_cookie as u32"));

    let listed = between(
        &source,
        "pub fn interface_list_return(ctx: RetProbeContext) -> u32 {",
        "#[uretprobe]\npub fn interface_list_worker",
    );
    assert!(!listed.contains("while interface_index < 16"));
    assert!(!listed.contains("classify_direct_interface("));
    for marker in [
        "let active_count = count.min(u64::from(DISCOVERY_INTERFACES));",
        "if active_count == 0",
        "if state.arg0 == 0",
        "checked_add((active_count - 1) * layout.interface().stride as u64)",
        "interface_continuation_pack(count, 0, symbol_id)",
        "export_symbol_id(entry_key.attach_cookie)",
        "take_export_state(&ctx, scope.is_some())",
        "StateKey {",
        "attach_cookie: 0",
        "BPF_NOEXIST",
        "TAIL_CALLS.tail_call(&ctx, TAIL_CALLS_INTERFACE_WORKER_SLOT)",
        "fail_export_state(&key)",
    ] {
        assert!(listed.contains(marker), "return contract misses {marker}");
    }

    let worker = between(
        &source,
        "pub fn interface_list_worker(ctx: RetProbeContext) -> u32 {",
        "#[uprobe]\npub fn interface_entry",
    );
    assert_eq!(
        worker.matches("classify_direct_interface(").count(),
        1,
        "worker must own the sole direct classifier call"
    );
    assert!(
        !worker.contains("export_state_key(&ctx)"),
        "worker must use a fixed zero-cookie state key"
    );
    for marker in [
        "StateKey {",
        "pid_tgid: helpers::bpf_get_current_pid_tgid()",
        "attach_cookie: 0",
        "interface_continuation_unpack(state.arg1)",
        "owned_discovery_get(&key, true)",
        "DISCOVERY_INTERFACES",
        "(u64::from(symbol_id) << 32)",
        "if active_count == 0",
        "checked_mul(layout.interface().stride as u64)",
        "interface_continuation_next(state.arg1)",
        "BPF_EXIST",
        "TAIL_CALLS.tail_call(&ctx, TAIL_CALLS_INTERFACE_WORKER_SLOT)",
        "fail_export_state(&key)",
        "finish_export_state(&key)",
    ] {
        assert!(worker.contains(marker), "worker contract misses {marker}");
    }

    assert!(source.contains("while pointer_index < 104"));

    for path in ["src/render.rs", "src/trace.rs", "src/output.rs"] {
        assert!(
            !read(path).contains("send_signal_rc"),
            "private helper result escaped into {path}"
        );
    }
}

#[test]
fn selection_transport_never_carries_name_bytes() {
    let common = read("crates/ebpf-common/src/lib.rs");
    let source = read("crates/ebpf/src/main.rs");
    let owner = read("crates/ebpf/native/task_owner.c");
    assert_discovery_owner_seam(&source, &owner).unwrap();
    for marker in [
        "pub return_rv: u64",
        "pub request_flags: u64",
        "pub binding_id: u64",
        "DISCOVERY_VERSION_V3_2",
        "record.binding_id != 0",
    ] {
        assert!(
            common.contains(marker),
            "selection transport misses {marker}"
        );
    }
    let entry = between(
        &source,
        "pub fn interface_entry(ctx: ProbeContext)",
        "#[uretprobe]\npub fn interface_return",
    );
    for marker in [
        "classify_selection_name",
        "classify_selection_version",
        "arg_u64(&ctx, 3, layout)",
        "insert_selection_state",
    ] {
        assert!(entry.contains(marker), "selection entry misses {marker}");
    }
    let gate = entry
        .find("scope_auth()")
        .expect("selection entry must gate before reading arguments");
    let first_arg = entry
        .find("arg_u64(&ctx")
        .expect("selection entry must retain only classified scalar arguments");
    assert!(
        gate < first_arg,
        "selection scope must precede argument reads"
    );
    let aggregate = entry
        .find("FLAG_POLICY_AGGREGATE")
        .expect("selection entry must gate aggregate policy");
    assert!(
        aggregate < first_arg,
        "aggregate policy must precede argument reads"
    );
    let discovery_initializer = between(
        &source,
        "// DISCOVERY_INITIALIZER_BEGIN",
        "// DISCOVERY_INITIALIZER_END",
    );
    assert_eq!(
        discovery_initializer
            .matches("core::ptr::write_volatile(words.add(")
            .count(),
        115,
        "the record initializer must use exactly 115 ordered stores"
    );
    assert!(!entry.contains("arg3:"));
    assert!(entry.contains("arg0: pp_interface"));
    assert!(entry.contains("arg1: selection_request_word"));
    assert!(entry.contains("arg2: flags"));
    assert!(!entry.contains("bpf_probe_read_user_str"));
    assert!(!entry.contains("name_ptr"));
    let returned = between(
        &source,
        "pub fn interface_return(ctx: RetProbeContext)",
        "fn loader_cookie_of",
    );
    for marker in ["take_selection_state", "return_rv", "binding_id"] {
        assert!(
            returned.contains(marker),
            "selection return misses {marker}"
        );
    }
    assert!(returned.contains("classify_indirect_interface"));
    assert!(returned.contains("if rv != 0"));
    let unscoped_cleanup = returned
        .find("take_selection_state(&ctx, false)")
        .expect("out-of-scope return must remove owned selection state");
    let abi_cleanup = returned
        .find("discard_export_state(&key)")
        .expect("unknown-ABI return must remove owned selection state");
    let aggregate = returned
        .find("FLAG_POLICY_AGGREGATE")
        .expect("selection return must gate aggregate policy");
    let accepted_take = returned
        .find("let Some((key, state)) = take_selection_state(&ctx, scope.is_some())")
        .expect("accepted selection return must take its paired state");
    assert!(unscoped_cleanup < abi_cleanup && abi_cleanup < aggregate);
    assert!(aggregate < accepted_take);
    let aggregate_gate = &returned[aggregate..accepted_take];
    assert!(aggregate_gate.contains("return 0;"));
    assert!(!aggregate_gate.contains("classify_indirect_interface"));
    assert!(!aggregate_gate.contains("bpf_probe_read_user"));
    assert!(!aggregate_gate.contains("take_selection_state"));
    assert!(returned.contains("let scope = scope_auth();"));
    assert!(returned.contains("take_selection_state(&ctx, scope.is_some())"));
    assert!(returned.contains("let Some(scope) = scope else"));
    let nonzero = between(returned, "if rv != 0 {", "    } else {");
    assert!(!nonzero.contains("classify_indirect_interface"));
    assert!(!nonzero.contains("bpf_probe_read_user"));
    assert!(returned.contains("pause_eligible: rv == 0"));
    let insertion = between(
        &source,
        "fn insert_selection_state(",
        "fn take_selection_state(",
    );
    assert!(insertion.contains("BPF_NOEXIST"));
    assert!(insertion.contains("owned_discovery_insert(&key, &state"));
    assert!(insertion.contains("DISCOVERY_COUNTER_EXPORT_STATE_FAILURES"));
    let take = between(
        &source,
        "fn take_selection_state(",
        "#[uprobe]\npub fn function_list_entry",
    );
    assert!(take.contains("owned_discovery_get(&key, false)"));
    assert!(take.contains("owned_discovery_remove(&key, state_present)"));
    let unindexed_collision = owner.replacen(
        "            bookkeeping(ctl, OWNER_DIRECTORY_MISMATCH);\n        release_empty(ctl, owner);",
        "            count(&ctl->admission_failures);\n        release_empty(ctl, owner);",
        1,
    );
    assert_ne!(
        owner, unindexed_collision,
        "unindexed collision poison mutation must apply"
    );
    assert!(
        assert_discovery_owner_seam(&source, &unindexed_collision).is_err(),
        "an unindexed numeric collision must still poison the owner"
    );
    let detail_only = owner.replacen(
        "poison(ctl, OWNER_BOOKKEEPING_FAILED | detail);",
        "poison(ctl, detail);",
        1,
    );
    assert_ne!(owner, detail_only, "bookkeeping mutation must apply");
    assert!(
        assert_discovery_owner_seam(&source, &detail_only).is_err(),
        "a bookkeeping sub-reason must never replace OWNER_BOOKKEEPING_FAILED"
    );
    let indirect = between(
        &source,
        "fn classify_indirect_interface(",
        "#[inline(never)]\nfn emit_export(",
    );
    assert!(indirect.contains("read_word(address, layout)"));
    assert!(indirect.contains("classify_direct_interface"));
    let selection_key = between(
        &source,
        "fn selection_state_key<",
        "fn classify_selection_name(",
    );
    assert_eq!(selection_key.matches("bpf_get_attach_cookie").count(), 1);
    assert!(selection_key.contains("attach_cookie != 0"));
    assert!(!selection_key.contains("as u32"));
    assert!(!selection_key.contains(">>"));
    assert!(!selection_key.contains("&="));
    let assert_state_key_domains = |candidate: &str| {
        assert_eq!(candidate.matches("domain: STATE_DOMAIN_EXPORT").count(), 3);
        assert_eq!(
            candidate.matches("domain: STATE_DOMAIN_SELECTION").count(),
            1
        );
    };
    assert_state_key_domains(&source);
    let missing_selection_domain = source.replacen("domain: STATE_DOMAIN_SELECTION,", "", 1);
    assert!(
        std::panic::catch_unwind(|| assert_state_key_domains(&missing_selection_domain)).is_err()
    );
    let wrong_selection_domain = source.replacen(
        "domain: STATE_DOMAIN_SELECTION",
        "domain: STATE_DOMAIN_EXPORT",
        1,
    );
    assert!(
        std::panic::catch_unwind(|| assert_state_key_domains(&wrong_selection_domain)).is_err()
    );
    let request_name = between(
        &source,
        "fn classify_selection_name(",
        "fn classify_selection_version(",
    );
    let request_version = between(
        &source,
        "fn classify_selection_version(",
        "fn selection_request_word(",
    );
    assert!(request_name.contains("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES"));
    assert!(request_version.contains("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES"));
    let emitter = between(
        &source,
        "fn emit_export(payload: &ExportPayload",
        "#[inline(always)]\nfn classify_export",
    );
    assert_eq!(
        emitter.matches("while pointer_index < 104").count(),
        1,
        "export emission must have one bounded table walker"
    );
    for path in ["src/metrics.rs", "src/trace.rs", "src/output.rs"] {
        let consumer = read(path);
        assert!(!consumer.contains("request_flags"));
        assert!(!consumer.contains("binding_id"));
    }
}

#[test]
fn image_identity_native_core_fixture_is_independent() {
    run_native_python_suite(
        "tests/python/test_image_identity_core.py",
        "IdentityCoreTests",
    );
}

#[test]
fn image_identity_native_control_refuses_invalid_and_exhausted_tickets() {
    let directory = tempfile::tempdir().expect("temporary native identity test");
    let binary = directory.path().join("helper-tests");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/image-identity/helper_tests.c",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("execute clang-18 for native identity regression");
    assert!(
        compile.status.success(),
        "native compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(binary)
        .output()
        .expect("execute native identity regression");
    assert!(
        run.status.success(),
        "native identity regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// Regression (first host load, 7.0): an unflavored partial `task_struct`
/// in the instance unit was conflated after bitcode linking with
/// image_identity.h's shape, so CO-RE resolved `current->mm` to another
/// field and every own-mm mutation counted as remote. Every kernel shape the
/// instance unit defines must carry its own CO-RE flavor.
#[test]
fn instance_epoch_kernel_shapes_are_flavored_apart_from_other_units() {
    let source = read("crates/ebpf/native/instance_epoch.c");
    let mut shapes = 0;
    for line in source.lines() {
        let Some(rest) = line.strip_prefix("struct ") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(" {") else {
            continue;
        };
        shapes += 1;
        assert!(
            name.ends_with("___p11inst"),
            "instance_epoch.c defines unflavored kernel shape struct {name}"
        );
    }
    assert_eq!(
        shapes, 6,
        "the six CO-RE shapes moved; review this contract"
    );
    assert!(source.contains("\nstruct task_struct; /* "));
    assert!(
        !source.contains("signal_struct___p11inst"),
        "ownership is a single mm_users read: no signal shape may return"
    );
    // The borrower exclusion is the flags field: kthread_use_mm sets
    // task->mm without an mm_users reference, so the task shape must
    // carry flags and the hook must consult PF_KTHREAD before localizing.
    assert!(
        source.contains("unsigned int flags;"),
        "the task CO-RE shape must carry flags for the borrower exclusion"
    );
    assert!(
        source.contains("INST_PF_KTHREAD"),
        "the hook must exclude PF_KTHREAD borrowers before localizing"
    );
    // PF_KTHREAD is kernel ABI (sched.h bit 21): pin the literal so a
    // typo cannot silently disable the exclusion on live kernels.
    assert!(
        read("crates/ebpf/native/instance_epoch.h").contains("0x00200000"),
        "INST_PF_KTHREAD must be the sched.h PF_KTHREAD bit"
    );
}

#[test]
fn stagea_hook_census_accepts_exact_kernel_names_and_refuses_collisions() {
    let source = read("scripts/bench-stagea-overhead.sh");
    let script = between(
        &source,
        "# STAGEA_HOOK_CENSUS_BEGIN\n",
        "# STAGEA_HOOK_CENSUS_END",
    );
    let directory = tempfile::tempdir().unwrap();
    let programs = directory.path().join("programs.json");
    let links = directory.path().join("links.json");
    let names = [
        "p11_inst_vma_map",
        "p11_inst_vma_unmap",
        "p11_inst_vma_copy",
        "p11_image_exec_release",
    ];
    let good: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(index, name)| {
            serde_json::json!({
                "id":index + 1, "name":&name[..15], "run_time_ns":10, "run_cnt":1
            })
        })
        .collect();
    let good_links: Vec<_> = (0..4)
        .map(|index| serde_json::json!({"id":index + 100,"prog_id":index + 1,"type":"tracing"}))
        .collect();
    fs::write(&programs, serde_json::to_vec(&good).unwrap()).unwrap();
    fs::write(&links, serde_json::to_vec(&good_links).unwrap()).unwrap();
    let run = |mode: &str| {
        Command::new("python3")
            .args(["-I", "-c", script])
            .arg(&programs)
            .arg(&links)
            .arg(mode)
            .output()
            .unwrap()
    };
    for (mode, expected) in [("programs", "4"), ("links", "4"), ("stats", "40 4")] {
        let output = run(mode);
        assert!(output.status.success());
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), expected);
    }
    // Each variant slot swaps only its own program: all four complete
    // sets validate identically, while a set naming both variants of
    // either slot is refused.
    for names in [
        [
            "p11_inst_vma_map",
            "p11_inst_vma_unmap",
            "p11_inst_vma_copy",
            "p11_image_mmap_release",
        ],
        [
            "p11_inst_vma_map",
            "p11_inst_vma_unmap",
            "p11_inst_vma_retcopy",
            "p11_image_exec_release",
        ],
        [
            "p11_inst_vma_map",
            "p11_inst_vma_unmap",
            "p11_inst_vma_retcopy",
            "p11_image_mmap_release",
        ],
    ] {
        let set_good: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                serde_json::json!({
                    "id":index + 1, "name":&name[..15], "run_time_ns":10, "run_cnt":1
                })
            })
            .collect();
        fs::write(&programs, serde_json::to_vec(&set_good).unwrap()).unwrap();
        for (mode, expected) in [("programs", "4"), ("links", "4"), ("stats", "40 4")] {
            let output = run(mode);
            assert!(
                output.status.success(),
                "hook set {names:?} was refused in {mode} mode"
            );
            assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), expected);
        }
        let mut mixed = set_good.clone();
        mixed.push(serde_json::json!({"id":5, "name":names[3], "run_time_ns":10, "run_cnt":1}));
        mixed[3]["name"] = if names[3] == "p11_image_mmap_release" {
            serde_json::json!("p11_image_exec_release")
        } else {
            serde_json::json!("p11_image_mmap_release")
        };
        fs::write(&programs, serde_json::to_vec(&mixed).unwrap()).unwrap();
        assert!(
            !run("programs").status.success(),
            "mixed exec-release hook set was accepted"
        );
        let mut mixed_copy = set_good.clone();
        mixed_copy
            .push(serde_json::json!({"id":5, "name":names[2], "run_time_ns":10, "run_cnt":1}));
        mixed_copy[2]["name"] = if names[2] == "p11_inst_vma_retcopy" {
            serde_json::json!("p11_inst_vma_copy")
        } else {
            serde_json::json!("p11_inst_vma_retcopy")
        };
        fs::write(&programs, serde_json::to_vec(&mixed_copy).unwrap()).unwrap();
        assert!(
            !run("programs").status.success(),
            "mixed copy_vma hook set was accepted"
        );
    }
    fs::write(&programs, serde_json::to_vec(&good).unwrap()).unwrap();
    for case in 0..2 {
        let mut bad = good_links.clone();
        if case == 0 {
            // Keep the total four while omitting the required exec hook.
            bad[3]["prog_id"] = serde_json::json!(1);
        } else {
            bad[3]["type"] = serde_json::json!("raw_tracepoint");
        }
        fs::write(&links, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(
            !run("links").status.success(),
            "hook link census case {case} was accepted"
        );
    }
    fs::write(&links, serde_json::to_vec(&good_links).unwrap()).unwrap();
    for case in 0..4 {
        let mut bad = good.clone();
        match case {
            0 => {
                bad.pop();
            }
            1 => {
                let mut duplicate = good[3].clone();
                duplicate["id"] = serde_json::json!(99);
                bad.push(duplicate);
            }
            2 => {
                bad[3]["name"] = serde_json::json!("p11_image_exec_collision");
            }
            _ => {
                bad[3].as_object_mut().unwrap().remove("run_time_ns");
            }
        }
        fs::write(&programs, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(
            !run("stats").status.success(),
            "hook census case {case} was accepted"
        );
    }
}

#[test]
fn image_query_iterator_uses_seq_write_with_the_binary_row_abi() {
    let directory = tempfile::tempdir().expect("temporary image iterator ABI contract");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            r#"
from pathlib import Path
import struct, sys
sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path
checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'image_query_abi_checker')

def verify(data):
    elf = checker.Elf(data)
    symbols = [symbol for symbol in elf.symbols if symbol[0] == 'p11_image_query']
    assert len(symbols) == 1, 'missing/duplicate image query program'
    symbol = symbols[0]
    assert symbol[3] == elf.indices['iter/task'], 'image query must be a task iterator'
    row, body = elf.sections['iter/task']
    insns = [struct.unpack_from('<BBhi', body, at)
             for at in range(symbol[4], symbol[4] + symbol[5], 8)]
    helpers = {immediate for op, reg, _, immediate in insns if (op, reg) == (0x85, 0)}
    # Linux UAPI: lookup1, ktime5, seq_write127, task_storage_get156.
    # seq_printf126 has five arguments and cannot write this binary row ABI.
    assert 126 not in helpers, 'binary row must never call seq_printf126'
    assert helpers == {1, 5, 127, 156}, f'unexpected iterator helper ABI: {helpers}'
    writes = [index for index, insn in enumerate(insns) if insn == (0x85, 0, 0, 127)]
    assert writes, 'missing actual seq_write127 call'
    first_call = next(index for index, insn in enumerate(insns) if insn[0] == 0x85)
    saved_context = {reg & 15 for op, reg, offset, immediate in insns[:first_call]
                     if op == 0xbf and reg >> 4 == 1 and 6 <= reg & 15 <= 9
                     and offset == immediate == 0}
    assert saved_context, 'missing saved iterator context in prologue'
    for at in writes:
        # Pin the emitted three arguments: meta->seq, own-stack row, size40.
        # This lowering contract supplements the actual kernel verifier gate.
        assert at >= 5, 'truncated writer argument window'
        meta, seq, stack, row_address, length = insns[at - 5:at]
        assert (meta[0] == 0x79 and meta[1] & 15 == 1
                and meta[1] >> 4 in saved_context and meta[2:] == (0, 0)
                and seq == (0x79, 0x11, 0, 0)
                and stack == (0xbf, 0xa2, 0, 0)
                and row_address[:3] == (0x07, 2, 0)
                and -512 <= row_address[3] <= -40 and row_address[3] % 8 == 0
                and length == (0xb7, 3, 0, 40)
                ), 'seq_write requires seq pointer, aligned stack row and exact40-byte length'
    return row[4] + symbol[4], writes

data = Path(sys.argv[1]).read_bytes()
base, writes = verify(data)
for at, field, value in [(writes[0], 4, 126), (writes[0] - 1, 4, 41),
                          (writes[0] - 3, 1, 0x62)]:
    bad = bytearray(data)
    struct.pack_into('<i' if field == 4 else '<B', bad, base + at * 8 + field, value)
    try: verify(bad)
    except AssertionError: pass
    else: raise AssertionError('wrong compiled writer ABI accepted')
print('actual seq_write127 binary row ABI passes; three mutations refuse')
"#,
        ])
        .arg(&object)
        .output()
        .expect("inspect actual task iterator writer helper ABI");
    assert!(
        output.status.success(),
        "compiled image writer contract failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn image_query_iterator_retains_one_checked_callback_task() {
    let directory = tempfile::tempdir().expect("temporary image iterator task contract");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            r#"
from pathlib import Path
import struct, sys
sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path
checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'image_query_task_checker')

def verify(data):
    elf = checker.Elf(data)
    symbols = [s for s in elf.symbols if s[0] == 'p11_image_query']
    assert len(symbols) == 1, 'missing/duplicate image query program'
    symbol = symbols[0]
    row, body = elf.sections['iter/task']
    assert symbol[3] == elf.indices['iter/task'], 'wrong query section'
    insns = [struct.unpack_from('<BBhi', body, at)
             for at in range(symbol[4], symbol[4] + symbol[5], 8)]
    first_call = next(i for i, insn in enumerate(insns) if insn[0] == 0x85)
    contexts = {reg & 15 for op, reg, offset, immediate in insns[:first_call]
                if op == 0xbf and reg >> 4 == 1 and 6 <= reg & 15 <= 9
                and offset == immediate == 0}
    loads = [i for i, (op, reg, offset, immediate) in enumerate(insns)
             if op == 0x79 and reg >> 4 in contexts and offset == 8 and immediate == 0]
    assert len(loads) == 1, f'callback task must be loaded once, saw {len(loads)}'
    load = loads[0]
    guard = load + 1
    op, reg, offset, immediate = insns[guard]
    assert (op in (0x15, 0x55) and reg == insns[load][1] & 15
            and immediate == 0), 'callback task needs its own zero check'
    start = guard + 1 if op == 0x15 else guard + 1 + offset
    calls = [i for i, insn in enumerate(insns) if insn == (0x85, 0, 0, 156)]
    assert len(calls) == 2 and start <= calls[0], 'missing two selected-task storage reads'
    end = next(i for i in range(calls[-1] + 1, len(insns))
               if insns[i] == (0x85, 0, 0, 127))
    # A bounded LLVM lowering guard, not a verifier: follow the retained task
    # through moves/own-stack spills along the selected task's read window.
    aliases, spills, reads = {insns[load][1] & 15}, set(), []
    for i in range(start, end):
        op, reg, offset, immediate = insns[i]
        dst, src = reg & 15, reg >> 4
        if op == 0x85:
            if i in calls:
                assert 2 in aliases, 'storage read lost the checked callback task'
            aliases -= set(range(6))
        elif op == 0xbf:
            aliases.discard(dst)
            if src in aliases: aliases.add(dst)
        elif op == 0x7b and dst == 10:
            spills.discard(offset)
            if src in aliases: spills.add(offset)
        elif op & 7 == 1:
            if src in aliases: reads.append(i)
            aliases.discard(dst)
            if op == 0x79 and src == 10 and offset in spills: aliases.add(dst)
        elif op & 7 in (4, 7):
            aliases.discard(dst)
    assert reads and any(i > calls[-1] for i in reads), 'missing fresh retained-task field reads'
    return row[4] + symbol[4], insns, load, guard, calls, reads, contexts

data = Path(sys.argv[1]).read_bytes()
base, insns, load, guard, calls, reads, contexts = verify(data)
bad = bytearray(data)
struct.pack_into('<i', bad, base + guard * 8 + 4, 1)
mutations = [bad]
bad = bytearray(data)
at = next(i for i in range(calls[-1] - 1, calls[0], -1)
          if insns[i][0] in (0xbf, 0x79) and insns[i][1] & 15 == 2)
bad[base + at * 8 + 1] = 0xa2
mutations.append(bad)
bad = bytearray(data)
at = next(i for i in reads if i > calls[-1])
struct.pack_into('<BBhi', bad, base + at * 8, 0x79,
                 (next(iter(contexts)) << 4) | (insns[at][1] & 15), 8, 0)
mutations.append(bad)
for bad in mutations:
    try: verify(bad)
    except AssertionError: pass
    else: raise AssertionError('unchecked/reloaded/wrong storage task accepted')
print('one checked callback task survives helper calls; three mutations refuse')
"#,
        ])
        .arg(&object)
        .output()
        .expect("inspect actual task iterator callback pointer retention");
    assert!(
        output.status.success(),
        "compiled image callback task contract failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The inlined native image/stamp helper stays within three 32-byte stack
/// quanta (96 bytes): its intended code — the same-current-task provenance
/// gate plus the selected-session seed split — occupies the third quantum
/// (actual depth 72), past the earlier two-quantum budget. The
/// kernel-meaningful invariant is the combined root-plus-helper fit in 512
/// bytes, asserted below against the actual roots (currently 288) and
/// independently by the call-chain frame test; the per-helper budget keeps
/// the helper from eating the roots' room (implied root budget 416 against
/// an actual 192). Mutation controls refuse the first byte past each budget
/// (97, and the tightest root overflow 417 against a budgeted helper) plus
/// any nested native call.
#[test]
fn image_entry_native_frame_fits_the_compiled_caller_budget() {
    let directory = tempfile::tempdir().expect("temporary image entry stack contract");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "-c",
            r#"
from pathlib import Path
import struct, sys
sys.path.insert(0, str(Path('scripts').resolve()))
from _loader import load_path
checker = load_path(Path('scripts/check-bpf-map-defs.py'), 'image_stack_checker')

def verify(data):
    elf = checker.Elf(data)
    sections = {elf.indices[name]: (row, body) for name, (row, body) in elf.sections.items()}
    symbols = {symbol[0]: symbol for symbol in elf.symbols
               if symbol[1] & 15 == 2 and symbol[5] and symbol[3]}
    assert 'p11_image_entry' not in symbols, 'nested image entry must be inlined'
    helper = symbols['p11_instance_entry']
    def frame(symbol):
        row, body = sections[symbol[3]]
        insns = [struct.unpack_from('<BBhi', body, at)
                 for at in range(symbol[4], symbol[4] + symbol[5], 8)]
        offsets = []
        for index, (op, reg, offset, immediate) in enumerate(insns):
            # Pin LLVM's direct frame loads/stores and frame-address lowering.
            # This bounded object contract does not replace kernel verification.
            if ((op & 7 in (2, 3) and reg & 15 == 10)
                    or (op & 7 == 1 and reg >> 4 == 10)) and offset < 0:
                offsets.append((row[4] + symbol[4] + index * 8 + 2, -offset))
            if (index and op == 0x07 and immediate < 0
                    and insns[index - 1][:2] == (0xbf, 0xa0 | (reg & 15))):
                offsets.append((row[4] + symbol[4] + index * 8 + 4, -immediate))
        return max((depth for _, depth in offsets), default=0), offsets, insns
    helper_depth, helper_offsets, insns = frame(helper)
    assert helper_depth <= 96, f'native image/stamp frame {helper_depth} exceeds96'
    assert not any((op, reg) == (0x85, 0x10) for op, reg, _, _ in insns), 'nested native call'
    roots = [symbol for name, symbol in symbols.items()
             if name == 'p11_entry' or name.startswith('p11_entry_')]
    assert roots and 'p11_entry' in symbols, 'missing actual diagnostic entry'
    for root in roots:
        depth, _, _ = frame(root)
        assert ((depth + 31) // 32 + (helper_depth + 31) // 32) * 32 <= 512, root[0] + ' combined stack exceeds512'
    return helper, helper_offsets, symbols['p11_entry'], frame(symbols['p11_entry'])[1]

data = Path(sys.argv[1]).read_bytes()
helper, helper_offsets, root, root_offsets = verify(data)
# Mutate actual emitted addressing/call instructions; each regression must refuse.
for offsets, depth in [(helper_offsets, 97), (root_offsets, 417)]:
    bad = bytearray(data)
    at, _ = max(offsets, key=lambda pair: pair[1])
    struct.pack_into('<h' if at % 8 == 2 else '<i', bad, at, -depth)
    try: verify(bad)
    except AssertionError: pass
    else: raise AssertionError('over-budget actual frame accepted')
bad = bytearray(data)
elf = checker.Elf(data)
row, body = next(value for name, value in elf.sections.items() if elf.indices[name] == helper[3])
at = next(at for at in range(helper[4], helper[4] + helper[5], 8) if body[at] == 0x85)
bad[row[4] + at + 1] = 0x10
try: verify(bad)
except AssertionError: pass
else: raise AssertionError('nested native call accepted')
print('actual entry roots and native frame budget pass; three mutations refuse')
"#,
        ])
        .arg(&object)
        .output()
        .expect("inspect actual native entry frame and caller budgets");
    assert!(
        output.status.success(),
        "compiled image stack contract failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn image_continuity_native_entry_index_poison_and_query() {
    let directory = tempfile::tempdir().expect("temporary native image query test");
    let binary = directory.path().join("image-query-tests");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/image-identity/query_tests.c",
            "-pthread",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile native image continuity/query regression");
    assert!(
        compile.status.success(),
        "native image compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(binary)
        .output()
        .expect("run native image continuity/query regression");
    assert!(
        run.status.success(),
        "native image regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn image_continuity_native_bank_b_cookies_seed_query_and_invalidate() {
    // The same continuity/query regression compiled with the loader gate:
    // the legacy suite must pass unchanged under the extended validity,
    // then the qualified bank-B scenarios seed, query and invalidate.
    let directory = tempfile::tempdir().expect("temporary native bank-B query test");
    let binary = directory.path().join("image-query-bank-b-tests");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
            "-DP11SCOPE_LOADER_GATE",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/image-identity/query_tests.c",
            "-pthread",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile native bank-B continuity/query regression");
    assert!(
        compile.status.success(),
        "native bank-B compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(binary)
        .output()
        .expect("run native bank-B continuity/query regression");
    assert!(
        run.status.success(),
        "native bank-B regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("qualified bank-B cookies seed, query and invalidate"),
        "the bank-B scenarios must run, not just compile: {stdout}"
    );
}

#[test]
fn instance_epoch_native_hooks_localize_globalize_and_fault_exactly() {
    let directory = tempfile::tempdir().expect("temporary native instance test");
    // Both state sizes (F5): the small-state build must shrink
    // INSTANCE_START (pinned by a static assert in the harness) while the
    // native hook logic passes unchanged. GAP supplies only loss marking;
    // MARKER also runs the existing exec-birth controls. Ordinary builds
    // keep their existing exec assertions and expose no gap selector.
    for small in [false, true] {
        for (mode, flag) in [
            ("ordinary", None),
            ("gap", Some("-DP11SCOPE_JOURNAL_GAP")),
            ("marker", Some("-DP11SCOPE_JOURNAL_MARKER")),
        ] {
            let binary = directory
                .path()
                .join(format!("instance-epoch-tests-small-{small}-{mode}"));
            let mut compiler = Command::new("clang-18");
            compiler.args([
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-unknown-attributes",
                "-I",
                "crates/ebpf/native",
                "tests/fixtures/instance-epoch/helper_tests.c",
            ]);
            if small {
                compiler.arg("-DP11SCOPE_SMALL_STATE_MAPS");
            }
            compiler.args(flag);
            let compile = compiler
                .arg("-o")
                .arg(&binary)
                .output()
                .expect("execute clang-18 for native instance regression");
            assert!(
                compile.status.success(),
                "native compile failed (small={small} mode={mode}): {}",
                String::from_utf8_lossy(&compile.stderr)
            );
            let run = Command::new(&binary)
                .output()
                .expect("execute native instance regression");
            assert!(
                run.status.success(),
                "native instance regression failed (small={small} mode={mode}): {}",
                String::from_utf8_lossy(&run.stderr)
            );
            let gap = Command::new(&binary).arg("scope-gap").output().unwrap();
            if mode == "ordinary" {
                assert_eq!(gap.status.code(), Some(2));
            } else {
                assert!(
                    gap.status.success(),
                    "{mode}: {}",
                    String::from_utf8_lossy(&gap.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&gap.stdout)
                        .contains("instance scope gap: retained DIRTY/latch controls verified")
                );
            }
        }
    }
}

#[test]
fn prearm_witness_native_harness_covers_every_path() {
    let directory = tempfile::tempdir().expect("temporary native witness test");
    let binary = directory.path().join("prearm-witness-tests");
    let mut compiler = Command::new("clang-18");
    compiler.args([
        "-O2",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unknown-attributes",
        "-I",
        "crates/ebpf/native",
        "tests/fixtures/prearm-witness/harness.c",
    ]);
    let compile = compiler
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("execute clang-18 for native witness regression");
    assert!(
        compile.status.success(),
        "native witness compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&binary)
        .output()
        .expect("execute native witness regression");
    assert!(
        run.status.success(),
        "native witness regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout)
            .contains("prearm witness harness: all controls verified")
    );
}

#[test]
fn prearm_witness_engine_wiring_source_order() {
    // Spec P2-6 source-order contract (precedent: run.rs source-scan test).
    // All reorder failure modes are fail-closed; this pins the order.
    let engine = read("src/discovery/engine.rs");
    let run = read("src/run.rs");
    let plan = between(&engine, "fn discover_plan(", "fn resolve_prearm_pieces(");
    require_before(
        plan,
        "prearm_witness::start(",
        "set_scope_start_ns(",
        "discover_plan",
    )
    .unwrap();
    let session = between(&engine, "fn start_session_with(", "mod session_fixture");
    require_before(
        session,
        "finish_start_capture_attempt(",
        "finalize_prearm_witness(",
        "start_session_with",
    )
    .unwrap();
    let finalize = session
        .find("finalize_prearm_witness(")
        .expect("start_session_with finalizes the witness");
    let ret = session
        .rfind("Ok(session)")
        .expect("start_session_with returns the session");
    assert!(
        finalize < ret,
        "finalize must precede the return in start_session_with"
    );
    require_before(
        run.as_str(),
        "start_session(",
        "capture_ready_line(",
        "run.rs",
    )
    .unwrap();
    // Inverted mutants must fail: each swapped order is out of order.
    assert!(
        require_before(
            plan,
            "set_scope_start_ns(",
            "prearm_witness::start(",
            "mutant",
        )
        .is_err(),
        "swapped discover_plan order must fail"
    );
    assert!(
        require_before(
            session,
            "finalize_prearm_witness(",
            "finish_start_capture_attempt(",
            "mutant",
        )
        .is_err(),
        "swapped start_session_with order must fail"
    );
    assert!(
        require_before(
            run.as_str(),
            "capture_ready_line(",
            "start_session(",
            "mutant",
        )
        .is_err(),
        "swapped run.rs order must fail"
    );
    assert!(!(ret < finalize), "swapped finalize/return order must fail");
}

#[test]
fn instance_epoch_journal_gap_selector_keeps_birth_and_exec_reads_separate() {
    let directory = tempfile::tempdir().expect("native selector objects");
    for (mode, flag, gap, birth) in [
        ("ordinary", None, false, false),
        ("gap", Some("-DP11SCOPE_JOURNAL_GAP"), true, false),
        ("marker", Some("-DP11SCOPE_JOURNAL_MARKER"), true, true),
    ] {
        let preprocessed = Command::new("clang-18")
            .args([
                "-target",
                "bpf",
                "-E",
                "-P",
                "-dD",
                "-I",
                "crates/ebpf/native",
            ])
            .args(flag)
            .arg("crates/ebpf/native/instance_epoch.c")
            .output()
            .expect("preprocess actual native selector");
        assert!(preprocessed.status.success());
        let source = String::from_utf8(preprocessed.stdout).unwrap();
        for (name, expected) in [
            ("u32 p11_instance_scope_gap(void)", gap),
            ("void marker_latch(", gap),
            ("extern unsigned char JOURNAL_MARKER_CTL;", gap),
            ("u32 p11_instance_exec_birth(u32 pid_scope_tgid)", birth),
            ("extern unsigned char PID_START_TICK;", birth),
            ("start_boottime", birth),
            ("self_exec_id", birth),
            ("#define INST_MARKER_EXEC_ID(", birth),
        ] {
            assert_eq!(source.contains(name), expected, "{mode}: {name}");
        }
        assert!(!source.contains("probe_read_user"), "{mode}: new user read");
        let object = directory.path().join(format!("instance-{mode}.o"));
        let compiled = Command::new("clang-18")
            .args([
                "-target",
                "bpf",
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                "-I",
                "crates/ebpf/native",
            ])
            .args(flag)
            .arg("crates/ebpf/native/instance_epoch.c")
            .arg("-o")
            .arg(&object)
            .output()
            .expect("compile actual native selector object");
        assert!(
            compiled.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let names = |selection: &str| {
            let output = Command::new("llvm-nm")
                .arg(selection)
                .arg(&object)
                .output()
                .expect("inspect actual native selector symbols");
            assert!(output.status.success());
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .filter_map(|line| line.split_whitespace().last().map(str::to_owned))
                .collect::<BTreeSet<_>>()
        };
        let defined = names("--defined-only");
        let undefined = names("--undefined-only");
        assert_eq!(defined.contains("p11_instance_scope_gap"), gap, "{mode}");
        assert_eq!(defined.contains("p11_instance_exec_birth"), birth, "{mode}");
        for (name, expected) in [
            ("JOURNAL_MARKER_CTL", gap),
            ("p11_journal_marker_reserve", gap),
            ("p11_journal_marker_dirty", gap),
            ("p11_journal_marker_publish", birth),
        ] {
            assert_eq!(undefined.contains(name), expected, "{mode}: {name}");
        }
        // Actual emitted type/debug strings corroborate the preprocessor:
        // GAP has neither an exec-id field nor a path to the READY publisher.
        let bytes = fs::read(&object).unwrap();
        assert_eq!(
            bytes
                .windows(b"self_exec_id\0".len())
                .any(|part| part == b"self_exec_id\0"),
            birth,
            "{mode}"
        );
    }
}

#[test]
fn call_start_initializer_is_straight_line_and_caller_owned() {
    let source = read("crates/ebpf/src/main.rs");
    assert!(source.contains("#[inline(always)]\nfn record_aggregate_start("));
    assert!(!source.contains("fn zero_call_start("));
    let aggregate = between(
        &source,
        "fn record_aggregate_start(",
        "/// The probed runtime address:",
    );
    let normal = between(
        &source,
        "fn p11_entry_impl<",
        "#[uretprobe]\npub fn p11_return",
    );
    // Counts deliberately seeds zero without a clock read; every timing mode
    // passes its one original timestamp through the same native constructor.
    assert!(aggregate.contains("#[cfg(feature = \"counter-counts\")]\n    let timestamp = 0;"));
    assert!(aggregate.contains(
        "#[cfg(not(feature = \"counter-counts\"))]\n    let timestamp = unsafe { helpers::bpf_ktime_get_ns() };"
    ));
    assert!(aggregate.contains("p11_owner_start_aggregate(key, timestamp)"));
    assert_eq!(aggregate.matches("helpers::bpf_ktime_get_ns()").count(), 1);
    assert!(!aggregate.contains("CallStart"));
    assert!(!normal.contains("MaybeUninit::<CallStart>::uninit()"));
    assert!(normal.contains("p11_owner_start_begin(&key, &seed)"));
    assert_eq!(normal.matches("helpers::bpf_ktime_get_ns()").count(), 1);
    // Native full-byte comparisons cover all288 bytes including padding:
    // aggregate is zero except timestamp; normal binds its immutable seed.
    // Failure/rollback controls exercise these actual production constructors.
    let directory = tempfile::tempdir().expect("seeded START constructor fixture");
    let binary = directory.path().join("seeded-start");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/task-owner/helper_tests.c",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile actual native constructor");
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    for case in [
        "object_seeded_start_construction",
        "object_seeded_start_failures",
        "object_aggregate_start_construction",
    ] {
        let run = Command::new(&binary)
            .arg(case)
            .output()
            .expect("run constructor control");
        assert!(
            run.status.success(),
            "{case}: {}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
    for default in [
        "start.session = SESSION_NONE;",
        "start.mechanism = MECH_NONE;",
        "start.user_type = USER_TYPE_NONE;",
        "start.target_function = FUNCTION_NONE;",
        "start.capture = capture::MECHANISM_NONE | capture::OUTPUT_NONE;",
    ] {
        assert!(normal.contains(default), "normal start misses {default}");
        assert!(
            !aggregate.contains(default),
            "aggregate start gained {default}"
        );
    }
}

#[test]
fn decode_params_narrows_output_and_reports_failure_once() {
    let source = read("crates/ebpf/src/main.rs");
    let output_definition = between(
        &source,
        "struct ParamsOutput {",
        "const PARAMS_DECODE_FAILURE: u32",
    );
    for field in ["p0: u64", "p1: u64", "p2: u64"] {
        assert_eq!(output_definition.matches(field).count(), 1);
    }
    assert!(source.contains("const _: [(); 24] = [(); core::mem::size_of::<ParamsOutput>()];"));
    assert!(
        source.contains("core::mem::align_of::<ParamsOutput>() == core::mem::align_of::<u64>()")
    );
    for assertion in [
        "core::mem::offset_of!(ParamsOutput, p0) == 0",
        "core::mem::offset_of!(ParamsOutput, p1) == 8",
        "core::mem::offset_of!(ParamsOutput, p2) == 16",
        "core::mem::offset_of!(CallStart, p1) == core::mem::offset_of!(CallStart, p0) + 8",
        "core::mem::offset_of!(CallStart, p2) == core::mem::offset_of!(CallStart, p0) + 16",
    ] {
        assert!(
            source.contains(assertion),
            "missing layout assertion: {assertion}"
        );
    }
    assert!(source.contains("const PARAMS_DECODE_FAILURE: u32 = u32::MAX;"));

    let dispatcher = between(
        &source,
        "pub unsafe extern \"C\" fn p11_decode_params(",
        "fn decode_params_impl<",
    );
    let exported_decoder = between(
        &source,
        "const PARAMS_DECODE_FAILURE: u32",
        "pub unsafe extern \"C\" fn p11_decode_params(",
    );
    assert_eq!(exported_decoder.matches("#[unsafe(no_mangle)]").count(), 1);
    assert_eq!(exported_decoder.matches("#[inline(never)]").count(), 1);
    assert!(dispatcher.contains("word_bytes: u32,"));
    assert!(dispatcher.contains("output: *mut ParamsOutput,"));
    assert!(!dispatcher.contains("*mut CallStart"));
    assert!(dispatcher.contains(") -> u32 {"));
    let null_guard = dispatcher.find("if output.is_null()").unwrap();
    let width_guard = dispatcher.find("let is_ilp32 = match word_bytes").unwrap();
    let reference = dispatcher
        .find("let output = unsafe { &mut *output };")
        .unwrap();
    let first_read = dispatcher.find("decode_params_impl::<true>").unwrap();
    assert!(null_guard < width_guard && width_guard < reference && reference < first_read);
    assert!(dispatcher.contains("4 => true,"));
    assert!(dispatcher.contains("8 => false,"));
    assert!(dispatcher[null_guard..width_guard].contains("PARAMS_DECODE_FAILURE"));
    assert!(dispatcher[width_guard..reference].contains("PARAMS_DECODE_FAILURE"));
    assert!(dispatcher.contains("decode_params_impl::<true>(pmech, sh, output)"));
    assert!(dispatcher.contains("decode_params_impl::<false>(pmech, sh, output)"));

    let decoder = between(
        &source,
        "fn decode_params_impl<",
        "/// Walk at most `MAX_ATTRS` entries",
    );
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[inline(never)]\nfn decode_params_impl<"
    ));
    assert!(decoder.contains("const IS_ILP32: bool"));
    assert!(!decoder.contains("layout: LinuxLayout"));
    assert!(
        decoder.contains("output: &mut ParamsOutput,")
            || decoder.contains("output: &mut ParamsOutput)")
    );
    assert!(decoder.contains(") -> u32 {"));
    assert!(decoder.contains(
        "let layout = if IS_ILP32 {\n        LinuxLayout::Ilp32\n    } else {\n        LinuxLayout::Lp64\n    };"
    ));
    assert!(!decoder.contains("capture_failure("));
    assert!(!decoder.contains("start."));
    assert!(decoder.contains("_ => return shape::NONE,"));
    assert!(decoder.contains("if pparam == 0 {\n        return shape::NONE;"));
    assert!(decoder.matches("PARAMS_DECODE_FAILURE").count() >= 6);
    for read in [
        "let r0 = read_word(a0, layout);",
        "let r1 = read_word(a1, layout);",
        "let r2 = read_word(a2, layout);",
    ] {
        assert_eq!(
            decoder.matches(read).count(),
            1,
            "decoder must retain {read}"
        );
    }
    assert!(
        decoder.find("let r0 = read_word(a0, layout);").unwrap()
            < decoder.find("let r1 = read_word(a1, layout);").unwrap()
    );
    assert!(
        decoder.find("let r1 = read_word(a1, layout);").unwrap()
            < decoder.find("let r2 = read_word(a2, layout);").unwrap()
    );
    let final_read = decoder.find("let r2 = read_word(a2, layout);").unwrap();
    for write in ["output.p0 = a;", "output.p1 = b;", "output.p2 = c;"] {
        assert_eq!(decoder.matches(write).count(), 1);
        assert!(final_read < decoder.find(write).unwrap());
    }
    assert!(decoder.find("output.p0 = a;").unwrap() < decoder.find("output.p1 = b;").unwrap());
    assert!(decoder.find("output.p1 = b;").unwrap() < decoder.find("output.p2 = c;").unwrap());
    assert!(decoder.contains("output.p2 = c;\n        out_shape"));

    let caller = between(
        &source,
        "let parameter_shape = unsafe { MECH_SHAPE.get(&mechanism) }",
        "if semantics.output_arg != ARG_NONE",
    );
    let decode_call = caller
        .split_once("                        Err(_) => {")
        .expect("mechanism read failure branch must follow parameter decoding")
        .0;
    assert_eq!(decode_call.matches("p11_decode_params(").count(), 1);
    assert!(decode_call.contains("layout.word_bytes() as u32"));
    assert!(decode_call.contains("(start as *mut CallStart)"));
    assert!(decode_call.contains(".add(core::mem::offset_of!(CallStart, p0))"));
    assert!(decode_call.contains(".cast::<ParamsOutput>()"));
    assert!(!decode_call.contains("&mut start.p0"));
    assert!(!decode_call.contains("MaybeUninit::<ParamsOutput>"));
    assert!(decode_call.contains("let decoded_shape = unsafe {"));
    assert!(decode_call.contains("shape::RSA_PKCS_PSS | shape::GCM_V220 | shape::GCM_V240 => {"));
    assert!(decode_call.contains("start.shape = decoded_shape;"));
    assert!(decode_call.contains("shape::NONE => {}"));
    assert!(decode_call.contains("_ => capture_failure(start),"));
    assert_eq!(decode_call.matches("capture_failure(start)").count(), 1);
}

#[test]
fn unregistered_publication_bound_to_32bit_ids_at_return_path() {
    // Per-id publication covers only ids <= 0xFFFFFFFF — the whole
    // defined and portable mechanism space. A provider-accepted wider
    // word on a 64-bit target is counted in
    // `evidence.unregistered_mechanisms`, never published.
    let source = read("crates/ebpf/src/main.rs");
    let facts = between(
        &source,
        "fn capture_return_facts<const DEFER_ROUTING: bool>(",
        "fn ordinary_return(",
    );
    let flat: String = facts.chars().filter(|c| !c.is_whitespace()).collect();
    let bound = flat
        .find("ifmember||(!DEFER_ROUTING&&value<=0xFFFF_FFFF){")
        .expect("return-path publication must bound unregistered ids to 32 bits");
    let bump = flat
        .find("if!member{bump_evidence(EVIDENCE_UNREGISTERED_MECHANISMS);}")
        .expect("membership-keyed evidence bump");
    assert!(
        bound < bump,
        "the bound gates publication; the total counts every occurrence"
    );
}

#[test]
fn async_key_initialization_and_copy_are_fixed_and_guarded() {
    let source = read("crates/ebpf/src/main.rs");
    assert!(source.contains("const _: [(); 32] = [(); core::mem::size_of::<FunctionNameKey>()];"));
    assert!(
        source.contains("const _: () = assert!(core::mem::align_of::<FunctionNameKey>() >= 4);")
    );
    let initializer = between(
        &source,
        "// ASYNC_KEY_INITIALIZER_BEGIN",
        "// ASYNC_KEY_INITIALIZER_END",
    );
    assert_eq!(
        initializer
            .matches("core::ptr::write_volatile(words.add(")
            .count(),
        8
    );
    assert!(!initializer.contains("for "));
    for index in 0..8 {
        assert!(initializer.contains(&format!(
            "core::ptr::write_volatile(words.add({index}), 0u32);"
        )));
    }

    let capture = between(
        &source,
        "fn capture_async_target(",
        "#[uprobe]\npub fn p11_entry",
    );
    assert!(source.contains("fn capture_async_target(pointer: u64, start: &mut CallStart)"));
    assert!(!capture.contains("capture_scalar("));
    assert_eq!(capture.matches("bpf_probe_read_user_str(").count(), 1);
    assert!(capture.contains("(FUNCTION_NAME_MAX_BYTES + 2) as u32"));
    assert!(capture.contains("read <= 0 || read > (FUNCTION_NAME_MAX_BYTES + 1) as _"));
    assert!(capture.contains("let len = (read - 1) as usize;"));
    assert!(capture.contains("MaybeUninit::<FunctionNameKey>::uninit()"));
    assert!(capture.contains("zero_function_name_key(&mut key_storage);"));
    assert!(capture.contains("key_storage.assume_init_mut()"));
    assert!(capture.contains("key.len = len as u32;"));
    assert!(capture.contains("if $offset < len"));
    assert!(capture.contains("core::ptr::read_volatile(name.add($offset))"));
    assert!(
        capture.contains("core::ptr::write_volatile(key.bytes.as_mut_ptr().add($offset), byte)")
    );
    assert!(!capture.contains("FunctionNameKey::default()"));
    assert!(!capture.contains("for offset in"));
    assert_eq!(capture.matches("copy_name_byte!(").count(), 27);
    for offset in 0..27 {
        assert!(capture.contains(&format!("copy_name_byte!({offset});")));
    }
    assert!(capture.contains("ASYNC_FUNCTIONS.get(key)"));
    assert!(capture.contains("Some(id) => start.target_function = id"));
    assert!(capture.contains("None => capture_failure(start)"));
}

#[test]
fn template_walker_uses_narrow_global_output_and_preserves_read_policy() {
    let source = read("crates/ebpf/src/main.rs");
    let output = between(
        &source,
        "struct TemplateOutput {",
        "const TEMPLATE_WALK_FAILURE: u32",
    );
    for field in [
        "types: [u64; MAX_ATTRS]",
        "count: u32",
        "total: u32",
        "bools: u32",
        "seen: u32",
    ] {
        assert_eq!(
            output.matches(field).count(),
            1,
            "missing output field {field}"
        );
    }
    for layout in [
        "size_of::<TemplateOutput>() == 80",
        "align_of::<TemplateOutput>() == core::mem::align_of::<u64>()",
        "offset_of!(TemplateOutput, types) == 0",
        "offset_of!(TemplateOutput, count) == 64",
        "offset_of!(TemplateOutput, total) == 68",
        "offset_of!(TemplateOutput, bools) == 72",
        "offset_of!(TemplateOutput, seen) == 76",
        "offset_of!(CallStart, attr_types) == 96",
        "offset_of!(CallStart, attr_types1) == 176",
        "offset_of!(CallStart, capture) == 256",
    ] {
        assert!(source.contains(layout), "missing layout guard {layout}");
    }

    let exported = between(
        &source,
        "pub unsafe extern \"C\" fn p11_walk_template(",
        "pub unsafe extern \"C\" fn p11_walk_template_types(",
    );
    assert!(exported.contains("word_bytes: u32,"));
    assert!(exported.contains("output: *mut TemplateOutput,"));
    let null = exported.find("if output.is_null()").unwrap();
    let width = exported.find("let is_ilp32 = match word_bytes").unwrap();
    let reference = exported
        .find("let output = unsafe { &mut *output };")
        .unwrap();
    let dispatch = exported.find("walk_template_impl::<true>").unwrap();
    assert!(null < width && width < reference && reference < dispatch);
    assert!(exported.contains("walk_template_impl::<false>"));

    let types_exported = between(
        &source,
        "pub unsafe extern \"C\" fn p11_walk_template_types(",
        "fn walk_template<const TYPES_ONLY: bool, const SECOND: bool>(",
    );
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[unsafe(no_mangle)]\n#[inline(never)]\n#[allow(private_interfaces)]\npub unsafe extern \"C\" fn p11_walk_template_types("
    ));
    assert!(types_exported.contains("word_bytes: u32,"));
    assert!(types_exported.contains("output: *mut TemplateOutput,"));
    assert!(!types_exported.contains("*mut CallStart"));
    let null = types_exported.find("if output.is_null()").unwrap();
    let width = types_exported
        .find("let is_ilp32 = match word_bytes")
        .unwrap();
    let reference = types_exported
        .find("let output = unsafe { &mut *output };")
        .unwrap();
    let dispatch = types_exported.find("walk_template_types::<true>").unwrap();
    assert!(null < width && width < reference && reference < dispatch);
    assert!(types_exported.contains("walk_template_types::<false>"));
    assert!(types_exported.contains("4 => true,"));
    assert!(types_exported.contains("8 => false,"));

    let adapter = between(
        &source,
        "fn walk_template<const TYPES_ONLY: bool, const SECOND: bool>(",
        "fn walk_template_types<",
    );
    assert!(adapter.contains("assert!(!TYPES_ONLY || !SECOND)"));
    let types_branch = adapter.find("if TYPES_ONLY {").unwrap();
    let types_call = adapter.find("p11_walk_template_types(").unwrap();
    assert!(types_branch < types_call);
    assert!(
        adapter.contains(
            "p11_walk_template_types(ptemplate, count, layout.word_bytes() as u32, output)"
        )
    );
    assert!(!adapter.contains("walk_template_types::<"));
    assert!(adapter[types_call..].contains(
        "if status != 0 {\n            capture_failure(start);\n        }\n        return;"
    ));
    assert!(adapter.contains("(start as *mut CallStart)"));
    assert!(adapter.contains("offset_of!(CallStart, attr_types1)"));
    assert!(adapter.contains("offset_of!(CallStart, attr_types)"));
    assert!(adapter.contains(".cast::<TemplateOutput>()"));
    assert!(!adapter.contains("MaybeUninit::<TemplateOutput>"));
    assert!(!adapter.contains("&mut start.attr_types"));
    assert!(adapter.contains(
        "let status = unsafe { p11_walk_template(ptemplate, count, layout.word_bytes() as u32, output) };"
    ));
    assert_eq!(adapter.matches("capture_failure(start)").count(), 2);

    let types = between(&source, "fn walk_template_types<", "fn walk_template_impl<");
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[inline(never)]\nfn walk_template_types<"
    ));
    assert!(types.contains("const IS_ILP32: bool"));
    assert!(types.contains("output: &mut TemplateOutput,"));
    assert!(types.contains(") -> u32 {"));
    assert!(types.contains("output.total = total;"));
    assert!(types.contains("output.types[i] = attr_type;"));
    assert!(types.contains("output.count += 1;"));
    assert_eq!(types.matches("return TEMPLATE_WALK_FAILURE;").count(), 2);
    assert_eq!(types.matches("break;").count(), 1);
    for forbidden in [
        "CallStart",
        "capture_failure",
        "ATTR_BOOL_BITS",
        "read_word_pair",
        "pvalue",
        "len != 1",
        "attr_bools",
        "output.bools",
        "output.seen",
        "start.",
    ] {
        assert!(
            !types.contains(forbidden),
            "types-only helper gained {forbidden}"
        );
    }
    let types_read = types
        .find("let Ok(attr_type) = read_word(base, layout)")
        .unwrap();
    let types_write = types.find("output.types[i] = attr_type;").unwrap();
    let types_count = types.find("output.count += 1;").unwrap();
    assert!(types_read < types_write && types_write < types_count);

    // The walker's own body, through its closing brace: the next item may
    // carry attributes or comments (arg_u64 is #[inline(always)]).
    let implementation = {
        let body = source
            .split_once("fn walk_template_impl<")
            .expect("missing section start: fn walk_template_impl<")
            .1;
        &body[..body.find("\n}\n").expect("walker body end") + "\n}".len()]
    };
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[inline(never)]\nfn walk_template_impl<"
    ));
    assert!(implementation.contains("const IS_ILP32: bool"));
    assert!(!implementation.contains("const TYPES_ONLY"));
    assert!(!implementation.contains("const SECOND"));
    assert!(!implementation.contains("layout: LinuxLayout"));
    assert!(implementation.contains("output: &mut TemplateOutput"));
    assert!(implementation.contains(") -> u32"));
    assert!(implementation.contains(
        "let layout = if IS_ILP32 {\n        LinuxLayout::Ilp32\n    } else {\n        LinuxLayout::Lp64\n    };"
    ));
    assert_eq!(implementation.matches("for i in 0..MAX_ATTRS").count(), 1);
    assert!(!implementation.contains("if TYPES_ONLY"));
    for marker in [
        "let total = count.min(u32::MAX as u64) as u32;",
        "output.total = total;",
        "let width = layout.word_bytes() as u64;",
        "ptemplate.checked_add((i as u64) * width * 3)",
        "let Ok(t) = read_word(base, layout)",
        "output.types[i] = attr_type;",
        "output.count += 1;",
        "if attr_type > u32::MAX as u64",
        "ATTR_BOOL_BITS.get(&bool_type)",
        "let Ok([pvalue, len]) = read_word_pair(value_addr, layout)",
        "if len != 1",
        "bpf_probe_read_user(pvalue as *const u8)",
        "output.seen |= mask;",
        "output.bools |= mask;",
    ] {
        assert!(implementation.contains(marker), "walker misses {marker}");
    }
    assert_eq!(
        implementation
            .matches("return TEMPLATE_WALK_FAILURE;")
            .count(),
        5
    );
    assert!(!implementation.contains("capture_failure("));
    assert!(implementation.trim_end().ends_with("0\n}"));
    let type_read = implementation
        .find("let Ok(t) = read_word(base, layout)")
        .unwrap();
    let type_write = implementation.find("output.types[i] = attr_type;").unwrap();
    let count_write = implementation.find("output.count += 1;").unwrap();
    let high_bit = implementation
        .find("if attr_type > u32::MAX as u64")
        .unwrap();
    assert!(type_read < type_write && type_write < count_write && count_write < high_bit);
    assert!(
        high_bit
            < implementation
                .find("ATTR_BOOL_BITS.get(&bool_type)")
                .unwrap()
    );
    assert!(
        implementation
            .find("ATTR_BOOL_BITS.get(&bool_type)")
            .unwrap()
            < implementation
                .find("let Ok([pvalue, len]) = read_word_pair(value_addr, layout)")
                .unwrap()
    );
    assert!(
        implementation
            .find("let Ok([pvalue, len]) = read_word_pair(value_addr, layout)")
            .unwrap()
            < implementation.find("if len != 1").unwrap()
    );
    assert!(
        implementation.find("if len != 1").unwrap()
            < implementation
                .find("bpf_probe_read_user(pvalue as *const u8)")
                .unwrap()
    );
}

#[test]
fn failed_export_arguments_invalidate_older_pairing_state() {
    let source = read("crates/ebpf/src/main.rs");
    for (start, end, key) in [
        (
            "pub fn function_list_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn function_list_return",
            "export_state_key(&ctx)",
        ),
        (
            "pub fn interface_list_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn interface_list_return",
            "export_state_key(&ctx)",
        ),
        (
            "pub fn interface_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn interface_return",
            "selection_state_key(&ctx)",
        ),
    ] {
        let entry = between(&source, start, end);
        let last_argument = entry.rfind("arg_u64(&ctx").expect("target argument read");
        let cleanup = entry[last_argument..]
            .find("discard_export_state(&key)")
            .map(|offset| last_argument + offset)
            .expect("argument failure must discard an older pairing");
        let counter = entry[last_argument..]
            .find("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES")
            .map(|offset| last_argument + offset)
            .expect("argument failure must remain disclosed");
        assert!(entry[last_argument..cleanup].contains(key));
        assert!(
            cleanup < counter,
            "pairing cleanup must precede the refusal counter"
        );
    }
}

#[test]
fn scope_auth_layout_and_padding_are_explicit_and_initialized() {
    let source = read("crates/ebpf/src/main.rs");
    let assert_contract = |source: &str| {
        let struct_start = source
            .find("#[derive(Clone, Copy)]\n#[repr(C)]\nstruct ScopeAuth {")
            .expect("ScopeAuth must use an explicit C layout");
        let scope = between(&source[struct_start..], "struct ScopeAuth {", "\n}\n");
        let compact: String = scope
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        assert_eq!(
            compact, "flags:u64,tgid:u32,_pad:u32,generation_token:u64,",
            "ScopeAuth field order and widths must match the worker qword copy"
        );
        for assertion in [
            "const _: [(); 24] = [(); core::mem::size_of::<ScopeAuth>()];",
            "const _: [(); 0] = [(); core::mem::offset_of!(ScopeAuth, flags)];",
            "const _: [(); 8] = [(); core::mem::offset_of!(ScopeAuth, tgid)];",
            "const _: [(); 12] = [(); core::mem::offset_of!(ScopeAuth, _pad)];",
            "const _: [(); 16] = [(); core::mem::offset_of!(ScopeAuth, generation_token)];",
        ] {
            assert!(
                source.contains(assertion),
                "missing ScopeAuth layout assertion: {assertion}"
            );
        }
        let constructors = between(source, "fn scope_auth()", "fn scope_flags()");
        assert_eq!(
            constructors.matches("ScopeAuth {").count(),
            3,
            "scope_auth must retain all three scope constructors"
        );
        assert_eq!(
            constructors.matches("_pad: 0").count(),
            3,
            "every ScopeAuth constructor must initialize padding"
        );
    };
    assert_contract(&source);

    let missing_repr = source.replacen("#[repr(C)]\nstruct ScopeAuth", "struct ScopeAuth", 1);
    assert!(
        std::panic::catch_unwind(|| assert_contract(&missing_repr)).is_err(),
        "ScopeAuth must reject implicit Rust layout"
    );
    let missing_pad = source.replacen(
        "                _pad: 0,\n                generation_token: token,",
        "                generation_token: token,",
        1,
    );
    assert!(
        std::panic::catch_unwind(|| assert_contract(&missing_pad)).is_err(),
        "ScopeAuth must reject an omitted constructor pad initializer"
    );
}

#[test]
fn live_discovery_direct_classification_precedes_record_reservation() {
    let source = read("crates/ebpf/src/main.rs");
    let assert_contract = |source: &str| {
        let classifier = between(
            source,
            "#[inline(never)]\nfn classify_direct_interface(",
            "#[inline(never)]\nfn emit_export(",
        );
        assert!(
            !classifier.contains("reserve_discovery("),
            "direct interface classification must finish before reservation"
        );
        let classify_read = classifier
            .find("bpf_probe_read_user")
            .expect("direct classifier must resolve interface fields");
        let classify_emit = classifier
            .find("emit_export(")
            .expect("direct classifier must converge on the record emitter");
        assert!(classify_read < classify_emit);

        let listed = between(
            source,
            "pub fn interface_list_return(ctx: RetProbeContext) -> u32 {",
            "#[uprobe]\npub fn interface_entry",
        );
        listed
            .find("classify_direct_interface(")
            .expect("interface list return must call the direct classifier");
        assert!(
            !listed.contains("emit_export("),
            "interface list return must not dispatch through runtime-polymorphic emit_export"
        );
    };
    assert_contract(&source);

    let without_classifier_inline = source.replacen(
        "#[inline(never)]\nfn classify_direct_interface(",
        "fn classify_direct_interface(",
        1,
    );
    assert!(
        std::panic::catch_unwind(|| assert_contract(&without_classifier_inline)).is_err(),
        "classifier inline attribute mutation must be rejected"
    );
}

#[test]
fn live_discovery_checker_rejects_mutations_and_noncanonical_source() {
    let output = Command::new("python3")
        .args(["scripts/check-live-discovery-object.py", "--self-test"])
        .output()
        .expect("run live-discovery checker self-test");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for marker in [
        "live discovery source mutations rejected: OK",
        "live discovery object mutations rejected: OK",
        "unrelated memset positive control: OK",
    ] {
        assert!(stdout.contains(marker), "checker self-test misses {marker}");
    }
    let checker = read("scripts/check-live-discovery-object.py");
    assert!(checker.contains("[\"llvm-objdump\", \"-dr\", \"--print-imm-hex\", str(path)]"));

    let directory = tempfile::tempdir().expect("temporary checker directory");
    let manifest = directory.path().join("manifest.json");
    let rejected = Command::new("python3")
        .args([
            "scripts/check-live-discovery-object.py",
            "--write-test-manifest",
            "--source",
            "crates/ebpf/src/main.rs",
            "--variant",
            "default",
            "--output",
        ])
        .arg(&manifest)
        .output()
        .expect("reject noncanonical live-discovery source");
    assert!(!rejected.status.success());
    assert!(!manifest.exists());
}

#[test]
fn policy_specific_ebpf() {
    const KEY_SIZE: usize = 1;
    let definitions = embedded_map_definitions();
    let symbols = embedded_symbols();

    assert_eq!(definitions["ASYNC_FUNCTIONS"][KEY_SIZE], 32);
    assert_eq!(definitions["TAIL_CALLS"][0], 3);
    assert_eq!(definitions["TAIL_CALLS"][3], 2);
    // docs/privacy/allowlist-v1.md: the template decoders are "Unsafe
    // diagnostic only" and "absent from the default release BPF object",
    // so the diagnostic object carries these maps and symbols instead.
    let diagnostic = cfg!(feature = "unsafe-unvalidated-metadata");
    for unsafe_map in ["ATTR_BOOL_BITS", "PAIR_CALLS"] {
        if diagnostic {
            assert!(
                definitions.contains_key(unsafe_map),
                "diagnostic object misses unsafe-only map {unsafe_map}"
            );
        } else {
            assert!(
                !definitions.contains_key(unsafe_map),
                "default object contains unsafe-only map {unsafe_map}"
            );
        }
    }
    for unsafe_symbol in [
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
        "p11_entry_template_second",
        "walk_template",
        "decode_params",
    ] {
        if diagnostic {
            assert!(
                symbols.contains(unsafe_symbol),
                "diagnostic object misses unsafe-only symbol {unsafe_symbol}"
            );
        } else {
            assert!(
                !symbols.contains(unsafe_symbol),
                "default object contains unsafe-only symbol {unsafe_symbol}"
            );
        }
    }
}

/// Assert a Python `unittest` suite ran clean, without pinning an exact count.
///
/// Pinning `Ran N tests` made every *added* case a build break, which punished
/// the one change a suite should always welcome, and the bump that followed
/// carried no information. The contract those assertions were reaching for is
/// narrower: coverage must never silently shrink, and no case may be skipped or
/// tolerated. So require the named class, a run of at least the cases the suite
/// had when its floor was recorded, and `unittest`'s own bare `OK` verdict — a
/// qualified `OK (skipped=1)`, `OK (expected failures=1)` or any `FAILED (...)`
/// is not clean. Adding a case passes; deleting one below the floor does not.
fn assert_clean_python_suite(report: &str, class: &str, floor: usize) {
    assert!(report.contains(class), "{class} did not run: {report}");
    // The verdict line, not the last line: suites may print after unittest does.
    let mut verdict = None;
    let mut offset = 0;
    for raw in report.split_inclusive('\n') {
        let line = raw.trim();
        if line == "OK" || line.starts_with("OK (") || line.starts_with("FAILED") {
            verdict = Some((offset, line));
        }
        offset += raw.len();
    }
    let (verdict_at, verdict) =
        verdict.unwrap_or_else(|| panic!("no unittest verdict for {class}: {report}"));
    // The count of that verdict's own summary, which `unittest` prints just
    // before it. Taking the last match in the whole report would let a stale
    // count in trailing chatter decide the floor, in either direction.
    let ran = report[..verdict_at]
        .match_indices("Ran ")
        .filter_map(|(at, _)| report[at + "Ran ".len()..].split_once(" test"))
        .filter_map(|(count, _)| count.parse::<usize>().ok())
        // `MatchIndices` is not double-ended, so take the last by reduction.
        .reduce(|_, last| last)
        .unwrap_or_else(|| panic!("no unittest summary for {class}: {report}"));
    assert!(
        ran >= floor,
        "{class} coverage shrank below its recorded floor: ran {ran}, floor {floor}: {report}"
    );
    assert_eq!(
        verdict, "OK",
        "{class} must finish on a clean OK, with no skipped, expected-failure or \
         unexpected-success case: {report}"
    );
}

/// The suite gate is itself a contract, so prove both directions rather than
/// trusting it: a grown suite passes, and every way coverage can quietly go
/// missing fails.
#[test]
fn clean_python_suite_gate_accepts_growth_and_refuses_loss() {
    let clean = "test_one (__main__.ExampleTests.test_one) ... ok\n\
                 ----\nRan 12 tests in 0.4s\n\nOK\n";
    assert_clean_python_suite(clean, "ExampleTests", 12);
    // Added cases are the change a suite should welcome, not a build break.
    assert_clean_python_suite(
        &clean.replace("Ran 12 tests", "Ran 13 tests"),
        "ExampleTests",
        12,
    );
    // Trailing chatter after unittest's verdict must not hide it, and a count
    // inside that chatter is not this verdict's summary in either direction.
    assert_clean_python_suite(
        &format!("{clean}observer pid 55: dumped 6 owned maps\n"),
        "ExampleTests",
        12,
    );
    assert_clean_python_suite(
        &format!("{clean}replaying: Ran 11 tests in 0.1s\n"),
        "ExampleTests",
        12,
    );
    // No panic-hook swap: the hook is process-global while tests run in parallel,
    // and restoring it after the assertions would leave it silenced for the rest
    // of the binary on exactly the failure this test exists to report. The other
    // `catch_unwind` sites in this file take the same expected-panic noise.
    let mut accepted = Vec::new();
    for (report, reason) in [
        (
            clean.replace("Ran 12 tests", "Ran 11 tests"),
            "deleted case",
        ),
        (
            clean.replace("\nOK\n", "\nOK (skipped=1)\n"),
            "skipped case",
        ),
        (
            clean.replace("\nOK\n", "\nOK (expected failures=1)\n"),
            "tolerated failure",
        ),
        (
            clean.replace("\nOK\n", "\nFAILED (failures=1)\n"),
            "failing case",
        ),
        (clean.replace("ExampleTests", "OtherTests"), "wrong suite"),
        (clean.replace("Ran 12 tests", "no summary"), "no summary"),
        // Chatter after the verdict may not supply the count either: the
        // summary that belongs to this verdict is the one that precedes it.
        (
            format!(
                "{}Ran 12 tests in 0.4s\n",
                clean.replace("Ran 12 tests", "Ran 11 tests")
            ),
            "deleted case behind a stale trailing count",
        ),
    ] {
        let caught =
            std::panic::catch_unwind(|| assert_clean_python_suite(&report, "ExampleTests", 12));
        if caught.is_ok() {
            accepted.push(reason);
        }
    }
    assert!(accepted.is_empty(), "the suite gate accepted: {accepted:?}");
}

#[test]
fn canary_process_custody_lifecycle() {
    // SLACK hang guard for the isolated suite.
    let bound = slack_timeout(60);
    let output = Command::new("timeout")
        .args([
            "--kill-after=2s",
            &bound,
            "python3",
            "-I",
            "tests/python/test_canary_process_custody.py",
            "ProcessCustodyTests",
            "-v",
        ])
        .output()
        .expect("run isolated canary process custody tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "canary custody tests failed: {report}"
    );
    assert_clean_python_suite(&report, "ProcessCustodyTests", 40);
}

#[test]
fn retained_ring_refusal_diagnostics_are_closed() {
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_stopped_canary_capture.py",
            "RetainedRingDiagnosticTests",
            "-v",
        ])
        .output()
        .expect("run finite retained-ring diagnostic boundaries");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "retained-ring diagnostics: {report}"
    );
    assert_clean_python_suite(&report, "RetainedRingDiagnosticTests", 5);
}

#[test]
fn stopped_canary_capture_lifecycle() {
    // Hang guard at ~4x the ~70 s isolated suite time (43-63 s plus ~4 s
    // for the widened missing_* budgets): the old 90 s (~1.5x) fired under
    // 4x CPU oversubscription while every subtest was still healthy.
    let output = Command::new("timeout")
        .args([
            "--kill-after=2s",
            "300s",
            "python3",
            "-I",
            "tests/python/test_stopped_canary_capture.py",
            "StoppedCanaryCaptureTests",
            "-v",
        ])
        .output()
        .expect("run isolated stopped canary coordinator tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "stopped coordinator tests failed: {report}"
    );
    assert_clean_python_suite(&report, "StoppedCanaryCaptureTests", 106);
}

#[test]
fn snapshot_inventory_single_listing() {
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_stopped_canary_capture.py",
            "SnapshotInventoryTests",
            "-v",
        ])
        .output()
        .expect("run single-snapshot inventory tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "snapshot inventory tests failed: {report}"
    );
    assert_clean_python_suite(&report, "SnapshotInventoryTests", 5);
}

#[test]
fn task_storage_canary_seed_lifecycle() {
    // About 9 s alone; the 60 s outer bound is a SLACK hang guard.
    let bound = slack_timeout(60);
    let output = Command::new("timeout")
        .args([
            "--kill-after=2s",
            &bound,
            "python3",
            "-I",
            "tests/python/test_task_storage_canary.py",
            "TaskStorageCanaryTests",
            "-v",
        ])
        .output()
        .expect("run isolated task-storage seed qualifier tests");
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "task-storage seed qualifier tests failed: {report}"
    );
    assert_clean_python_suite(&report, "TaskStorageCanaryTests", 34);
}

/// N5: the task-storage iterator emits the live THREAD_OWNER ABI.
/// The reader accepts 544 B (Inventory) and 560 B (Detailed) rows and
/// rejects any frame whose length disagrees with the reused map, so
/// the iterator carries one program per (surface, ABI) pair with a
/// verifier-visible constant length each. This pins the real emitted
/// constants in the real object: each program's disassembly carries
/// its own ABI length and never the other's.
#[test]
fn task_storage_iterator_dual_abi() {
    let directory = tempfile::tempdir().unwrap();
    let reader_build = directory.path().join("task-storage-reader");
    let reader_build_text = reader_build.to_str().unwrap();
    run_ok(
        "sh",
        &["scripts/build-task-storage-reader.sh", reader_build_text],
    );
    let iterator = reader_build.join("dump-task-storage.bpf.o");
    let iterator_disassembly = run_ok(
        "llvm-objdump",
        &["-d", "--print-imm-hex", iterator.to_str().unwrap()],
    );
    for (program, own, foreign) in [
        ("dump_task_storage_544", "0x220", "0x230"),
        ("dump_task_storage_560", "0x230", "0x220"),
        ("dump_task_storage_epoch_544", "0x220", "0x230"),
        ("dump_task_storage_epoch_560", "0x230", "0x220"),
    ] {
        let label = format!("<{program}>:");
        let start = iterator_disassembly.find(&label).unwrap_or_else(|| {
            panic!("iterator object lacks program {program}: {iterator_disassembly}")
        });
        // Programs end at the next program label (label lines lead
        // with an address, so match the bare `<name` prefix); local
        // block labels (`<LBB..>:`) stay inside the chunk.
        let rest = &iterator_disassembly[start + label.len()..];
        let end = rest
            .find("<dump_task_storage")
            .map(|at| start + label.len() + at);
        let chunk = match end {
            Some(end) => &iterator_disassembly[start..end],
            None => &iterator_disassembly[start..],
        };
        assert!(
            chunk.contains(own),
            "{program} must emit its {own} ABI length: {chunk}"
        );
        assert!(
            !chunk.contains(foreign),
            "{program} must never emit the foreign {foreign} length: {chunk}"
        );
    }
}

#[test]
fn metadata_canary_matrix() {
    let canaries = read("scripts/verify-canaries.sh");
    let checker = read("scripts/check-canary-evidence.py");
    let assert_lanes = between(
        &canaries,
        "assert_lanes() {",
        "\n}\n\nif [ \"$SELF_TEST\" -eq 1 ]",
    );
    assert!(
        !assert_lanes.contains("<<'PY'")
            && canaries.contains("python3 -I scripts/check-canary-evidence.py")
            && canaries.contains("python3 -I tests/python/test_canary_evidence.py"),
        "canary shell gate must delegate to checked-in isolated Python entry points"
    );
    assert!(
        checker.contains("def main(argv=None):")
            && checker.contains("if __name__ == \"__main__\":")
            && checker.contains("SCRIPT_DIR = Path(__file__).resolve().parent"),
        "canary checker must retain an import-safe explicit entry point and source root"
    );
    let lane_block = canaries
        .split_once("done <<'LANES'\n")
        .expect("canary lane table")
        .1
        .split_once("\nLANES")
        .unwrap()
        .0;
    assert_eq!(
        lane_block,
        "default-safe-profile default profile\n\
default-safe-trace default trace\n\
feature-safe-profile feature profile\n\
feature-safe-trace feature trace\n\
feature-unsafe-profile feature-unsafe profile\n\
feature-unsafe-trace feature-unsafe trace\n\
aggregate-only-metrics default metrics"
    );
    let blocked_lanes = canaries
        .split_once("done <<'BLOCKED_LANES'\n")
        .expect("blocked safe-policy lane table")
        .1
        .split_once("\nBLOCKED_LANES")
        .unwrap()
        .0;
    assert_eq!(
        blocked_lanes,
        "default-safe-start default\nfeature-safe-start feature"
    );
    let owned_lanes = canaries
        .split_once("done <<'OWNED_LANES'\n")
        .expect("owned metrics lane table")
        .1
        .split_once("\nOWNED_LANES")
        .unwrap()
        .0;
    assert_eq!(
        owned_lanes,
        "owned-default-metrics default\nowned-feature-metrics feature"
    );
    let owned_lane = between(
        &canaries,
        "run_owned_lane() {",
        "\n}\n\nif [ \"$OBJECT_PILOT\" -eq 0 ]; then\nwhile read -r owned_lane owned_build; do",
    );
    assert!(
        owned_lane.contains("--workload-origin owned")
            && owned_lane.contains("run -v --manifest \"$WORK/matrix-manifest.json\"")
            && owned_lane.contains("--mode metrics --pause never --duration 35")
            && !owned_lane.contains("--kill-on-timeout")
            && owned_lane.contains(
                "--observer-log \"$WORK/$owned_lane.observer.log\" --workload-log \"$WORK/$owned_lane.observer.log\""
            )
            && owned_lane.contains("\"$WORK/$owned_lane.done\" \"$WORK/$owned_lane.finish\"")
            && owned_lane.contains("python3 -I scripts/check-capture-evidence.py canary")
            && !owned_lane.contains("--workload-pid")
            && !owned_lane.contains("--generation")
            && !owned_lane.contains("wait \"$WPID\"")
            && !owned_lane.contains("signal_verified_process"),
        "owned metrics lanes must bind run argv and combined logs while retaining the child through terminal collection"
    );
    let start_lane = between(
        &canaries,
        "run_start_lane() {",
        "\n}\n\nif [ \"$OBJECT_PILOT\" -eq 0 ]; then\necho \"=== live safe START policy",
    );
    let raw_start = start_lane
        .find("sudo python3 -I scripts/capture-stopped-canary.py")
        .expect("START lanes must acquire retained records through the coordinator");
    let teardown = start_lane
        .find("signal_verified_process TERM")
        .expect("START workload teardown");
    assert!(
        raw_start < teardown
            && start_lane.contains("\"$WORK/$start_lane\".*.raw")
            && start_lane.contains("reclaim_root_output")
    );

    let induced = read("scripts/verify-induced-gaps.sh");
    for (name, caller, paths, entrypoint, acquisitions) in [
        (
            // H7 slice D: run_lane, run_start_lane, run_owned_lane plus the
            // object cell's completion and blocked acquisitions (5). Every
            // acquisition still passes both native paths over `python3 -I`.
            "canary",
            canaries.as_str(),
            "\"$TASK_STORAGE_READER\" --obj \"$TASK_STORAGE_OBJECT\"",
            "sudo python3 -I scripts/capture-stopped-canary.py",
            5,
        ),
        (
            "induced-gap",
            induced.as_str(),
            "\"$TASK_STORAGE_READER\" \"$TASK_STORAGE_OBJECT\"",
            "sudo python3 -I scripts/dump-owned-bpf-maps.py",
            2,
        ),
    ] {
        assert_eq!(
            caller
                .matches("scripts/build-task-storage-reader.sh")
                .count(),
            1,
            "{name} caller must build the reader exactly once"
        );
        assert_eq!(
            caller.matches(paths).count(),
            acquisitions,
            "{name} caller must pass both explicit native paths to every live acquisition"
        );
        assert_eq!(
            caller.matches(entrypoint).count(),
            acquisitions,
            "{name} live acquisitions must ignore ambient Python imports"
        );
    }
    assert!(
        !canaries.contains("--raw-events")
            && !canaries.contains("launch_root_recorded_process")
            && !canaries.contains("signal_verified_root_process")
            && canaries.contains("\"$WORK/$lane.done\" \"$WORK/$lane.finish\""),
        "canary lanes must use coordinator custody and the matrix DONE/FINISH handshake"
    );
    let directory = tempfile::tempdir().unwrap();
    let reader_build = directory.path().join("task-storage-reader");
    let reader_build_text = reader_build.to_str().unwrap();
    run_ok(
        "sh",
        &["scripts/build-task-storage-reader.sh", reader_build_text],
    );
    let reader = reader_build.join("dump-task-storage");
    let iterator = reader_build.join("dump-task-storage.bpf.o");
    assert!(reader.is_file() && iterator.is_file());
    let reader_test = run_ok(reader.to_str().unwrap(), &["--self-test"]);
    assert!(reader_test.contains("exact-map mutation self-test: OK"));
    assert!(reader_test.contains("resource lifecycle mutation self-test: OK"));
    let iterator_disassembly = run_ok(
        "llvm-objdump",
        &["-dr", "--print-imm-hex", iterator.to_str().unwrap()],
    );
    assert!(
        iterator_disassembly.contains("call 0x9c"),
        "iterator must use non-creating bpf_task_storage_get: {iterator_disassembly}"
    );
    assert!(
        iterator_disassembly.contains("call 0x7f"),
        "iterator must write values directly with bpf_seq_write: {iterator_disassembly}"
    );
    // The D2 seed fixture is a separate x86-64 native binary that reuses this
    // same iterator object with every program's autoload disabled; it builds
    // without a second BPF object and never teaches the reader to create maps.
    let fixture_build = directory.path().join("task-storage-canary");
    let fixture_build_text = fixture_build.to_str().unwrap();
    run_ok(
        "sh",
        &["scripts/build-task-storage-canary.sh", fixture_build_text],
    );
    let fixture = fixture_build.join("task-storage-canary");
    assert!(
        fixture.is_file() && !fixture_build.join("dump-task-storage.bpf.o").exists(),
        "the seed fixture builder must produce only the native fixture"
    );
    let fixture_test = run_ok(fixture.to_str().unwrap(), &["--self-test"]);
    for group in [
        "exact-map mutation self-test: OK",
        "seed layout self-test: OK",
        "READY document self-test: OK",
        "identity and release self-test: OK",
        "injected lifecycle self-test: OK",
    ] {
        assert!(
            fixture_test.contains(group),
            "seed fixture self-test must report {group}: {fixture_test}"
        );
    }
    let fixture_source = read("scripts/native/task-storage-canary.c");
    assert!(
        fixture_source.contains("program_set_autoload")
            && fixture_source.contains("object_next_program")
            && !fixture_source.contains("BPF_MAP_CREATE")
            && !fixture_source.contains("program_attach"),
        "the seed fixture must disable autoload for every program and attach nothing"
    );
    let builder = read("scripts/build-task-storage-canary.sh");
    assert!(
        !builder.contains("sudo") && !builder.contains("clang"),
        "the seed fixture builder must stay unprivileged and build no BPF object"
    );
    // The seed stage is isolated from every production lane: its own private
    // out-dir, never the lane work root whose surfaces the final scan reads.
    assert!(
        canaries.contains("scripts/build-task-storage-canary.sh \"$WORK/task-storage-canary\"")
            && canaries.contains("seed_dir=$WORK/task-storage-seed")
            && canaries.contains("--out-dir \"$seed_dir\"")
            && canaries.contains("python3 -I tests/python/test_task_storage_canary.py"),
        "the canary gate must build the fixture unprivileged, isolate the seed \
         out-dir, and delegate the seed suite to its checked-in entry point"
    );
    let seed_build = between(
        &canaries,
        "scripts/build-task-storage-canary.sh",
        "sudo -n true",
    );
    assert!(
        !seed_build.contains("sudo"),
        "the seed fixture must be built before the gate acquires sudo authorization"
    );
    let provider = directory.path().join("matrix-provider.so");
    let workload = directory.path().join("canary-workload");
    run_ok(
        "cc",
        &[
            "-shared",
            "-fPIC",
            "-Wall",
            "-Wextra",
            "-DPRIVACY_FIXTURE=1",
            "-o",
            provider.to_str().unwrap(),
            "crates/discover/tests/fixture/version_matrix.c",
        ],
    );
    run_ok(
        "cc",
        &[
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-o",
            workload.to_str().unwrap(),
            "scripts/fixtures/canary_workload.c",
            "-ldl",
        ],
    );
    let matrix = run_ok(
        workload.to_str().unwrap(),
        &[provider.to_str().unwrap(), "matrix"],
    );
    assert_eq!(
        matrix
            .lines()
            .filter(|line| line.ends_with(" -> 0x0"))
            .count(),
        25
    );
    assert!(matrix.contains("canary_workload matrix: all calls CKR_OK"));

    let blocked = run_ok(
        workload.to_str().unwrap(),
        &[provider.to_str().unwrap(), "blocked"],
    );
    assert!(blocked.contains("blocked hostile subset: all calls CKR_OK"));
    let faults = run_ok(
        workload.to_str().unwrap(),
        &[provider.to_str().unwrap(), "faults"],
    );
    assert!(faults.contains("blocked template faults: all calls CKR_OK"));

    // The wrapper runs three Python suites plus checker self-tests in sequence.
    // In the parallel workspace gate, the first two suites alone took 52 s;
    // the old 60 s aggregate bound interrupted the still-passing third suite.
    // Allow 60 s per suite, scaled like every SLACK hang guard; the 2 s
    // forced-cleanup grace period stays literal.
    let lanes_bound = slack_timeout(180);
    let lanes = run_ok(
        "timeout",
        &[
            "--kill-after=2s",
            &lanes_bound,
            "sh",
            "scripts/verify-canaries.sh",
            "--self-test",
        ],
    );
    assert!(lanes.contains("canary lane assertion self-test: OK"));
    assert!(lanes.contains("raw binary alias scanner self-test: OK"));
    assert!(lanes.contains("unsafe raw template oracle self-test: OK"));
    assert!(lanes.contains("raw policy oracle self-test: OK"));
    assert!(lanes.contains("full CallStart safe defaults self-test: OK"));
    assert!(lanes.contains("scan-only hostile output contract: OK"));
    assert!(lanes.contains("canary baseline matrix 1056/104/208 with 16 mixed surfaces: OK"));
    // The 15 classes below run together as one native lane, so `unittest`
    // prints a single combined "Ran N tests" summary for all of them, not one
    // per class. This floor is that combined total, not a per-class count for
    // `TargetWidthPathTests` alone — keep the name and value paired so a
    // future reader can't mistake it for the latter.
    const NATIVE_LANE_15_CLASS_AGGREGATE_FLOOR: usize = 63;
    // Each native-width lane takes about 30 s unloaded and reached its old
    // literal 60 s bound at gate load 10-14: a SLACK hang guard, so scale it.
    let native_lane_bound = slack_timeout(60);
    for bits in ["32", "64"] {
        let output = Command::new("timeout")
            .args([
                "--kill-after=2s",
                &native_lane_bound,
                "python3",
                "-I",
                "tests/python/test_canary_evidence.py",
                "--target-bits",
                bits,
                "HostileStartTests",
                "FaultStartTests",
                "RingLayoutTests",
                "OwnedMetricsOracleTests",
                "EventLayoutTests",
                "RawSafeEventTests",
                "RawDiagnosticEventTests",
                "ImportSafetyTests",
                "OwnedMapWrapperTests",
                "TaskStorageInventoryTests",
                "TaskStorageReaderTests",
                "StoppedPopulationTests",
                "FinalScannerSurfaceTests",
                "StartRingSurfaceIntegrationTests",
                "TargetWidthPathTests",
                "-v",
            ])
            .output()
            .unwrap_or_else(|error| panic!("run native canary tests for {bits}-bit: {error}"));
        let report = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success(),
            "native {bits}-bit canary tests failed: {report}"
        );
        for family in [
            "HostileStartTests",
            "FaultStartTests",
            "RingLayoutTests",
            "OwnedMetricsOracleTests",
            "EventLayoutTests",
            "RawSafeEventTests",
            "RawDiagnosticEventTests",
            "ImportSafetyTests",
            "OwnedMapWrapperTests",
            "TaskStorageInventoryTests",
            "TaskStorageReaderTests",
            "StoppedPopulationTests",
            "FinalScannerSurfaceTests",
            "StartRingSurfaceIntegrationTests",
            "TargetWidthPathTests",
        ] {
            assert!(
                report.contains(family),
                "native {bits}-bit suite missed {family}: {report}"
            );
        }
        assert_clean_python_suite(
            &report,
            "TargetWidthPathTests",
            NATIVE_LANE_15_CLASS_AGGREGATE_FLOOR,
        );

        let workload_output = Command::new("python3")
            .args([
                "-I",
                "tests/python/test_canary_workload.py",
                "--target-bits",
                bits,
                "CanaryWorkloadTests",
                "-v",
            ])
            .output()
            .unwrap_or_else(|error| panic!("run canary workload tests for {bits}-bit: {error}"));
        let workload_report = format!(
            "{}{}",
            String::from_utf8_lossy(&workload_output.stdout),
            String::from_utf8_lossy(&workload_output.stderr)
        );
        assert!(
            workload_output.status.success(),
            "native {bits}-bit workload tests failed: {workload_report}"
        );
        assert_clean_python_suite(&workload_report, "CanaryWorkloadTests", 11);
    }
    let empty = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_canary_evidence.py",
            "--target-bits",
            "64",
            "RequiredCanaryFamilyThatDoesNotExist",
        ])
        .output()
        .expect("run missing native canary selector");
    assert!(
        !empty.status.success(),
        "missing required native canary family must be nonpass"
    );
    let mut sentinels = canary_literals(&read("scripts/fixtures/canary_workload.c"));
    sentinels.extend(canary_literals(&read(
        "scripts/fixtures/privacy-stack-workload.c",
    )));
    // H7 slice D: 21 hosted families plus the object-lane CKA_VALUE decoy
    // (CANARY_OBJECT_*), covered by the scanner self-test like the rest.
    assert_eq!(sentinels.len(), 22, "unexpected fixture sentinel inventory");
    for sentinel in sentinels {
        assert!(
            lanes.contains(&sentinel),
            "scanner self-test omitted fixture sentinel {sentinel}"
        );
    }

    let dumper = run_ok(
        "python3",
        &["-I", "scripts/dump-owned-bpf-maps.py", "--self-test"],
    );
    assert!(dumper.contains("nonzero valid JSON rejected: OK"));
    assert!(dumper.contains("ordinary dump list validation: OK"));
    assert!(dumper.contains("receipt fresh write is 0600: OK"));
    assert!(dumper.contains("receipt refuses a planted symlink: OK"));
    assert!(dumper.contains("receipt breaks a planted hardlink: OK"));
    assert!(dumper.contains("receipt re-run overwrites a stale receipt: OK"));

    let harness = induced
        .split_once("#define _GNU_SOURCE\n")
        .unwrap()
        .1
        .split_once("\nEOF\n")
        .unwrap()
        .0;
    assert!(!harness.contains("BPF_MAP_FREEZE"));
    let source = directory.path().join("freeze-policy-maps.c");
    let binary = directory.path().join("freeze-policy-maps");
    fs::write(&source, format!("#define _GNU_SOURCE\n{harness}")).unwrap();
    let compiled = Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&binary)
        .arg(source)
        .output()
        .expect("compile freeze harness");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let harness_test = Command::new(binary)
        .arg("--self-test")
        .output()
        .expect("run freeze predicate self-test");
    assert!(harness_test.status.success());
    assert!(
        String::from_utf8_lossy(&harness_test.stdout)
            .contains("freeze matched-result self-test: OK")
    );

    let inspector = run_ok("python3", &["scripts/check-bpf-map-defs.py", "--self-test"]);
    assert!(inspector.contains("policy inventory self-test: OK"));
    assert!(inspector.contains("malformed map definitions rejected: OK"));
}

/// The usage text is the contract for the manifest-free CLI, and the binary must
/// keep the exit codes that contract implies: 2 for a usage error, 0 for `--help`,
/// 1 with a single line for a target that cannot be read at all.
#[test]
fn usage_documents_every_subcommand_and_capture_needs_no_manifest() {
    for line in [
        "p11scope profile",
        "p11scope trace",
        "p11scope run",
        "--pause never|auto|always",
        "-- CMD [ARGS...]",
        "p11scope inspect --pid",
        "p11scope doctor",
        "p11scope-discover --module",
    ] {
        assert!(
            p11scope::cli::USAGE.contains(line),
            "{line} missing from usage"
        );
    }
    assert!(
        p11scope::cli::USAGE
            .contains("discovery scans the target's mapped memory - no manifest and no helper")
    );

    let bin = env!("CARGO_BIN_EXE_p11scope");
    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert_eq!(help.status.code(), Some(0));
    // Exit-0 help goes to stdout (F2, fixed by the usability pass Task 2).
    assert!(String::from_utf8_lossy(&help.stdout).contains("p11scope inspect"));
    assert!(help.stderr.is_empty());

    let no_pid = Command::new(bin)
        .arg("inspect")
        .output()
        .expect("run inspect");
    let stderr = String::from_utf8_lossy(&no_pid.stderr);
    assert_eq!(no_pid.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--pid"), "{stderr}");

    // `run` refuses at the same usage exit code as every other subcommand: a
    // command it was never given, and a scope flag it does not have.
    for (arguments, expected) in [
        (vec!["run"], "-- CMD [ARGS...]"),
        (vec!["run", "--", ""], "-- CMD [ARGS...]"),
        (
            vec!["run", "--pid", "1", "--", "/bin/true"],
            "run has no --pid, --cgroup, or --system",
        ),
        (
            vec!["run", "--system", "--", "/bin/true"],
            "run has no --pid, --cgroup, or --system",
        ),
        (
            vec!["run", "--pause", "sometimes", "--", "/bin/true"],
            "never|auto|always",
        ),
        (
            vec!["profile", "--pid", "1", "--pause", "auto"],
            "`p11scope run`",
        ),
    ] {
        let refused = Command::new(bin)
            .args(&arguments)
            .output()
            .expect("run p11scope");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(2), "{arguments:?}: {stderr}");
        assert!(stderr.contains(expected), "{arguments:?}: {stderr}");
    }

    // A pid that names nothing: one line, exit 1, never a panic or a backtrace.
    let gone = Command::new(bin)
        .args(["inspect", "--pid", "2147483632"])
        .output()
        .expect("run inspect on a dead pid");
    let stderr = String::from_utf8_lossy(&gone.stderr);
    assert_eq!(gone.status.code(), Some(1), "{stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
}

#[test]
fn operator_docs_preserve_semantic_authority_limits() {
    for (path, statement) in [
        (
            "docs/overview.md",
            "Live and terminal evidence are PARTIAL while scan-only semantic claims without layout evidence remain",
        ),
        (
            "docs/usage.md",
            "P11Lab joins reject scan-only modules without layout evidence, and conflict modules",
        ),
        (
            "CHANGELOG.md",
            "Manifest-free (scan-only) function slots are semantics-unverified and count-only",
        ),
    ] {
        assert!(
            read(path)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .contains(statement),
            "{path} is missing: {statement}"
        );
    }
}

/// The reload-disclosure linkage publication has its own allowlist-v3 row: the
/// status paragraph lists the section, its anchor matches the heading, and the
/// row names the exact field, its ledger source, the labels-and-counts output
/// and the never-published subjects.
#[test]
fn allowlist_v3_names_the_reload_disclosure_linkage_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Reload-disclosure linkage publication (B17 leg 2, 2026-11-04)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the reload-disclosure linkage section"
    );
    assert!(
        text.contains(
            "[reload-disclosure linkage publication](#reload-disclosure-linkage-publication-b17-leg-2-2026-11-04)"
        ),
        "the status paragraph must list the reload-disclosure linkage section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "instance_reload_not_excluded",
        "reload_not_excluded",
        "continued_across_global",
        "`mN`/`iN`",
        "No router ID, file slot",
        "absent (never null)",
    ] {
        assert!(
            flat.contains(marker),
            "the linkage row must name {marker:?}"
        );
    }
}

/// App identity (owner ruling 2026-11-08): allowlist-v3 carries the
/// implemented hint section — comm, narrow argv token, and cgroup leaf —
/// with its heading, status-paragraph link, and the fixed publication
/// shape. The argv grammar pins (`-c`/`-e` refusal, no flag value) must
/// not silently leave the contract.
#[test]
fn allowlist_v3_names_the_app_identity_hint_rows() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## App identity hints (owner ruling 2026-11-08)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the app identity hints section"
    );
    assert!(
        text.contains("[app identity hints](#app-identity-hints-owner-ruling-2026-11-08)"),
        "the status paragraph must list the app identity hints section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "Caller app hint from comm",
        "Caller app hint from argv",
        "Caller app hint from cgroup leaf",
        "app_hint",
        "no `-c`/`-e` text",
        "no flag value",
        "non-interpreter exes get no read",
    ] {
        assert!(flat.contains(marker), "the hint rows must name {marker:?}");
    }
}

/// The caller launcher chain has its own allowlist-v3 row: the status
/// paragraph lists the section, its anchor matches the heading, and the
/// row names the exact fields, the same-line stat source, the published
/// outputs and the never-read subjects.
#[test]
fn allowlist_v3_names_the_caller_launcher_chain_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Caller launcher chain (v0.7.0)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the caller launcher chain section"
    );
    assert!(
        text.contains("[caller launcher chain](#caller-launcher-chain-v070)"),
        "the status paragraph must list the caller launcher chain section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "launched_by",
        "launched_by_gap",
        "launched_by_origin",
        "launched_by_unit",
        "field 4",
        "No `cmdline`, `environ`",
        "launcher exited before read",
        "launcher exe unreadable",
        "launcher hidden by /proc hidepid",
        "parent chain truncated after 4 ancestors",
        "parent chain not sampled in cgroup transaction",
        "never read or published",
    ] {
        assert!(flat.contains(marker), "the chain row must name {marker:?}");
    }
}

/// The pid-scope caller executable has its own allowlist-v3 row: the
/// status paragraph lists the section, its anchor matches the heading,
/// and the row names the published field, the pin binding, the two
/// failure reasons and the mid-capture exec limitation.
#[test]
fn allowlist_v3_names_the_pid_scope_caller_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Pid-scope caller executable (v0.7.0)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the pid-scope caller executable section"
    );
    assert!(
        text.contains("[pid-scope caller executable](#pid-scope-caller-executable-v070)"),
        "the status paragraph must list the pid-scope caller executable section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "capture.caller",
        "still_the_same",
        "target exe link unreadable",
        "target exited before its exe link was read",
        "mid-capture exec",
    ] {
        assert!(flat.contains(marker), "the caller row must name {marker:?}");
    }
}

/// The foreign target-root path in gap reasons has its own allowlist-v3
/// row: the status paragraph lists the section, its anchor matches the
/// heading, and the row names the `/proc/<pid>/root` source, the
/// per-object and concise-fold outputs, and the never-published subjects.
#[test]
fn allowlist_v3_names_the_foreign_target_root_row() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## Foreign target root path in gap reasons (v0.7.0)";
    assert!(
        text.lines().any(|line| line == heading),
        "allowlist-v3 lost the foreign target root section"
    );
    assert!(
        text.contains(
            "[foreign target root path in gap reasons](#foreign-target-root-path-in-gap-reasons-v070)"
        ),
        "the status paragraph must list the foreign target root section"
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for marker in [
        "target root",
        "/proc/<pid>/root",
        "differs from the observer root",
        "per-object",
        "concise",
        "No PID, argv, environ",
    ] {
        assert!(flat.contains(marker), "the root row must name {marker:?}");
    }
}

/// F16 residual (review item 1): the allowlist-v3 PQC section states the
/// implemented publication rule — the field publishes the classified code
/// `1..=12` whenever the word is in range, whatever the key type, and only
/// the combined label needs the same-view PQC key type — and names the
/// selector-`0x061d`-driven read. The old "the field reads unknown" sentence
/// contradicted the projection (`metadata_field` publishes the scalar
/// beside any key type) and must not return.
#[test]
fn allowlist_v3_pqc_field_publishes_classified_code() {
    let text = read("docs/privacy/allowlist-v3.md");
    let heading = "## PQC parameter-set metadata (F16, 2026-11-06)";
    let section = text
        .split_once(heading)
        .expect("allowlist-v3 keeps the F16 PQC section")
        .1;
    assert!(
        section.contains(
            "publishes the classified code `1..=12` whenever the word is in range, \
             whatever the key type"
        ),
        "the P1 failure cell must state the scalar publishes beside any key type"
    );
    assert!(
        section.contains("selector-`0x061d`-driven"),
        "the P1 source cell must name the selector-driven read"
    );
    assert!(
        !section.contains("the field reads unknown"),
        "the contradicted 'field reads unknown' sentence must stay out"
    );
}

/// F16 residual (review item 2): the allowlist-v3 field counts admit the
/// seventh F16 field, the vocabulary table carries the PQC key-type codes
/// and the parameter-set row, and the F16 section cites the v5 schema for
/// the eighteen labels instead of dangling capture-contract sections.
#[test]
fn allowlist_v3_pqc_counts_seven_fields() {
    let text = read("docs/privacy/allowlist-v3.md");
    assert!(
        text.matches("seven with F16").count() >= 7,
        "every normative six-field count needs its seven-with-F16 note"
    );
    let vocab = between(
        &text,
        "## Finite attribute vocabulary",
        "## Requested values and GetAttributeValue results",
    );
    assert!(
        vocab.contains("0x49") && vocab.contains("PKCS #11 3.2"),
        "the vocabulary table must carry the PQC key-type codes"
    );
    assert!(
        vocab.contains("| Parameter set |"),
        "the vocabulary table must carry the parameter-set row"
    );
    assert!(
        !text.contains("Section 5 of the capture contract")
            && !text.contains("contract Section 10"),
        "no dangling capture-contract section references"
    );
    let heading = "## PQC parameter-set metadata (F16, 2026-11-06)";
    let section = text
        .split_once(heading)
        .expect("allowlist-v3 keeps the F16 PQC section")
        .1;
    assert!(
        section.contains("inventory-v1-object-observations-v5.schema.json")
            && section.contains("$defs/metadata_label"),
        "the eighteen labels resolve through the v5 schema"
    );
}

/// The release docs describe one version: the CHANGELOG has exactly one heading
/// for the version Cargo.toml builds (other headings are older releases or an
/// `[Unreleased]` section), and README/usage point at its known limitations and
/// qualification record instead of carrying candidate or branch status of their
/// own (review 2026-09-26 B HIGH-6, F-RB3/F-RB4).
#[test]
fn release_docs_describe_the_built_version() {
    let manifest = read("Cargo.toml");
    let version = manifest
        .split("\n[")
        .find(|section| section.starts_with("[package]") || section.starts_with("package]"))
        .expect("root [package] section")
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "version").then(|| value.trim().trim_matches('"').to_string())
        })
        .expect("root package version");
    let changelog = read("CHANGELOG.md");
    let headings: Vec<&str> = changelog
        .lines()
        .filter(|line| line.starts_with("## "))
        .collect();
    let current = format!("## [{version}]");
    let named: Vec<&str> = headings
        .iter()
        .copied()
        .filter(|line| *line == current || line.starts_with(&format!("{current} - ")))
        .collect();
    assert_eq!(
        named.len(),
        1,
        "CHANGELOG.md must hold exactly one heading for {version}: {headings:?}"
    );
    for heading in &headings {
        assert!(
            heading.starts_with("## ["),
            "CHANGELOG.md headings are `## [Unreleased]` or `## [x.y.z] - date`: {heading:?}"
        );
    }
    let released = &named[0][current.len()..];
    assert!(
        released.is_empty()
            || released == " - UNRELEASED"
            || (released.starts_with(" - ")
                && released.len() == 13
                && released[3..]
                    .chars()
                    .enumerate()
                    .all(|(at, c)| if at == 4 || at == 7 {
                        c == '-'
                    } else {
                        c.is_ascii_digit()
                    })),
        "the release heading is undated or has UNRELEASED/YYYY-MM-DD: {released:?}"
    );
    let current_heading = named[0];
    let current_at = changelog
        .find(current_heading)
        .expect("current release heading byte position");
    let after_heading = &changelog[current_at + current_heading.len()..];
    let next_release = after_heading
        .find("\n## [")
        .map(|at| at + 1)
        .unwrap_or(after_heading.len());
    let current_release = &after_heading[..next_release];
    let qualification_at = current_release
        .find("### Qualification of this release")
        .expect("current release carries its qualification subsection");
    let before_qualification = &current_release[..qualification_at];
    assert!(
        before_qualification.contains("### Known limitations"),
        "the current release's known-limitations subsection precedes qualification"
    );
    let after_qualification_heading = &current_release[qualification_at..];
    let subsection_end = after_qualification_heading
        .find("\n### ")
        .or_else(|| after_qualification_heading.find("\n## "))
        .map(|at| at + 1)
        .unwrap_or(after_qualification_heading.len());
    let qualification = &after_qualification_heading[..subsection_end];
    let release_notes_link = format!("(docs/releases/v{version}.md#verification-record)");
    assert!(
        qualification.contains(&release_notes_link),
        "the current qualification subsection must link {release_notes_link}"
    );
    let release_notes = read(&format!("docs/releases/v{version}.md"));
    let verification = release_notes
        .split_once("## Verification record")
        .expect("release notes carry a verification record")
        .1
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for required in [
        "the tag identity, hosted CI runs on the tagged commit",
        "toolchain versions, artifact hashes and the container digest",
        "after the tag is published",
    ] {
        assert!(
            verification.contains(required),
            "the verification-record target lacks required content {required:?}"
        );
    }

    let readme = read("README.md");
    let usage = read("docs/usage.md");
    assert!(readme.contains(&format!("**Status: v{version}**")));
    assert!(usage.contains(&format!("**Status: v{version}.**")));
    assert!(readme.lines().any(|line| line == "## Install"));
    for (path, text, prefix) in [
        ("README.md", &readme, "CHANGELOG.md"),
        ("docs/usage.md", &usage, "../CHANGELOG.md"),
    ] {
        for anchor in ["#known-limitations", "#qualification-of-this-release"] {
            assert!(
                text.contains(&format!("({prefix}{anchor})")),
                "{path} must link {prefix}{anchor}"
            );
        }
        let flat = text
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        for stale in [
            "unreleased",
            "current candidate",
            "this branch",
            "w3 tip",
            "frozen pre-w3",
            "exact-tip runtime qualification",
            "pkcs11-proxy-ng` git revision",
        ] {
            assert!(
                !flat.contains(stale),
                "{path} still carries pre-release status wording: {stale:?}"
            );
        }
    }
}

/// Release documentation must be unconditional. Lane-dependent fixed claims
/// are written only by the final docs pass on the tag SHA, never left as
/// markers or candidate conditionals in the source tree.
#[test]
fn release_docs_carry_no_conditional_markers() {
    let mut offenders = Vec::new();
    for path in keyops_surface_files() {
        let text = read(path.to_str().expect("UTF-8 documentation path"));
        for marker in [
            "DEPENDS:",
            "KI-PROXY",
            "tagged candidate",
            "If the tagged candidate",
            "Conditional entry for the controller",
        ] {
            if text.contains(marker) {
                offenders.push(format!("{} contains {marker:?}", path.display()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "conditional release documentation remains:\n{}",
        offenders.join("\n")
    );
}

/// KI-01 must remain true whether or not the proxy outer-layer fix reaches
/// the tag, and the start-stall tag gate must not reappear as a known issue.
#[test]
fn current_known_issues_keep_proxy_and_start_stall_truth() {
    let limitations = read("docs/known-limitations.md");
    let ki01 = between(&limitations, "<a id=\"ki-01\"></a>", "<a id=\"ki-02\"></a>");
    for required in [
        "When a tool loads `p11-kit-proxy.so`, `p11scope run` counts the calls",
        "that reach the real providers exactly.",
        "The calls the tool makes into the",
        "proxy itself can be missed for a whole run on some hosts.",
        "Since: v0.7.1 in some runs.",
        "pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so",
    ] {
        assert!(
            ki01.contains(required),
            "KI-01 lacks conservative required wording {required:?}"
        );
    }
    for forbidden in [
        "KI-PROXY",
        "Since: v0.7.1 behaves the same",
        "If the tagged candidate",
    ] {
        assert!(
            !ki01.contains(forbidden),
            "KI-01 must not contain conditional or contradictory wording {forbidden:?}"
        );
    }

    let ki03 = between(&limitations, "<a id=\"ki-03\"></a>", "<a id=\"ki-04\"></a>")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for required in [
        "ki-v072-proxy-phantom-inflight",
        "`in_flight_at_end` may read 1",
        "counted rows may show `in_flight`",
        "although every call returned",
        "Since: v0.7.1 behaves the same.",
        "Planned fix: a later release.",
    ] {
        assert!(
            ki03.contains(required),
            "KI-03 lacks the proxy phantom-in-flight wording {required:?}"
        );
    }

    assert!(
        !limitations.contains("<a id=\"ki-10\"></a>") && !limitations.contains("### KI-10:"),
        "the start stall is a tag gate and must not reappear as KI-10"
    );
}

/// Key-operations truth registry: exact claim units (controller design ruling,
/// re-cut on the integrated tree).
///
/// Each row pins one claim unit: (file, anchor lines, exact full normalized text).
/// Anchors are exact full lines matched by equality: `after` disambiguates, then the
/// scope runs from the line equal to `start` (inclusive) to the line equal to `end`
/// (exclusive). Shapes: `units` (headings, `<a>` ids, `- ` bullets, paragraphs, in
/// order), `table_rows` (`|` lines minus separators). Normalization collapses every
/// whitespace run to one space. Comparison is whole-unit ordered exact equality:
/// any edit, move, addition, removal or duplication inside a scope fails until the
/// row carries the new wording with new evidence.
///
/// Scanner rule (reverse direction): the lane-owned surface is exactly the scopes
/// below plus the forbidden/producer/line/help rows. Every unit extracted from a
/// scope must equal its row in order; unmapped units fail. Claim-like lines outside
/// registered scopes are out of surface and listed as a stated limitation; removed
/// false claims are matched as complete normalized sentences against each file's
/// normalized stream instead (structure dissolved, markup reduced, case unified).
/// Inputs the canonicalizer cannot fully reduce refuse with a typed reason.
///
/// Quoted product strings compare by exact equality against the producer literal
/// (Rust-unescaped, `{placeholders}` substituted) through shared constants, or
/// against generated `--help` output. Forbidden needles are always complete
/// normalized claims, never fragments.
struct KeyopsUnitRow {
    id: &'static str,
    class: &'static str,
    file: &'static str,
    after: Option<&'static str>,
    start: &'static str,
    end: Option<&'static str>,
    shape_is_table: bool,
    index: usize,
    parts: &'static [&'static str],
    evidence: &'static str,
}
// `parts` joins to the expected unit text; quote rows share their quoted
// string with the QUOTES table through the Q_* constants (single source).
const Q_REFUSED_PLAIN: &str = "key operations: the function table of <path> cannot be verified without --manifest; rerun with --manifest";
const Q_REFUSED_MANIFEST: &str = "key operations: the function table of <path> cannot be verified from the supplied --manifest inputs; check the manifest";
const Q_MANIFEST_NEEDS: &str = "key operations: requested, but per-key tracking needs --manifest";
const Q_RETIRE_REASON: &str =
    "counting probes were retired mid-capture; calls in the retire window were not observed";
const Q_PARANOID_REASON: &str = "4 - uprobe-multi links are not gated; this process holds CAP_SYS_ADMIN for the singles fallback";
const KEYOPS_UNITS: &[KeyopsUnitRow] = &[
    // CHANGELOG.md:11-11 [head]
    KeyopsUnitRow {
        id: "cl-added#u00",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 0,
        parts: &["### Added"],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:13-30 [bullet]
    KeyopsUnitRow {
        id: "cl-added#u01",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "- Finished `-o` reports survive destination I/O failures: a document-write failure (a full disk, a quota) saves the complete in-memory bytes straight to the recovery dir, and a sync, handover or rename failure retries the commit once, then saves the finished capture there. The recovery dir is per-user (`/var/tmp/p11scope-recovered-<euid>/`, created `0700` owner-only), so one user's fallback never blocks another's; when the base name is occupied by a foreign object, the save falls back to a fresh unique sibling with one warning naming both. Files are `0600` `p11scope-<yyyymmddThhmmssZ>-<pid>.<ext>`, with one stderr line naming the `-o` error and the saved path; the command exits 1 because the requested `-o` does not exist. When the recovery save fails too, one stderr line carries both errors with `capture lost` and the command exits 1. Before the capture, one advisory stderr line warns when the destination filesystem holds less than 1 MiB (`may not fit`); the capture still starts. Final-name security refusals still keep the temp beside the destination without a fallback.",
        ],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:32-42 [bullet]
    KeyopsUnitRow {
        id: "cl-added#u02",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- Creation-site key metadata on `--key-operations` object views (section version 6): a successful creation return promotes its own observed finite template cells to established with per-field `source` (`creation_success` for promoted facts, `query` for queried ones; `CKA_TOKEN` still never promotes), and unseen fields on truncated, unsupported or partly-read templates — plus mismatched or unestablished Edwards/Montgomery curves on created keys — name a closed per-field `reason` in JSON with `-v` counts. HKDF (`CKK_HKDF`, value lengths 12/48) and Edwards/Montgomery (`ec_edwards`/`ec_montgomery` with ed25519/ed448/x25519/x448) keys label without a query; versions 1–5 stay frozen.",
        ],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:43-55 [bullet]
    KeyopsUnitRow {
        id: "cl-added#u03",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- Inferred key families and sizes on `--key-operations` rows (section version 7): families infer from operation mechanisms in native and scan-backed captures, sizes infer from operation lengths with the new `--key-sizes` opt-in (needs `--key-operations` and the full feature build, off by default; without it operation-length sizes read unknown and no length word is acquired, while families and creation/token-reported sizes still show). A refused sizes start retries the journal without sizes behind a `key sizes unavailable` gap instead of voiding key rows, and ECDSA lengths publish the size class unless the curve is established. Text gains parenthetical tallies plus `-v` per-row lines, CBOM qualification counts inferred use without reading inferred facts, and versions 1–6 stay frozen.",
        ],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:56-70 [bullet]
    KeyopsUnitRow {
        id: "cl-added#u04",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- Provider, token and mechanism facts on inventory runs with the new `--provider-info` opt-in (section version 8; standalone, off by default; needs `--capture auto` or `native` and the full feature build). Observed content decides the output: modules with completed `C_GetInfo` evidence gain per-module `provider_info` records and one concise provider text line each, `--json` gains the optional top-level `provider_observations` section when token rows, mechanism rows or provider-information gaps exist, `-v` adds token and mechanism lines for the rows present, and CBOM projects manufacturer and library version onto library components, token rows onto devices and mechanism limits onto algorithms. Token serials and labels, session counts, memory sizes and clock readings are never captured; without a clean uretprobe-hazard safety assessment the run leaves usage entries only with a named gap. Versions 1–7 stay frozen.",
        ],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:71-78 [bullet]
    KeyopsUnitRow {
        id: "cl-added#u05",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- Standard post-quantum mechanism ids infer their family on `--key-operations` rows: ML-KEM and ML-DSA operations (the standard ids served by PQC-capable providers such as kryoptic, plus SLH-DSA) label from the mechanism id, while ML-KEM encapsulate/decapsulate lengths size the parameter set under `--key-sizes` (ML-KEM-768 from a 1088-octet ciphertext, as in the Firefox example in the operator's guide). NSS vendor PQC ids are covered by the next item.",
        ],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:79-93 [bullet]
    KeyopsUnitRow {
        id: "cl-added#u06",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- NSS vendor post-quantum key exchange on `--key-operations` rows (section version 9): key-operation tracking publishes the 53 listed vendor mechanism ids across NSS, CloudHSM, YubiHSM and Luna by number (previously withheld), so Firefox TLS key creation through `CKM_NSS_ML_KEM_KEY_PAIR_GEN` (`0xCE534380`) reaches the tables by number and by name; the NSS ML-KEM ids infer the ML-KEM family (the encapsulate/decapsulate id also sizes parameter sets from ciphertext lengths, keygen ids stay family-only), legacy Kyber keygen infers ML-KEM under its own note, and the NSS ECDHE keygen id infers EC. Unknown-key rows keep by-number terminal counts per observed mechanism id (`mechanisms`, sorted, at most 8 per row, further ids refused into the `unknown_mechanism_rows_refused` gap), with `-v` per-row lines; mechanism-less terminals keep no entry and row counters stay exact. Version 8 is taken by the separate provider-information section; versions 1–7 stay frozen.",
        ],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:94-94 [bullet]
    KeyopsUnitRow {
        id: "cl-added#u07",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Added",
        end: Some("### Changed"),
        shape_is_table: false,
        index: 7,
        parts: &["- The tested kernel matrix moves from Linux 7.4-rc2 to 7.4-rc3."],
        evidence: "0.7.2 Added contract claims",
    },
    // CHANGELOG.md:96-96 [head]
    KeyopsUnitRow {
        id: "cl-changed#u00",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 0,
        parts: &["### Changed"],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:98-121 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u01",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "- **Inventory JSON contract (JSON-consumer migration note; consumer action needed):** proven-exited callers now fold out of the snapshot. `callers[]` carries only retained (live) incarnations: a caller whose process provably exited or exec-retired keeps its row until a published presentation has rendered it, then the row leaves `callers[]` and its edges and instances leave `edges[]`, `instances[]` and `semantic_edges[]`, folding into the new per-module `departed_use` aggregate (call counts, mechanism rows in the edge-row shape, and named identities up to the documented bounds). Consumers that enumerate callers, edges or instances must also read `departed_use`: pre-fold snapshots keep exited rows in place, post-fold snapshots do not. New `budgets` counters (`callers.retired` / `retired_with_calls`, `edges.folded` / `folded_entries`, `instances.folded`, `departed_use`) account the fold. The event stream keeps its shape but its edge and instance keys are a superset of the final snapshot (every folded row streamed at least once); the missing keys count into `budgets.edges.folded` and `budgets.instances.folded`. `inventory diff`, the text views and `inventory cbom` (application components, app-to-provider joins and mechanism totals rejoin from `departed_use`, with drops, saturation and overflow as named unknowns) already consume the aggregate. Inventory text names folded departed callers per module: a `departed use:` summary row counts the folded callers, entries and edges (plus any identities or mechanisms past the row bound).",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:122-128 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u02",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- Retired counting coverage is disclosed instead of silently narrowing the capture: when an attached counting slot retires mid-capture (a `run` member exits, a scope detaches), the affected records carry a `coverage_retired` unobserved window and `evidence.coverage_retired_slots` counts the retired slots. Run-tree retire windows attribute to the member that actually retired.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:129-132 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u03",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- Operation counts changed for length-query conventions: `wrap`, `encapsulate` and `wrap_authenticated` no longer count a NULL-buffer length query as a completed operation. Total API calls and successful mechanism-call claims still count both calls.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:133-138 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u04",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- Observed-profile v3 requires four new evidence fields under the same schema id: `pid_descendant_gaps_admitted`, `member_stop_attached`, `member_stop_unattached` and `coverage_retired_slots`. Saved v0.7.1 profiles fail the v0.7.2 schema file; validate 0.7.2 files with the 0.7.2 schema files. 0.7.1 tools misread 0.7.2 inventories: departed callers folded out of `callers[]`/`edges[]` read as removed or added.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:139-144 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u05",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- JSON-consumer note: three `skipped[].reason` values changed names (`process exited mid-flight`, `scan budget exhausted` and `no unique attached loader context`, all formerly `discovery unavailable`), and retired counting coverage adds the `unobserved_windows` reason `coverage_retired`. Consumers that match the old reason string or pin the v0.7.1 reason enum must update.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:145-149 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u06",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- The `pid_descendant_gaps` text now splits short-lived process gaps into admitted/scanned and never-observed counts (`N short-lived process gaps (A admitted/scanned, B never observed)`), backed by the new `pid_descendant_gaps_admitted`, `member_stop_attached` and `member_stop_unattached` evidence keys.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:150-152 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u07",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 7,
        parts: &[
            "- `inspect --system` now reports refused static entries as skipped, while `inspect --pid` still lists them: only the system scope applies the strict bind proof.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:153-159 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u08",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 8,
        parts: &[
            "- The strict function-start proof (export agreement, or an `STT_FUNC` definition or `.eh_frame_hdr` FDE start at the offset) is the only way in for `profile`, `trace` and `inventory` attaching to a process that loaded its provider before the observer started, where no live getter return is ever seen and no manifest corroborates the table. The same named refusal appears for any stripped provider without `.eh_frame_hdr`.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:160-163 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u09",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 9,
        parts: &[
            "- `inventory diff` flags `departed_use` and module-facet changes on every application that shares the module: departed aggregates are module-level facts, so one app's folded caller marks every SoftHSM user as changed.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:164-170 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u10",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 10,
        parts: &[
            "- `inventory cbom` on an input that predates provider info (v0.7.1 or older) counts every qualified established fact under `p11scope:established_source_unrecorded` without naming the cause, and folded caller pairs report only as `p11scope:departed_links_withheld`: a CBOM built from a 0.7.2 inventory links fewer applications to mechanisms than the same CBOM from 0.7.1.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:172-189 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u11",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 11,
        parts: &[
            "- Key-operations watchdog recovery is now scoped where proof allows: a transient audit refusal or an audit no-progress trip on a running lane discards the staged calls of the sessions the watchdog proves stuck, or, when it cannot tell, of every session with calls in the interrupted batch. Those calls are counted under a named `semantic quantum abandoned; lane continues` gap. Sessions outside that batch keep staged proof and continue exact. Other sessions in the same process can share the stuck session's loss when it left an unresolved state-changing call. A seal consumer stalled without tripping is parked past its stall with its counted loss under a new `joint stuck consumer parked` gap instead of stopping the lane. Finish trips, refusals a re-arm cannot dispose (a permanent refusal, another step, a lane that cannot re-sync, an unreadable clock), or a spent continuation bound still stop tracking; the stop gap names the cause. After a counted per-session loss, retained rows stay exact beside the line `per-key tracking lost some calls; exact rows continue`; only a counts-only section reads `per-key tracking stopped`.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:190-192 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u12",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 12,
        parts: &[
            "- A key-operations view whose only evidence is per-key loss now degrades to partial instead of voiding to unavailable: an audit-history gap counts one named `outcome_lost` loss per pending key.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:193-194 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u13",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 13,
        parts: &[
            "- Some calls are slightly slower in rare cases than in v0.7.1; optimization is planned.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:195-197 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u14",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 14,
        parts: &[
            "- Concise coverage text now carries a `discovery retries: …` row when retries were recorded (previously only `-v`, as `dominant retry class`).",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:198-200 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u15",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 15,
        parts: &[
            "- Local glibc builds cap malloc arenas at 2 unless `MALLOC_ARENA_MAX` is set; the static musl release build has no arena support and ignores it.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:201-202 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u16",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 16,
        parts: &[
            "- CBOM now classifies `CKM_*_MAC` mechanisms as `mac`; in v0.7.1 these fell through to the block-cipher family.",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:203-204 [bullet]
    KeyopsUnitRow {
        id: "cl-changed#u17",
        class: "F",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Changed",
        end: Some("### Fixed"),
        shape_is_table: false,
        index: 17,
        parts: &[
            "- `run --pause never` now stops descendants at first map (intended change from v0.7.1).",
        ],
        evidence: "0.7.2 Changed incl fold + watchdog claims",
    },
    // CHANGELOG.md:206-206 [head]
    KeyopsUnitRow {
        id: "cl-fixed#u00",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 0,
        parts: &["### Fixed"],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:208-214 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u01",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "- A capture under a flood of short-lived processes no longer stops counting partway: a scan bracket starved of discovery work drops its decoded modules with the failure named (the v0.7.0 contract) instead of publishing modules whose identity checks cannot succeed and tripping the fail-closed key rejection for the whole capture (the v0.7.1 newcomer-flood regression). Brackets starved on other budgets still publish with the failure named.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:215-222 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u02",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- Atomic report handover now happens at commit, not at creation. The live report temp stays creator-owned `0600` for the whole capture; the handover decided at creation (`fchown` plus an explicit `0600` on the open descriptor) applies just before publication, so the future owner gains the file only with the finished report and can no longer append bytes the commit checks would accept. Event streams keep their at-create handover; all ownership and trust refusals are unchanged.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:223-228 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u03",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- `p11scope-discover` temp files beside the published output now carry fresh randomness per attempt, so a hostile provider sharing the directory cannot squat the temp name and block publishing; the temp entry is re-checked against the written file (device and inode) immediately before the rename, so a swapped entry fails closed with the final name untouched.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:229-233 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u04",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- Return-value breakdowns now count loss per item: a lost update is counted on the affected row, and scope-only losses count as unmatched returns instead of being mistaken for a scope-wide fault. When the return-value table fills, the breakdown is marked incomplete while endpoint totals stay exact.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:234-238 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u05",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- A profile/metrics `-o` failure the recovery dir already saved no longer also rescues the report to stdout; the stdout rescue now fires only as the last resort, after the recovery save failed. The saved-fallback line names the actual owner (`mode 0600, readable only by <user>`; `root-only` only for root-owned files).",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:239-242 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u06",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- `run`, `inventory --cgroup` and `inventory --system` captures no longer drop an attached provider when processes turn over; loss in that turnover case is disclosed with a gap row (verified on 6.6.157, 6.12.111 and 7.4-rc2; 7.3.1 was not re-run).",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:243-248 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u07",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 7,
        parts: &[
            "- Captures that kept per-key rows but lost the live feed (a brief Firefox run, for example) now report `partial` with the named `live_joint_feed_absent` reason and show the retained rows in text beside a one-line coverage note, instead of `unavailable` with no rows. Completions with no mechanism name family `unknown` with the `no mechanism` reason.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:249-251 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u08",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 8,
        parts: &[
            "- High-rate key operations no longer lose records when the tracking tables fill: lookups and allocation stay indexed at any occupancy in the fixed cells. The documented 4096 bound is unchanged.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:252-255 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u09",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 9,
        parts: &[
            "- Run-wide unidentified caller images now fold past a 512-image retention window into per-exe aggregates with a counted overflow, so process churn flattens instead of climbing toward the caller budget. Memory still grows slowly on long busy captures; see KI-16.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:256-257 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u10",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 10,
        parts: &[
            "- Departed tasks are now evicted from enumeration memory every pass, so the enumeration set no longer grows across a long capture.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:258-260 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u11",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 11,
        parts: &[
            "- Repeated copies of the same run gap fold into counted aggregates, so gap volume stays flat on long captures while each folded repeat keeps its gap name and count.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:261-270 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u12",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 12,
        parts: &[
            "- Same-thread nested provider calls now bind the outer creation's outputs (previously reported unbound): a call that starts and ends on one native thread strictly inside another open call on the same session (the known instance is the NSS softoken EC-keygen pairwise self-test) is classified same-thread nested re-entry: the outer creation's outputs still bind, while the inner call's terminal reports on the named `same_thread_nested` unknown row (object-observations section version 9) instead of `unbound`. Cross-thread or otherwise unprovable overlap keeps the conservative shape.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:271-279 [bullet]
    KeyopsUnitRow {
        id: "cl-fixed#u13",
        class: "A",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Fixed",
        end: Some("### Known limitations"),
        shape_is_table: false,
        index: 13,
        parts: &[
            "- Inventory newcomer counts exclude the uncounted setup seed exactly where it is proven: an on-time row whose first recorded entry passed through a plan-proven function-table-hook endpoint, whose caller spawned after the initial attach with the endpoint already live, bases past exactly that one call. Every other first-entry shape keeps base 0 (conservative toward retaining observed counts), and each rebased seed discloses its window through one `demoted count placed` gap recording a count of placements on its module.",
        ],
        evidence: "0.7.2 Fixed incl turnover",
    },
    // CHANGELOG.md:281-281 [head]
    KeyopsUnitRow {
        id: "cl-index#u00",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 0,
        parts: &["### Known limitations"],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:283-283 [para]
    KeyopsUnitRow {
        id: "cl-index#u01",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](docs/known-limitations.md#known-limitations-in-072)):",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:285-285 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u02",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- [KI-01](docs/known-limitations.md#ki-01): calls into the p11-kit proxy may not be counted on some hosts.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:286-286 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u03",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- [KI-02](docs/known-limitations.md#ki-02): a wrapper module loaded at run time can show zero calls.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:287-287 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u04",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- [KI-03](docs/known-limitations.md#ki-03): a call can show as still running after a mid-call detach (test reports name this `KI-v072-proxy-phantom-inflight`).",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:288-288 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u05",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- [KI-04](docs/known-limitations.md#ki-04): Firefox client-certificate calls can be missing or incomplete under `run`.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:289-289 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u06",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- [KI-05](docs/known-limitations.md#ki-05): mechanism rows can be empty or incomplete.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:290-290 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u07",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 7,
        parts: &[
            "- [KI-06](docs/known-limitations.md#ki-06): `inventory --system` can undercount a slow, long-running caller.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:291-291 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u08",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 8,
        parts: &[
            "- [KI-07](docs/known-limitations.md#ki-07): per-caller operation counts need `--key-operations`.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:292-292 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u09",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 9,
        parts: &[
            "- [KI-08](docs/known-limitations.md#ki-08): browsers started during `inventory --system` can be pid-only or missed.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:293-293 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u10",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 10,
        parts: &[
            "- [KI-09](docs/known-limitations.md#ki-09): `sudo` and setuid programs cannot gain privilege inside `run`.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:294-294 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u11",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 11,
        parts: &[
            "- [KI-11](docs/known-limitations.md#ki-11): short-lived Chromium can miss key rows under `--system --key-operations`.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:295-295 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u12",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 12,
        parts: &[
            "- [KI-12](docs/known-limitations.md#ki-12): heavily threaded callers on a small host can lose events.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:296-296 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u13",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 13,
        parts: &[
            "- [KI-13](docs/known-limitations.md#ki-13): slow virtual machines can miss overlapping short-lived children.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:297-297 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u14",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 14,
        parts: &[
            "- [KI-14](docs/known-limitations.md#ki-14): Firefox RSA client-certificate rows can be lost.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:298-298 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u15",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 15,
        parts: &[
            "- [KI-15](docs/known-limitations.md#ki-15): per-key coverage can stay low after an audit void.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:299-299 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u16",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 16,
        parts: &[
            "- [KI-16](docs/known-limitations.md#ki-16): inventory memory still grows slowly with process churn.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:300-300 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u17",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 17,
        parts: &[
            "- [KI-17](docs/known-limitations.md#ki-17): a late-loaded provider can attach late under churn.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:301-301 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u18",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 18,
        parts: &[
            "- [KI-18](docs/known-limitations.md#ki-18): a key row can be lost when a process exits mid-call.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:302-302 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u19",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 19,
        parts: &[
            "- [KI-19](docs/known-limitations.md#ki-19): getter-only manifests can show extra skips.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:303-303 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u20",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 20,
        parts: &[
            "- [KI-20](docs/known-limitations.md#ki-20): a reused internal process slot can inherit old state in long system captures.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:304-304 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u21",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 21,
        parts: &[
            "- [KI-21](docs/known-limitations.md#ki-21): calls completed just before stop can be missing on a very busy host.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:305-305 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u22",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 22,
        parts: &[
            "- [KI-22](docs/known-limitations.md#ki-22): counters miss calls made while a probe is being attached.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:306-306 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u23",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 23,
        parts: &[
            "- [KI-23](docs/known-limitations.md#ki-23): `--provider-info` can drop unreadable facts without naming them.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:307-307 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u24",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 24,
        parts: &[
            "- [KI-24](docs/known-limitations.md#ki-24): default `run -- chromium` can miss the browser's own provider.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:308-308 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u25",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 25,
        parts: &[
            "- [KI-25](docs/known-limitations.md#ki-25): Firefox without a PKCS#11 module can read PARTIAL under `run`.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:309-309 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u26",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 26,
        parts: &[
            "- [KI-26](docs/known-limitations.md#ki-26): a stop can drop the last inventory calls without counting them.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:310-310 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u27",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 27,
        parts: &[
            "- [KI-27](docs/known-limitations.md#ki-27): a folded key operation can lose its provider/application join.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:311-311 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u28",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 28,
        parts: &[
            "- [KI-28](docs/known-limitations.md#ki-28): with the p11-kit proxy, some `run` captures can show zero calls.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:312-312 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u29",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 29,
        parts: &[
            "- [KI-30](docs/known-limitations.md#ki-30): a client exit can turn `profile`/`trace` PARTIAL with exact counts.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:313-313 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u30",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 30,
        parts: &[
            "- [KI-31](docs/known-limitations.md#ki-31): captures under provider-file churn can show zero calls.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:314-314 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u31",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 31,
        parts: &[
            "- [KI-32](docs/known-limitations.md#ki-32): `departed_callers` can read children+1.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:315-315 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u32",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 32,
        parts: &[
            "- [KI-33](docs/known-limitations.md#ki-33): `profile`/`trace` under `--cgroup` can show lossy observation gaps.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:316-316 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u33",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 33,
        parts: &[
            "- [KI-34](docs/known-limitations.md#ki-34): a clean process exit can leave a counted discovery truncation.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:318-318 [para]
    KeyopsUnitRow {
        id: "cl-index#u34",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 34,
        parts: &["Other limits retained from earlier releases include:"],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:320-320 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u35",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 35,
        parts: &["- `run` member stops can still surface one `EINTR`."],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:321-321 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u36",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 36,
        parts: &["- Unproven mid-scan exits still file skips while call counts stay exact."],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:322-323 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u37",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 37,
        parts: &[
            "- A mid-load plan rebuild can still lose first calls in its replace window; disclosing that window is planned for 0.8.0.",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:324-324 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u38",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 38,
        parts: &["- Stub-pool provider manifests still cover one getter-call order."],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:325-325 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u39",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 39,
        parts: &["- Silent stderr diagnostics in three cases remain planned for 0.9."],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:326-327 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u40",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 40,
        parts: &[
            "- Exact per-call rows above 6,250 key operations/s need the independent event reader, now planned for 0.9 (was 0.8.0).",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:328-330 [bullet]
    KeyopsUnitRow {
        id: "cl-index#u41",
        class: "K",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Known limitations",
        end: Some("### Qualification of this release"),
        shape_is_table: false,
        index: 41,
        parts: &[
            "- The live `--key-sizes` sentinel canary covers LP64 only; see the assurance limit in the [known limitations](docs/known-limitations.md#key-sizes-canary-lp64-only).",
        ],
        evidence: "0.7.2 KI index",
    },
    // CHANGELOG.md:332-332 [head]
    KeyopsUnitRow {
        id: "cl-qual#u00",
        class: "P",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Qualification of this release",
        end: Some("## [0.7.1] - 2026-11-17"),
        shape_is_table: false,
        index: 0,
        parts: &["### Qualification of this release"],
        evidence: "0.7.2 qualification placeholder; controller final pass updates at tag",
    },
    // CHANGELOG.md:334-337 [para]
    KeyopsUnitRow {
        id: "cl-qual#u01",
        class: "P",
        file: "CHANGELOG.md",
        after: Some("## [0.7.2] - UNRELEASED"),
        start: "### Qualification of this release",
        end: Some("## [0.7.1] - 2026-11-17"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "The tag identity, hosted CI runs on the tagged commit, toolchain versions, artifact hashes and the container digest are recorded here after the tag is published; the release notes carry the draft [verification record](docs/releases/v0.7.2.md#verification-record).",
        ],
        evidence: "0.7.2 qualification placeholder; controller final pass updates at tag",
    },
    // CHANGELOG.md:359-376 [bullet]
    KeyopsUnitRow {
        id: "cl-071#u00",
        class: "P",
        file: "CHANGELOG.md",
        after: Some("## [0.7.1] - 2026-11-17"),
        start: "- `run` now observes short-lived descendants from their first call.",
        end: Some("- Detailed reports name each module's first complete attach instant:"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "- `run` now observes short-lived descendants from their first call. With the pause chain armed (the default), a run member is briefly stopped the first time it maps an executable file the capture has not seen; the observer proves the file, attaches a provider's probes, and resumes it before that file's code runs, so even a descendant that cold-loads the provider is caught. Each distinct file costs one short stop for its first mapper (a hold that cannot attach within 1 s resumes the member and files the learned first-use gap row); a job-control shell in the run tree can see its child briefly stopped. Later mappers of a learned provider file attach by file identity. Measured: ten sequential SoftHSM workers observe 60 of 60 calls in 5 of 5 runs (0 before), and the pkcs11-check smoke suite under plain `run` reaches call recall 1.0 (0.81 before). With `--pause never` (or when the kernel refuses the stop object) the first mapper's own early calls can still be missed and stay a named gap. If the observer dies, a small watchdog outside the run cgroup resumes stopped members (see known limitations).",
        ],
        evidence: "released 0.7.1 run bullet, byte-identical to tag",
    },
    // docs/releases/v0.7.2.md:5-5 [head]
    KeyopsUnitRow {
        id: "notes-lede#u00",
        class: "F",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "## [0.7.2] - UNRELEASED",
        end: Some("What's new:"),
        shape_is_table: false,
        index: 0,
        parts: &["## [0.7.2] - UNRELEASED"],
        evidence: "release-notes lede",
    },
    // docs/releases/v0.7.2.md:7-11 [para]
    KeyopsUnitRow {
        id: "notes-lede#u01",
        class: "F",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "## [0.7.2] - UNRELEASED",
        end: Some("What's new:"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "v0.7.2 names more of the keys behind observed calls: per-key rows carry inferred families, opt-in size evidence and creation-template metadata, including post-quantum use. Exited callers fold into per-module `departed_use` aggregates, reports survive more output failures, and several key-operation loss paths are named more precisely.",
        ],
        evidence: "release-notes lede",
    },
    // docs/releases/v0.7.2.md:13-13 [para]
    KeyopsUnitRow {
        id: "notes-new#u00",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 0,
        parts: &["What's new:"],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:15-15 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u01",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 1,
        parts: &["- Inferred key families on `--key-operations` rows, from operation mechanisms."],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:16-16 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u02",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- Experimental opt-in key sizes through `--key-sizes` (requires `--key-operations`; off by default). Sizes from operation lengths stay unknown without the flag.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:17-17 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u03",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- Creation-template metadata for new keys, including HKDF and Edwards/Montgomery key kinds where the evidence is available.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:18-18 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u04",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- Standard ML-KEM and ML-DSA mechanisms infer their family; ML-KEM parameter sets can be inferred from ciphertext lengths when `--key-sizes` is enabled.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:19-19 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u05",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- Listed vendor mechanism ids from NSS, CloudHSM, YubiHSM and Luna publish by number and, where known, by name; Firefox post-quantum key exchange can appear as ML-KEM use.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:20-20 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u06",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- `--provider-info` opt-in: provider, token and mechanism facts on inventory runs that use native capture.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:21-21 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u07",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 7,
        parts: &[
            "- Captures that kept per-key rows but lost the live feed report `partial` with the retained rows instead of `unavailable`.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:22-22 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u08",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 8,
        parts: &[
            "- Unknown-key rows keep by-number mechanism counts, with excess ids counted in a named gap.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:23-23 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u09",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 9,
        parts: &[
            "- Proven-exited callers fold into per-module `departed_use` aggregates. JSON consumers must read `departed_use` as well as the live rows.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:24-24 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u10",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 10,
        parts: &[
            "- Retired counting coverage is disclosed through `coverage_retired` windows and `coverage_retired_slots`; run-tree retirements attribute to the member that retired.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:25-25 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u11",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 11,
        parts: &[
            "- Repeated copies of the same run gap fold into counted aggregates, so long captures keep bounded gap volume while each folded repeat keeps its gap name and count.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:26-26 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u12",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 12,
        parts: &[
            "- `-o` reports survive destination I/O failures: the finished bytes are saved in the per-user recovery directory when the requested output cannot be committed.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:27-27 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u13",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 13,
        parts: &[
            "- Return-value breakdowns count loss per item; when the return-value table fills, the breakdown is marked incomplete while endpoint totals stay exact.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:28-28 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u14",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 14,
        parts: &[
            "- A capture under a flood of short-lived processes no longer stops counting partway.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:29-29 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u15",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 15,
        parts: &[
            "- A `run` capture with many short-lived children no longer misses seconds of calls without a gap row (verified on 6.6, 6.12 and 7.4-rc2; 7.3.1 was not re-run).",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:30-30 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u16",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 16,
        parts: &[
            "- Same-thread nested provider calls can bind their outer outputs; the inner terminal is counted separately as `same_thread_nested`.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:31-31 [bullet]
    KeyopsUnitRow {
        id: "notes-new#u17",
        class: "A",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "What's new:",
        end: Some(
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ),
        shape_is_table: false,
        index: 17,
        parts: &[
            "- Key-operations recovery is more precise: scoped interruptions count the calls they discard, per-key loss can degrade the section to partial instead of removing it, and an audit-history loss records one `outcome_lost` loss per pending key.",
        ],
        evidence: "What's-new claim bullets",
    },
    // docs/releases/v0.7.2.md:33-33 [para]
    KeyopsUnitRow {
        id: "notes-index#u00",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:35-35 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u01",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "- [KI-01](../known-limitations.md#ki-01): calls into the p11-kit proxy may not be counted on some hosts.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:36-36 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u02",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- [KI-02](../known-limitations.md#ki-02): a wrapper module loaded at run time can show zero calls.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:37-37 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u03",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- [KI-03](../known-limitations.md#ki-03): a call can show as still running after a mid-call detach (test reports name this `KI-v072-proxy-phantom-inflight`).",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:38-38 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u04",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- [KI-04](../known-limitations.md#ki-04): Firefox client-certificate calls can be missing or incomplete under `run`.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:39-39 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u05",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- [KI-05](../known-limitations.md#ki-05): mechanism rows can be empty or incomplete.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:40-40 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u06",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- [KI-06](../known-limitations.md#ki-06): `inventory --system` can undercount a slow, long-running caller.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:41-41 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u07",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 7,
        parts: &[
            "- [KI-07](../known-limitations.md#ki-07): per-caller operation counts need `--key-operations`.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:42-42 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u08",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 8,
        parts: &[
            "- [KI-08](../known-limitations.md#ki-08): browsers started during `inventory --system` can be pid-only or missed.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:43-43 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u09",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 9,
        parts: &[
            "- [KI-09](../known-limitations.md#ki-09): `sudo` and setuid programs cannot gain privilege inside `run`.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:44-44 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u10",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 10,
        parts: &[
            "- [KI-11](../known-limitations.md#ki-11): short-lived Chromium can miss key rows under `--system --key-operations`.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:45-45 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u11",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 11,
        parts: &[
            "- [KI-12](../known-limitations.md#ki-12): heavily threaded callers on a small host can lose events.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:46-46 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u12",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 12,
        parts: &[
            "- [KI-13](../known-limitations.md#ki-13): slow virtual machines can miss overlapping short-lived children.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:47-47 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u13",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 13,
        parts: &[
            "- [KI-14](../known-limitations.md#ki-14): Firefox RSA client-certificate rows can be lost.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:48-48 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u14",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 14,
        parts: &[
            "- [KI-15](../known-limitations.md#ki-15): per-key coverage can stay low after an audit void.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:49-49 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u15",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 15,
        parts: &[
            "- [KI-16](../known-limitations.md#ki-16): inventory memory still grows slowly with process churn.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:50-50 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u16",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 16,
        parts: &[
            "- [KI-17](../known-limitations.md#ki-17): a late-loaded provider can attach late under churn.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:51-51 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u17",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 17,
        parts: &[
            "- [KI-18](../known-limitations.md#ki-18): a key row can be lost when a process exits mid-call.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:52-52 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u18",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 18,
        parts: &[
            "- [KI-19](../known-limitations.md#ki-19): getter-only manifests can show extra skips.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:53-53 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u19",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 19,
        parts: &[
            "- [KI-20](../known-limitations.md#ki-20): a reused internal process slot can inherit old state in long system captures.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:54-54 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u20",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 20,
        parts: &[
            "- [KI-21](../known-limitations.md#ki-21): calls completed just before stop can be missing on a very busy host.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:55-55 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u21",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 21,
        parts: &[
            "- [KI-22](../known-limitations.md#ki-22): counters miss calls made while a probe is being attached.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:56-56 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u22",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 22,
        parts: &[
            "- [KI-23](../known-limitations.md#ki-23): `--provider-info` can drop unreadable facts without naming them.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:57-57 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u23",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 23,
        parts: &[
            "- [KI-24](../known-limitations.md#ki-24): default `run -- chromium` can miss the browser's own provider.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:58-58 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u24",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 24,
        parts: &[
            "- [KI-25](../known-limitations.md#ki-25): Firefox without a PKCS#11 module can read PARTIAL under `run`.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:59-59 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u25",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 25,
        parts: &[
            "- [KI-26](../known-limitations.md#ki-26): a stop can drop the last inventory calls without counting them.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:60-60 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u26",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 26,
        parts: &[
            "- [KI-27](../known-limitations.md#ki-27): a folded key operation can lose its provider/application join.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:61-61 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u27",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 27,
        parts: &[
            "- [KI-28](../known-limitations.md#ki-28): with the p11-kit proxy, some `run` captures can show zero calls.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:62-62 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u28",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 28,
        parts: &[
            "- [KI-30](../known-limitations.md#ki-30): a client exit can turn `profile`/`trace` PARTIAL with exact counts.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:63-63 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u29",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 29,
        parts: &[
            "- [KI-31](../known-limitations.md#ki-31): captures under provider-file churn can show zero calls.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:64-64 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u30",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 30,
        parts: &[
            "- [KI-32](../known-limitations.md#ki-32): `departed_callers` can read children+1.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:65-65 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u31",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 31,
        parts: &[
            "- [KI-33](../known-limitations.md#ki-33): `profile`/`trace` under `--cgroup` can show lossy observation gaps.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:66-66 [bullet]
    KeyopsUnitRow {
        id: "notes-index#u32",
        class: "K",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Known issues in 0.7.2 (details in [Known limitations in 0.7.2](../known-limitations.md#known-limitations-in-072)):",
        end: Some("Upgrade notes:"),
        shape_is_table: false,
        index: 32,
        parts: &[
            "- [KI-34](../known-limitations.md#ki-34): a clean process exit can leave a counted discovery truncation.",
        ],
        evidence: "release-notes KI index",
    },
    // docs/releases/v0.7.2.md:69-69 [para]
    KeyopsUnitRow {
        id: "notes-upgrade#u00",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 0,
        parts: &["Upgrade notes:"],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:71-71 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u01",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "- The install steps and commands are unchanged, but the JSON report contract changed; consumers must not treat this as a drop-in JSON-compatible update.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:72-72 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u02",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- `--key-sizes` needs `--key-operations`; without `--key-sizes`, sizes from operation lengths stay unknown and no length word is acquired. Family inference does not require `--key-sizes`.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:73-73 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u03",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- JSON consumers (consumer action needed): exited callers leave `callers[]`, `edges[]` and `instances[]` for `departed_use` once rendered; the event-stream keys are a superset of the snapshot. New `budgets` counters account the fold.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:74-74 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u04",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- Object observations add section versions for creation metadata, inferred families/sizes and vendor post-quantum ids. Older versions keep their meanings; consumers dispatch on the exact version.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:75-75 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u05",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- Operation counts: `wrap`, `encapsulate` and `wrap_authenticated` no longer count a NULL-buffer length query as a completed operation. Total API calls and successful mechanism-call claims still count both calls.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:76-76 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u06",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- Object-observations sections v1-v5 gained the `live_joint_feed_absent` status reason, so strict validators written for v0.7.1 can reject v0.7.2 output.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:77-77 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u07",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 7,
        parts: &[
            "- Observed-profile v3 requires four new evidence fields under the same schema id: `pid_descendant_gaps_admitted`, `member_stop_attached`, `member_stop_unattached` and `coverage_retired_slots`. Saved v0.7.1 profiles fail the v0.7.2 schema file; use the 0.7.2 schema files.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:78-78 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u08",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 8,
        parts: &[
            "- Mixed versions: 0.7.1 tools misread 0.7.2 inventories (departed callers folded read as removed or added), and a CBOM built from a 0.7.2 inventory links fewer applications to mechanisms than the same CBOM from 0.7.1 (folded pairs report only as `p11scope:departed_links_withheld`).",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:79-79 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u09",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 9,
        parts: &[
            "- New text rows include `departed use:` summaries, provider lines with `--provider-info`, and `coverage_retired` windows.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:80-80 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u10",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 10,
        parts: &[
            "- JSON consumers: three `skipped[].reason` values changed names (`process exited mid-flight`, `scan budget exhausted` and `no unique attached loader context`, all formerly `discovery unavailable`), and retired counting coverage adds the `unobserved_windows` reason `coverage_retired`. Consumers that match the old reason string or pin the v0.7.1 reason enum must update.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:81-81 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u11",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 11,
        parts: &[
            "- Most `--key-operations` output is now section version 7: family inference alone makes rows v7 content, so ordinary runs emit v7 instead of v1–v5. Consumers that reject unknown section versions must accept v7.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:82-82 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u12",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 12,
        parts: &[
            "- Some calls are slightly slower in rare cases than in v0.7.1; optimization is planned.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:83-83 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u13",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 13,
        parts: &[
            "- Descendants in the run tree can be stopped briefly at a first unseen executable mapping even under `--pause never`: one brief `SIGSTOP` per new file, which a job-control shell can see as `CLD_STOPPED`, and one `EINTR` to another blocked thread of the member is possible after the resume.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:84-84 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u14",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 14,
        parts: &[
            "- Member stop holds on a provider whose identity is rejected resume after about 0.5 s — staging to rejection plus one resolve tick — not instantly.",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/releases/v0.7.2.md:85-85 [bullet]
    KeyopsUnitRow {
        id: "notes-upgrade#u15",
        class: "S",
        file: "docs/releases/v0.7.2.md",
        after: None,
        start: "Upgrade notes:",
        end: Some("Install:"),
        shape_is_table: false,
        index: 15,
        parts: &[
            "- Under constant provider-file churn, this release attaches to a changing provider more often than v0.7.1 (31 of 60 runs vs 16 of 60), but the target's stop pauses are longer (median about 0.6–0.9 s vs 0.3–0.4 s; longest 1.9 s vs 1.7 s).",
        ],
        evidence: "upgrade notes; false notes removed",
    },
    // docs/known-limitations.md:3-3 [head]
    KeyopsUnitRow {
        id: "kl-header#u00",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "# Known limitations (v0.7.2)",
        end: Some("New to p11scope? Start here:"),
        shape_is_table: false,
        index: 0,
        parts: &["# Known limitations (v0.7.2)"],
        evidence: "KL lede",
    },
    // docs/known-limitations.md:5-8 [para]
    KeyopsUnitRow {
        id: "kl-header#u01",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "# Known limitations (v0.7.2)",
        end: Some("New to p11scope? Start here:"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "v0.7.2 names more of the keys behind observed calls, folds exited callers into per-module `departed_use` aggregates, and discloses key-operation loss more precisely. The list below is current for this release; the entries under Prior releases retain their historical context.",
        ],
        evidence: "KL lede",
    },
    // docs/known-limitations.md:33-33 [head]
    KeyopsUnitRow {
        id: "kl-kiblock#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "## Known limitations in 0.7.2",
        end: Some("The following limits are current for v0.7.2. Each entry says what you"),
        shape_is_table: false,
        index: 0,
        parts: &["## Known limitations in 0.7.2"],
        evidence: "KI registry block",
    },
    // docs/known-limitations.md:35-37 [para]
    KeyopsUnitRow {
        id: "kl-kiblock#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "## Known limitations in 0.7.2",
        end: Some("The following limits are current for v0.7.2. Each entry says what you"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "<!-- p11scope-known-issues-v1 {\"schema\":\"p11scope/known-issues/v1\",\"issues\":[{\"id\":\"KI-01\",\"test\":false},{\"id\":\"KI-02\",\"test\":false},{\"id\":\"KI-03\",\"test\":false},{\"id\":\"KI-04\",\"test\":false},{\"id\":\"KI-05\",\"test\":false},{\"id\":\"KI-06\",\"test\":false},{\"id\":\"KI-07\",\"test\":false},{\"id\":\"KI-08\",\"test\":false},{\"id\":\"KI-09\",\"test\":false},{\"id\":\"KI-11\",\"test\":false},{\"id\":\"KI-12\",\"test\":false},{\"id\":\"KI-13\",\"test\":false},{\"id\":\"KI-14\",\"test\":false},{\"id\":\"KI-15\",\"test\":false},{\"id\":\"KI-16\",\"test\":false},{\"id\":\"KI-17\",\"test\":false},{\"id\":\"KI-18\",\"test\":false},{\"id\":\"KI-19\",\"test\":false},{\"id\":\"KI-20\",\"test\":false},{\"id\":\"KI-21\",\"test\":false},{\"id\":\"KI-22\",\"test\":false},{\"id\":\"KI-23\",\"test\":false},{\"id\":\"KI-24\",\"test\":false},{\"id\":\"KI-25\",\"test\":false},{\"id\":\"KI-26\",\"test\":false},{\"id\":\"KI-27\",\"test\":false},{\"id\":\"KI-28\",\"test\":false},{\"id\":\"KI-30\",\"test\":false},{\"id\":\"KI-31\",\"test\":false},{\"id\":\"KI-32\",\"test\":false},{\"id\":\"KI-33\",\"test\":false},{\"id\":\"KI-34\",\"test\":false}]} -->",
        ],
        evidence: "KI registry block",
    },
    // docs/known-limitations.md:71-71 [anchor]
    KeyopsUnitRow {
        id: "kl-ki03#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-03\"></a>",
        end: Some("<a id=\"ki-04\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-03\"></a>"],
        evidence: "KI-03 phantom-in-flight",
    },
    // docs/known-limitations.md:72-72 [anchor]
    KeyopsUnitRow {
        id: "kl-ki03#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-03\"></a>",
        end: Some("<a id=\"ki-04\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["<a id=\"ki-v072-proxy-phantom-inflight\"></a>"],
        evidence: "KI-03 phantom-in-flight",
    },
    // docs/known-limitations.md:73-73 [head]
    KeyopsUnitRow {
        id: "kl-ki03#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-03\"></a>",
        end: Some("<a id=\"ki-04\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &["### KI-03: A call can show as still running after a mid-call detach"],
        evidence: "KI-03 phantom-in-flight",
    },
    // docs/known-limitations.md:75-79 [para]
    KeyopsUnitRow {
        id: "kl-ki03#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-03\"></a>",
        end: Some("<a id=\"ki-04\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "Test reports name this shape `KI-v072-proxy-phantom-inflight`. `in_flight_at_end` may read 1, and counted rows may show `in_flight`, although every call returned. This can happen when p11scope detaches a module during that call; no gap is filed. It has been seen with OpenSC without a reader and with the p11-kit proxy.",
        ],
        evidence: "KI-03 phantom-in-flight",
    },
    // docs/known-limitations.md:81-81 [para]
    KeyopsUnitRow {
        id: "kl-ki03#u04",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-03\"></a>",
        end: Some("<a id=\"ki-04\"></a>"),
        shape_is_table: false,
        index: 4,
        parts: &["Since: v0.7.1 behaves the same. Planned fix: a later release."],
        evidence: "KI-03 phantom-in-flight",
    },
    // docs/known-limitations.md:168-168 [anchor]
    KeyopsUnitRow {
        id: "kl-ki13#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-13\"></a>",
        end: Some("<a id=\"ki-14\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-13\"></a>"],
        evidence: "KI-13 slow-VM admission",
    },
    // docs/known-limitations.md:169-169 [head]
    KeyopsUnitRow {
        id: "kl-ki13#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-13\"></a>",
        end: Some("<a id=\"ki-14\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-13: Slow virtual machines can miss many overlapping short-lived children"],
        evidence: "KI-13 slow-VM admission",
    },
    // docs/known-limitations.md:171-180 [para]
    KeyopsUnitRow {
        id: "kl-ki13#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-13\"></a>",
        end: Some("<a id=\"ki-14\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "On slow virtual machines, admission can fail to keep up when `run` starts many overlapping short-lived children. Children not admitted in time are not counted; the report names the gap. A miss the report ties to a counter-slot replace — a second slot row for the endpoint, or a failed replacement — inside the calls before the last re-attach has that replace as its cause; timing the window exactly is follow-up work (see the [mid-load plan rebuild](#a-mid-load-plan-rebuild-can-lose-first-calls-in-its-replace-window) entry below). The never-pause short-lived cells passed strictly once descendants kept their first-map stop under `--pause never`. Reduce the overlap.",
        ],
        evidence: "KI-13 slow-VM admission",
    },
    // docs/known-limitations.md:182-183 [para]
    KeyopsUnitRow {
        id: "kl-ki13#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-13\"></a>",
        end: Some("<a id=\"ki-14\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "Since: measured in a new test shape; v0.7.1 was not tested in that shape. Planned fix: 0.8.0.",
        ],
        evidence: "KI-13 slow-VM admission",
    },
    // docs/known-limitations.md:203-203 [anchor]
    KeyopsUnitRow {
        id: "kl-ki16#u00",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-16\"></a>",
        end: Some("<a id=\"ki-17\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-16\"></a>"],
        evidence: "KI-16 memory growth",
    },
    // docs/known-limitations.md:204-204 [head]
    KeyopsUnitRow {
        id: "kl-ki16#u01",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-16\"></a>",
        end: Some("<a id=\"ki-17\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-16: Inventory memory still grows slowly"],
        evidence: "KI-16 memory growth",
    },
    // docs/known-limitations.md:206-209 [para]
    KeyopsUnitRow {
        id: "kl-ki16#u02",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-16\"></a>",
        end: Some("<a id=\"ki-17\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "Observer memory still grows slowly with process churn, even though exited callers fold into per-module `departed_use` aggregates. The growth rate depends on the host and workload. For long busy captures, bound the duration or narrow the scope.",
        ],
        evidence: "KI-16 memory growth",
    },
    // docs/known-limitations.md:211-211 [para]
    KeyopsUnitRow {
        id: "kl-ki16#u03",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-16\"></a>",
        end: Some("<a id=\"ki-17\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &["Since: v0.7.1 behaves the same. Planned fix: 0.8.0."],
        evidence: "KI-16 memory growth",
    },
    // docs/known-limitations.md:323-323 [anchor]
    KeyopsUnitRow {
        id: "kl-m1#u00",
        class: "P",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"key-sizes-canary-lp64-only\"></a>",
        end: Some("<a id=\"ki-28\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"key-sizes-canary-lp64-only\"></a>"],
        evidence: "LP64 canary assurance limit",
    },
    // docs/known-limitations.md:324-326 [para]
    KeyopsUnitRow {
        id: "kl-m1#u01",
        class: "P",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"key-sizes-canary-lp64-only\"></a>",
        end: Some("<a id=\"ki-28\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "Assurance limit: the live `--key-sizes` sentinel canary covers LP64 only; ia32 is covered by host twins only. Treat that as a qualification limit, not as evidence of an ia32 live-canary pass.",
        ],
        evidence: "LP64 canary assurance limit",
    },
    // docs/known-limitations.md:301-301 [anchor]
    KeyopsUnitRow {
        id: "kl-ki26#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-26\"></a>",
        end: Some("<a id=\"ki-27\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-26\"></a>"],
        evidence: "KI-26 stop drops",
    },
    // docs/known-limitations.md:302-302 [head]
    KeyopsUnitRow {
        id: "kl-ki26#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-26\"></a>",
        end: Some("<a id=\"ki-27\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-26: A stop can drop the last inventory calls without counting them"],
        evidence: "KI-26 stop drops",
    },
    // docs/known-limitations.md:304-308 [para]
    KeyopsUnitRow {
        id: "kl-ki26#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-26\"></a>",
        end: Some("<a id=\"ki-27\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "Pressing Ctrl-C twice, or a stop that takes longer than about 13 s, can drop the last calls of an inventory capture. With `--key-operations`, a call still in flight when the capture stops can also abandon the Finish. The report names the stop or the abandon but does not count the dropped calls.",
        ],
        evidence: "KI-26 stop drops",
    },
    // docs/known-limitations.md:310-310 [para]
    KeyopsUnitRow {
        id: "kl-ki26#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-26\"></a>",
        end: Some("<a id=\"ki-27\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &["Since: v0.7.1 behaves the same. Planned fix: 0.8.0."],
        evidence: "KI-26 stop drops",
    },
    // docs/known-limitations.md:328-328 [anchor]
    KeyopsUnitRow {
        id: "kl-ki28#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-28\"></a>",
        end: Some("<a id=\"ki-30\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-28\"></a>"],
        evidence: "KI-28 owner zero-call wording",
    },
    // docs/known-limitations.md:329-329 [head]
    KeyopsUnitRow {
        id: "kl-ki28#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-28\"></a>",
        end: Some("<a id=\"ki-30\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-28: With the p11-kit proxy, some `run` captures can show zero calls"],
        evidence: "KI-28 owner zero-call wording",
    },
    // docs/known-limitations.md:331-332 [para]
    KeyopsUnitRow {
        id: "kl-ki28#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-28\"></a>",
        end: Some("<a id=\"ki-30\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "With the p11-kit proxy, some `run` captures can show zero calls. v0.7.1 behaves the same. A fix is planned after the 0.7.3 restructuring.",
        ],
        evidence: "KI-28 owner zero-call wording",
    },
    // docs/known-limitations.md:334-334 [para]
    KeyopsUnitRow {
        id: "kl-ki28#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-28\"></a>",
        end: Some("<a id=\"ki-30\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &["Since: v0.7.1 behaves the same. Planned fix: after the 0.7.3 restructuring."],
        evidence: "KI-28 owner zero-call wording",
    },
    // docs/known-limitations.md:336-336 [anchor]
    KeyopsUnitRow {
        id: "kl-ki30#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-30\"></a>",
        end: Some("<a id=\"ki-31\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-30\"></a>"],
        evidence: "KI-30 retire window",
    },
    // docs/known-limitations.md:337-337 [head]
    KeyopsUnitRow {
        id: "kl-ki30#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-30\"></a>",
        end: Some("<a id=\"ki-31\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-30: A client exit can turn `profile`/`trace` PARTIAL with exact counts"],
        evidence: "KI-30 retire window",
    },
    // docs/known-limitations.md:339-343 [para]
    KeyopsUnitRow {
        id: "kl-ki30#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-30\"></a>",
        end: Some("<a id=\"ki-31\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "On `profile --system` and `trace --system` (and `--cgroup`, and `--mode metrics`), a client that runs and exits can turn the report PARTIAL with `",
            Q_RETIRE_REASON,
            "`, although no call was possible after the exit and the counts are exact. v0.7.1 reported COMPLETE.",
        ],
        evidence: "KI-30 retire window",
    },
    // docs/known-limitations.md:345-345 [para]
    KeyopsUnitRow {
        id: "kl-ki30#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-30\"></a>",
        end: Some("<a id=\"ki-31\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &["Since: new in v0.7.2. Planned fix: 0.8.0."],
        evidence: "KI-30 retire window",
    },
    // docs/known-limitations.md:347-347 [anchor]
    KeyopsUnitRow {
        id: "kl-ki31#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-31\"></a>",
        end: Some("<a id=\"ki-32\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-31\"></a>"],
        evidence: "KI-31 churn-attach zero calls",
    },
    // docs/known-limitations.md:348-348 [head]
    KeyopsUnitRow {
        id: "kl-ki31#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-31\"></a>",
        end: Some("<a id=\"ki-32\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-31: Captures under provider-file churn can show zero calls"],
        evidence: "KI-31 churn-attach zero calls",
    },
    // docs/known-limitations.md:350-354 [para]
    KeyopsUnitRow {
        id: "kl-ki31#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-31\"></a>",
        end: Some("<a id=\"ki-32\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "A `run` capture can show zero calls when its provider file is replaced or touched while the observer attaches: the file-changed retry stages an identity the next scan has already moved past, so the file is rejected as changed and the provider never attaches. v0.7.1 attached in 2 of 6 runs in the same shape.",
        ],
        evidence: "KI-31 churn-attach zero calls",
    },
    // docs/known-limitations.md:356-357 [para]
    KeyopsUnitRow {
        id: "kl-ki31#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-31\"></a>",
        end: Some("<a id=\"ki-32\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "Since: new in v0.7.2 (v0.7.1 attached in 2 of 6 runs in the same shape). Planned fix: 0.8.0.",
        ],
        evidence: "KI-31 churn-attach zero calls",
    },
    // docs/known-limitations.md:359-359 [anchor]
    KeyopsUnitRow {
        id: "kl-ki32#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-32\"></a>",
        end: Some("<a id=\"ki-33\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-32\"></a>"],
        evidence: "KI-32 caller overcount",
    },
    // docs/known-limitations.md:360-360 [head]
    KeyopsUnitRow {
        id: "kl-ki32#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-32\"></a>",
        end: Some("<a id=\"ki-33\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-32: `departed_callers` can read children+1"],
        evidence: "KI-32 caller overcount",
    },
    // docs/known-limitations.md:362-368 [para]
    KeyopsUnitRow {
        id: "kl-ki32#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-32\"></a>",
        end: Some("<a id=\"ki-33\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "On `inventory --system` over a stream of short-lived children, `departed_callers` can read one over the true child count (up to three over in past runs), while the call entries stay exact. Cause: a child that execs while the observer collects its evidence is retired and re-minted for the same program image, so one child folds as two caller identities. The split usually shows beside the gap `exec successor minted without a held predecessor`.",
        ],
        evidence: "KI-32 caller overcount",
    },
    // docs/known-limitations.md:370-370 [para]
    KeyopsUnitRow {
        id: "kl-ki32#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-32\"></a>",
        end: Some("<a id=\"ki-33\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &["Since: seen since 11-18. Planned fix: 0.8.0."],
        evidence: "KI-32 caller overcount",
    },
    // docs/known-limitations.md:372-372 [anchor]
    KeyopsUnitRow {
        id: "kl-ki33#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-33\"></a>",
        end: Some("<a id=\"ki-34\"></a>"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-33\"></a>"],
        evidence: "KI-33 cgroup observation gaps",
    },
    // docs/known-limitations.md:373-373 [head]
    KeyopsUnitRow {
        id: "kl-ki33#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-33\"></a>",
        end: Some("<a id=\"ki-34\"></a>"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-33: `profile`/`trace` under `--cgroup` can show lossy observation gaps"],
        evidence: "KI-33 cgroup observation gaps",
    },
    // docs/known-limitations.md:375-378 [para]
    KeyopsUnitRow {
        id: "kl-ki33#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-33\"></a>",
        end: Some("<a id=\"ki-34\"></a>"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "On `profile --cgroup`, fork children can be observed with gaps, so their calls are missed; on `trace --cgroup`, observation can read lossy or unknown. The gap class is named but the missed calls are not counted.",
        ],
        evidence: "KI-33 cgroup observation gaps",
    },
    // docs/known-limitations.md:380-380 [para]
    KeyopsUnitRow {
        id: "kl-ki33#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-33\"></a>",
        end: Some("<a id=\"ki-34\"></a>"),
        shape_is_table: false,
        index: 3,
        parts: &["Since: reported against the 0.7.2 candidate. Planned fix: 0.8.0."],
        evidence: "KI-33 cgroup observation gaps",
    },
    // docs/known-limitations.md:382-382 [anchor]
    KeyopsUnitRow {
        id: "kl-ki34#u00",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-34\"></a>",
        end: Some("## Known limitations in 0.7.0"),
        shape_is_table: false,
        index: 0,
        parts: &["<a id=\"ki-34\"></a>"],
        evidence: "KI-34 exit settlement truncation",
    },
    // docs/known-limitations.md:383-383 [head]
    KeyopsUnitRow {
        id: "kl-ki34#u01",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-34\"></a>",
        end: Some("## Known limitations in 0.7.0"),
        shape_is_table: false,
        index: 1,
        parts: &["### KI-34: A clean process exit can leave a counted discovery truncation"],
        evidence: "KI-34 exit settlement truncation",
    },
    // docs/known-limitations.md:385-387 [para]
    KeyopsUnitRow {
        id: "kl-ki34#u02",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-34\"></a>",
        end: Some("## Known limitations in 0.7.0"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "After a process exits, a benign provider-free exit looks the same as a sparse-provider exit with the same metadata, so the report always carries a counted truncation for the exit instead of settling it clean.",
        ],
        evidence: "KI-34 exit settlement truncation",
    },
    // docs/known-limitations.md:389-389 [para]
    KeyopsUnitRow {
        id: "kl-ki34#u03",
        class: "K",
        file: "docs/known-limitations.md",
        after: None,
        start: "<a id=\"ki-34\"></a>",
        end: Some("## Known limitations in 0.7.0"),
        shape_is_table: false,
        index: 3,
        parts: &["Since: reported against the 0.7.2 candidate. Planned fix: 0.8.0."],
        evidence: "KI-34 exit settlement truncation",
    },
    // docs/known-limitations.md:1326-1326 [head]
    KeyopsUnitRow {
        id: "kl-fixed#u00",
        class: "A",
        file: "docs/known-limitations.md",
        after: None,
        start: "### `run` with many short-lived children (fixed in 0.7.2)",
        end: Some("### Stub-pool provider manifests cover one getter-call order"),
        shape_is_table: false,
        index: 0,
        parts: &["### `run` with many short-lived children (fixed in 0.7.2)"],
        evidence: "fixed-in-0.7.2 turnover entry",
    },
    // docs/known-limitations.md:1328-1337 [para]
    KeyopsUnitRow {
        id: "kl-fixed#u01",
        class: "A",
        file: "docs/known-limitations.md",
        after: None,
        start: "### `run` with many short-lived children (fixed in 0.7.2)",
        end: Some("### Stub-pool provider manifests cover one getter-call order"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "Fixed in 0.7.2: `run`, `inventory --cgroup` and `inventory --system` captures no longer drop attached providers when processes turn over; loss in that turnover case is disclosed with a gap row. Other loss shapes keep their own entries: a mid-load plan rebuild still loses first calls in its replace window without disclosure (see above), and KI-21, KI-22 and KI-26 name further uncounted shapes. The fixed shape was verified repeatedly on Linux 6.6, 6.12 and 7.4-rc2; 7.3.1 was not re-run. Before 0.7.2, on several kernels, a `p11scope run` capture with many short-lived child processes could rarely miss a few seconds of calls without recording a gap row for the interval.",
        ],
        evidence: "fixed-in-0.7.2 turnover entry",
    },
    // docs/known-limitations.md:587-601 [para]
    KeyopsUnitRow {
        id: "kl-memory#u00",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "`trace` rose to about 1.13 GB once more at the end, while it wrote",
        end: Some("### Short-lived processes never scanned"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "`trace` rose to about 1.13 GB once more at the end, while it wrote its output. Twenty-minute captures on a 3-vCPU VM reached 650 to 720 MB. Whether and how fast it grew depended on the host and on the callers' binaries: on the same 5-vCPU VM, callers built as non-PIE executables kept the observer at 110 to 330 MB. v0.6.0 behaves the pre-fix way. Plan for about 400 MB of observer memory for a quarter-hour system-wide capture on a busy host; `--pid`, cgroup and `run` captures of a quiet scope stay far below that. Since 0.7.2 the inventory observer bounds the caller rows it retains on long captures: exited callers fold into per-module `departed_use` aggregates instead of holding their rows open. This stops caller churn itself from filling the caller budget, but it does not make observer memory constant. Memory still grows slowly on long, busy system-wide captures; the rate depends on the host and workload. Bound the duration or narrow the scope for those captures. A tighter bound is planned for 0.8.0.",
        ],
        evidence: "0.7.0 memory paragraph",
    },
    // docs/known-limitations.md:2195-2195 [head]
    KeyopsUnitRow {
        id: "kl-shipped#u00",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "## Planned for later versions",
        end: Some("- Ordering-evidence pre-arm exactness producer for non-`run` scopes,"),
        shape_is_table: false,
        index: 0,
        parts: &["## Planned for later versions"],
        evidence: "shipped-notes list; later plan bullets out of surface",
    },
    // docs/known-limitations.md:2197-2199 [para]
    KeyopsUnitRow {
        id: "kl-shipped#u01",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "## Planned for later versions",
        end: Some("- Ordering-evidence pre-arm exactness producer for non-`run` scopes,"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "Shipped in 0.6.0 and no longer planned: live key operations (`inventory --key-operations`) and promoting one endpoint to full detail during a counter capture (`--select-endpoint`).",
        ],
        evidence: "shipped-notes list; later plan bullets out of surface",
    },
    // docs/known-limitations.md:2201-2202 [para]
    KeyopsUnitRow {
        id: "kl-shipped#u02",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "## Planned for later versions",
        end: Some("- Ordering-evidence pre-arm exactness producer for non-`run` scopes,"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "Shipped in 0.7.0 and no longer planned: per-key tracking for programs started after a background caller.",
        ],
        evidence: "shipped-notes list; later plan bullets out of surface",
    },
    // docs/known-limitations.md:2204-2206 [para]
    KeyopsUnitRow {
        id: "kl-shipped#u03",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "## Planned for later versions",
        end: Some("- Ordering-evidence pre-arm exactness producer for non-`run` scopes,"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "Shipped in 0.7.1 and no longer planned: bounded open-handle tables with a single acquire step (one table per lane; inventory pins each pass through a per-pass collector table).",
        ],
        evidence: "shipped-notes list; later plan bullets out of surface",
    },
    // docs/known-limitations.md:2208-2217 [para]
    KeyopsUnitRow {
        id: "kl-shipped#u04",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "## Planned for later versions",
        end: Some("- Ordering-evidence pre-arm exactness producer for non-`run` scopes,"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "Shipped in 0.7.2 and no longer planned: bounded inventory-observer caller memory on long busy-host captures — exited callers fold into per-module `departed_use` aggregates (named identities, counts) instead of holding retained slots, so retained callers stay bounded instead of climbing toward the caller refusal. Also shipped in 0.7.2: inferred key families and size classes from operation mechanisms and output lengths (families by default, sizes behind the experimental `--key-sizes` opt-in, post-quantum parameter sets included), and creation-template metadata (a successful creation return promotes its own observed template cells, and HKDF and Edwards/Montgomery keys label without a query).",
        ],
        evidence: "shipped-notes list; later plan bullets out of surface",
    },
    // docs/known-limitations.md:3280-3330 [bullet]
    KeyopsUnitRow {
        id: "kl-pair#u00",
        class: "F",
        file: "docs/known-limitations.md",
        after: None,
        start: "- Caller, incarnation and pair state stays bounded: a proven-exited",
        end: Some(
            "### Leader-exit and exec-chain callers under `--system` stay unattributed (DR-05)",
        ),
        shape_is_table: false,
        index: 0,
        parts: &[
            "- Caller, incarnation and pair state stays bounded: a proven-exited caller row is retired only after a published presentation rendered it, into the `budgets.callers.retired` aggregate; rows that carried attributed calls fold their edges and instances into the per-module `modules[].departed_use` aggregate first (counts summed, function/rv breakdowns unioned, folded callers named up to the shared identity bounds), counted in `budgets.callers.retired_with_calls`, so churn alone never fills the 4096-caller budget. Gaps keep naming folded callers by label, and live pair targets drop into the Dropped machinery with their staged absolute. A row still referenced by pending work, an owner, a handoff, a pending binder row or the capture target keeps its facts until that consumer releases it. The fold drops display-only launcher chains, app hints and metadata snapshots (only the metadata status survives per folded identity) and coverage unknown-reason details (their gaps keep them); per-module caller counts may name one multi-module caller twice while budgets count each caller once. Semantic-lane custody (`admission_images`) and Joint-terminal counts for callers folded before the lane seated are the remaining plain-count memory costs, not the caller budget: past 4096 lifetime histories plain-count joins refuse with `Capacity` while the caller budget survives via the fold. Retired caller IDs stay refused as bounded contiguous ID ranges (caller IDs are never reused), so late mapping evidence can never invent a caller with no row: it is refused and counted in `budgets.callers.late_refused`, while the memory cost is one range per gap between retained callers, not one entry per retired row. A per-pid incarnation counter is kept only while any retained caller row holds that pid, so the once-per-ever pid map is bounded by the caller budget too. Dropped witness-pair targets older than the grace move their exact base into a bounded revival tombstone and the exact per-class aggregate, so `pair_targets` stays bounded without double-counting a late revival. Past 65,536 tombstones the row is folded into the same aggregate and counted once in `budgets.native_departed.pair_prune_overflow`: no base is forgotten silently and the map does not grow; only exact per-pair revival is lost, and the published overflow count says so. Tombstones past the keep window (two prune graces past pruning) drain by age on the same pass with the same counting, so the tombstone map stays flat under churn instead of living until domain stop. `pair_dropped_rows` and `pair_dropped_base` publish the exact aggregate. Every other per-pid or per-image structure is hard-capped and its saturation is published: the run-wide unidentified caller-image set (16,384; `unbound_images_saturated` with `unidentified_pids_dropped`), the per-module image sets (4,096; `images_saturated` with `pids_dropped`), and the enumeration memory (65,536 tasks, with the documented stop-time over-report when a live task is evicted). Per-pass folding keeps the run-wide structures flat well below those caps instead: unbound images fold past a 512-image window into exact per-exe aggregates, enumeration memory keeps the latest pass, and pair tombstones drain by age — all with exact totals and the caps as backstops — so no per-ever structure grows without a bound.",
        ],
        evidence: "pair-state bullet incl kept exactness",
    },
    // docs/usage.md:960-1044 [para]
    KeyopsUnitRow {
        id: "u-pause#u00",
        class: "P",
        file: "docs/usage.md",
        after: None,
        start: "`run` captures the command with its child processes: before release the",
        end: Some(
            "sudo p11scope run --pause auto --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \\",
        ),
        shape_is_table: false,
        index: 0,
        parts: &[
            "`run` captures the command with its child processes: before release the child is placed in a dedicated cgroup under the observer's own cgroup; that is the root only when the observer itself runs in the root cgroup, so every descendant — `fork`/`exec` children, `sh -c` and `env` wrappers, double forks — is born in the cgroup. The direct child is held by the pause chain. Descendants are stopped too, whatever the pause policy, but only briefly: the first time a member of the run cgroup maps an executable file the capture has not seen, the kernel stops it (`SIGSTOP`) before it runs that file's code. The observer proves the file, attaches a provider's probes, and resumes the member (`SIGCONT`), so even a short-lived descendant that cold-loads the provider is observed from its first call. Each distinct file costs one short stop for its first mapper; a hold that cannot attach, and a stopped member the observer cannot pin or place in the run tree, resumes at most 1 s after its stop (or in the pass that first reads it when the observer is busier than that) and files the learned-file gap row. So does a member whose file sits on a FUSE mount (not opened while its server may be stopped; the [known limitations](known-limitations.md) name the FUSE cases still opened), and the row is filed when the kernel refused any stop (table full, signal or file identity refused). A member moved out of the run cgroup while stopped is resumed too. Stopping ends with the capture loop: the hook is switched off and detached before the final drain, and the observer waits one RCU grace period for hook calls already running before it resumes anyone, so no member is stopped while the observer settles. If that wait cannot be proven, the run's watchdog sweeps for up to 1.6 s after the end instead (see the [known limitations](known-limitations.md)); after a lost watchdog the capture end resumes every member still stopped, also one whose membership cannot be read (guarded by its start time), and files the first-use row. A job-control shell inside the command can see such a child briefly stopped (`CLD_STOPPED`), and other threads of a stopped member may see one `EINTR` from a blocking call (`epoll_wait`, `semop`, `sigtimedwait`, a socket read under `SO_RCVTIMEO`) after the resume. When the kernel refuses the stop object, descendants are never stopped: a short-lived descendant that cold-loads the provider teaches the run its file for every later mapper, while the first mapper's own calls made before the attach stay missing and the run reports `PARTIAL` with `pid_descendant_gaps` plus the learned-file gap row. `--pause never` does not disable the stop: it leaves the direct child unpaused while descendants still stop at first map. The run also learns the transient member's decoded provider tables, not just its file: when a short-lived descendant maps a getter-only provider (hidden table symbols, nothing to pre-arm), the owned-tree watch scans it and the decoded tables persist as run inputs, so later mappers' table calls attach without waiting for frame admission. Those per-function counts carry standard-layout names from two evidences: getter-only tables stay names-only and unproven (attribution withheld, never decoded), while file-scanned learned tables with interface-linkage standard-layout evidence are semantic-authorized under the standard-layout scan policy and may decode their mechanism arguments (mechanism types are approved v3 data; values outside the registered registry count only, never publish). Calls made before the tables attach stay missing inside the module's disclosed `late_discovery`/`mapped_unattached` window. The learned-table store holds 32 modules beside the 32 learned files; past either cap the refusal is named and counted (`learned_cap_skipped`). Pass `--prearm-module` for the provider when the very first mapper's calls must land then too. (`sudo`/`setuid` inside the command cannot elevate under the child's `no_new_privs` hardening, so privilege hops are not a supported shape.) The run still ends with the direct child's exit: descendants still alive are handed back alive, never killed, and disclosed by count (`evidence.run_tree_handed_back` with a `run process tree` gap entry; `PARTIAL`). A retained nonempty cgroup names its leaf on stderr (the full path only under `-v`) so the operator can remove it after its members exit; a crash can leave an empty run cgroup behind until the session ends. Descendants that retire between admission passes count `pid_descendant_gaps` like cgroup scope (same bounded ledger, same lossy-by-design rule, one gap per process generation), and an end-of-run sweep counts one more for each descendant still waiting for admission whose exit has not drained when the capture ends (each pending generation once), so a forking workload with prearmed or already-attached providers reports exact counts with `PARTIAL` observation; unprearmed cold grandchildren may show missing calls; see the [known limitations](known-limitations.md). With `--track-short-lived`, the direct child's own execs group by linkage (`target_exec_hints` beside the gap counts) while descendant gaps carry no hints. Without permission to create the cgroup, `run` observes only the started command itself and names the gap; `capture.scope` reads `cgroup` for the tree scope, `pid` when degraded. The run-cgroup leaf name (random `p11scope-run-*`, never a PID) is published in `cgroups[].label`; the full path is printed on stderr only under `-v`, in the retention notice. A workload sub-cgroup below the run publishes from the `p11scope-run-*` component on (never the UID/session slices above it).",
        ],
        evidence: "run capture + pause paragraph",
    },
    // docs/usage.md:811-816 [para]
    KeyopsUnitRow {
        id: "u-hook#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "Provider entry points are hooked through five built-ins",
        end: Some("`doctor` has no module-specific probe lane. `doctor --module` is rejected as"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "Provider entry points are hooked through five built-ins (`C_GetFunctionList`, `C_GetInterfaceList`, `C_GetInterface`, `NSC_GetFunctionList`, `FC_GetFunctionList`). `--hook-symbol NAME[:ABI]` adds one more symbol to hook; `:ABI` is `functionlist` (the default), `interfacelist`, or `interface`, and may be repeated. It is accepted by profile, trace, run, inspect, and inventory.",
        ],
        evidence: "hook-symbol paragraph",
    },
    // docs/usage.md:1702-1750 [para]
    KeyopsUnitRow {
        id: "u-keyops#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  `--key-operations` (default off) opts in to per-key tracking; it requires",
        end: Some("  For example, a scan of an owned fixture with"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "`--key-operations` (default off) opts in to per-key tracking; it requires `--capture auto` or `native`. `--key-sizes` (experimental, default off) additionally infers key sizes from operation lengths; it needs `--key-operations` and the full feature build (the minimal build omits length capture). On a kernel that refuses only the length programs, the run keeps key operations and records a `key sizes unavailable` gap instead. Without it, token-reported and creation-template sizes and inferred families are still shown. Without a manifest, the semantic lane seals only from scan-discovered tables whose publication is proved by standard interface linkage or by an observed live function-list return; tables with export-name agreement alone never qualify (for example SoftHSM, which publishes no standard interface, when the observer attached after the application fetched the list). Then the subset refuses with `incomplete_provider`, the summary reads `",
            Q_REFUSED_PLAIN,
            "` (naming the provider by its full path; with zero or several modules the line stays generic, `provider function tables ...`), and per-key rows need a rerun with `--manifest <manifest.json>`. When manifests were supplied but the subset still refuses, the gap and summary instead name checking the manifest inputs. A sealed scan lane carries a `semantic subset scan-derived` gap naming that provenance; a manifest still adds operator attestation when supplied. A build without per-key tracking support, or a refused tracking start, keeps the ordinary call capture with a finite reason instead of refusing the inventory. Attaching to an already-running application needs no restart: operations that start after attach attribute per key (a key whose type was not established in the observed window rows with type `unknown` until an observed attribute call establishes it), and anything that cannot be attributed is counted beside the rows. Callers that exit before the observer admits them semantically — typical for test suites that spawn one short-lived process per test — cannot contribute rows: calls collected before admission shed instead of joining, and count under `not attributed` (`foreign_or_unproven_caller`) plus `semantic calls unrouted` gaps. The terminal `callers never admitted` gap counts how many callers with provider edges exited without admission; callers whose admission was refused for cause count separately under `callers refused admission`, never as exited without admission. The companion `admitted callers with no joined calls` gap counts admitted callers that exited before any of their calls joined. `--track-short-lived` widens discovery matching only; it never admits callers semantically, so it does not recover these rows either. Prefer longer-lived callers when per-key rows matter; see the known limitations for the design boundary. Missing retained names read `Unknown executable` or `Unknown module`; an observed ` (deleted)` path marker stays on the executable label. Retired images say `Application executed a new image`, and exited callers say `Process exited`; these labels describe retained observations.",
        ],
        evidence: "key-operations tracking claims",
    },
    // docs/usage.md:1760-1763 [para]
    KeyopsUnitRow {
        id: "u-headerblock#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  The header also carries a key-operation summary block: one header",
        end: Some("  (\"Returned errors\" are calls that returned an error, never observer"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "The header also carries a key-operation summary block: one header line plus one indented line per provider and operation category. Once key operations populate (opt in with `--key-operations`), it counts completions per operation category, e.g.",
        ],
        evidence: "key-operation summary header block",
    },
    // docs/usage.md:1765-1768 [para]
    KeyopsUnitRow {
        id: "u-headerblock#u01",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  The header also carries a key-operation summary block: one header",
        end: Some("  (\"Returned errors\" are calls that returned an error, never observer"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "```text key operations: 3 keys on 1 provider; rev 1 populated; 1 session libsofthsm2.so: sign 1 completed, 0 returned errors, 2 active operations ```",
        ],
        evidence: "key-operation summary header block",
    },
    // docs/usage.md:1770-1869 [para]
    KeyopsUnitRow {
        id: "u-textrows#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  (\"Returned errors\" are calls that returned an error, never observer",
        end: Some("  `--provider-info` (standalone, off by default) additionally captures"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "(\"Returned errors\" are calls that returned an error, never observer failures.) With `-v`, each provider line pairs its machine instance label in parentheses; rows no provider can be proved for read under `unknown keys` instead. Counts are provider-side entry executions, not caller-issued calls: when a provider runs crypto re-entrantly inside another call, the observer counts each real execution. For example, NSS softoken runs an internal single-part sign+verify self-test inside `C_GenerateKeyPair` for EC keys, so one caller-issued EC sign and verify can show two completions each; that is the provider's own activity, not an overcount. A call that starts and ends on one thread strictly inside another open call on the same session is classified same-thread nested re-entry: the name describes the proven shape (one thread, strict nesting, one session), never the issuer — a same-thread nested call from an application signal handler or a provider-invoked application callback re-entering PKCS#11 on the same session nests too. The inner call's key join is withheld and its own terminal is reported on the named `same_thread_nested` unknown row instead of `unbound` (with `-v` beside the tallies, and as the row's `reason` in `--json`, section version 9); the nested pair alone does not obstruct otherwise provable outer outputs (so when nothing else is unproven, the caller's later uses bind to the created key). Cross-thread or otherwise unprovable same-session overlap keeps the conservative shape: the fenced creation's outputs stay unknown and later uses report `unbound`. With `-v`, objects created from templates beyond eight slots are counted on their own line (` template truncated (first 8 attributes captured) (N objects)`); `--json` carries the same reason on each unseen metadata field. Templates the probe only partly read are counted on their own `-v` line (` template partly read (N objects)`); `--json` carries the same reason on each unseen field. Kinds seen with an unclassifiable value carry `template value outside approved finite set` on the field in `--json`. Edwards/Montgomery objects created from a fully read template whose curve is mismatched — or, on a complete template, unestablished — carry `curve unusable for key type` on the curve field in `--json` and are counted on their own `-v` line. Proved post-quantum uses are spotlighted per parameter set on their own line after the provider lines (for example ` pqc keys: ML-DSA-65 sign: 12`), with failed/active terminals under `-v`; `--json` carries the matching `metadata_at_use` label (`ml_dsa_65`) on every key row. Key families infer from operation mechanisms without a size flag. `--key-sizes` (needs `--key-operations`; off by default) infers key sizes from operation lengths; without it no length word is acquired on any path. The summary line then carries a parenthetical tally (for example `(probably RSA: 2; probably RSA 2048: 1)`); with `-v`, one row line per key names the inference (` key row test-instance object 11 sign key (unknown): probably RSA (from mechanism); RSA 2048 (from signature length)`), conflicting sides pin the first two and count the rest, and every unknown names its reason. Without the flag, `-v` prints one hint line instead of size rows: ` sizes from operation lengths need --key-sizes (families, creation and token-reported sizes still shown)`. Wrapped-key sizes from plain AES-KW wrap outputs and fresh-view unwrap inputs infer through 8191 material octets (8199 observed). On a proved wrapped-key row a larger observed value contributes no new size but counts its completion; the row reports `unsupported` (`outside_admission_bound`) only when it has no stronger size evidence, existing inferred, conflicting, or stronger unknown state remains, and `-v` shows `size unsupported (outside admission bound)` only then; on a rowless wrap or fresh-view unwrap it leaves no park and contributes no wrapped-size evidence to the subsequent row. Listed vendor mechanism ids publish by number in every lane: the key-operation tracking admits the same 53 listed vendor ids (NSS, CloudHSM, YubiHSM, Luna) the profile and trace mechanism tables name, so a vendor key-creation call such as NSS `CKM_NSS_ML_KEM_KEY_PAIR_GEN` reaches the key-operation tables by number and by name. Unlisted ids still withhold in key-operation tracking (their occurrences count in the evidence totals) while the profile and trace tables keep publishing them by number with counts. Operations the observer cannot attribute with certainty are counted in named `not attributed` reasons instead of ending the view. A linked capture whose key-operation tracking never starts reads `key operations: not available — per-key tracking never started, so no key can be named yet` (with `-v`, the machine reason follows in parentheses; `--json` keeps it as `object_observations.reason`). When per-key rows were retained but no live feed remains (a folded short-lived caller, for example), the section is partial instead: the text shows the retained rows beside a one-line coverage note naming why live tracking is unavailable, like the JSON section. Without the opt-in, or on a build without per-key tracking support, the line reads `key operations: not reported (per-key tracking is off)`. With the opt-in but a refused semantic subset (unverifiable scan tables, see above), it names the rerun instead: `",
            Q_REFUSED_PLAIN,
            "` (with zero or several modules the line stays generic, `provider function tables ...`); when the refusal happens on the manifest path, it instead reads `",
            Q_REFUSED_MANIFEST,
            "`. When per-key tracking fails to start, the line names the request and the cause: `key operations: requested, but per-key tracking did not start (<cause>)`; when tracking needs a manifest it reads `",
            Q_MANIFEST_NEEDS,
            "`. The block shows counts per operation category from the `object_observations` section of the JSON report; `--json` has the full rows.",
        ],
        evidence: "text-row rendering incl refusals",
    },
    // docs/usage.md:1871-1900 [para]
    KeyopsUnitRow {
        id: "u-providerinfo#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  `--provider-info` (standalone, off by default) additionally captures",
        end: Some("  Post-quantum key exchange in Firefox: with a default Firefox"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "`--provider-info` (standalone, off by default) additionally captures provider, token and mechanism facts from observed application `C_GetInfo`, `C_GetTokenInfo` and `C_GetMechanismInfo` calls. It needs `--capture auto` or `native` and the full feature build (the minimal build omits info capture), and refuses under `--capture scan`; it needs no other flag, so info appears in default inventory as well as under `--key-operations`, and identically with `--key-sizes` on or off. Observation needs the native lane: an `auto` run that stays scan-only acquires no facts. Output follows the observed content: a module renders its concise provider line and per-module `provider_info` record only with completed, usable `C_GetInfo` evidence (token or mechanism facts alone add no provider line), and `--json` gains the optional top-level `provider_observations` section only when token rows, mechanism rows or provider-information gaps exist; `-v` adds per-slot token and per-mechanism limit lines for the rows present. CBOM projects available manufacturer and library version onto `library` components, token rows onto `device` components and mechanism limits onto `algorithm` components (see the [CBOM export](cbom-export.md#provider-token-and-mechanism-info-task-7-v1-only) mapping); provider-information gaps have no CBOM projection. Without the flag, `provider_observations` stays absent and info functions remain plain usage endpoints. Token serials and labels, session counts, memory sizes and clock readings are never captured. Inventory needs a clean uretprobe-hazard safety assessment: on an affected or unproven kernel, or when the assessment cannot be completed, info return probes stay detached — the affected endpoints keep usage entries only and count the `info_return_refused_hazard` gap. Inventory does not accept the `--allow-uretprobe-on-confined-target` override.",
        ],
        evidence: "provider-info capture claims",
    },
    // docs/usage.md:1902-1905 [para]
    KeyopsUnitRow {
        id: "u-firefox#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  Post-quantum key exchange in Firefox: with a default Firefox",
        end: Some("  `--json` carries the same rows: the decapsulate row infers"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "Post-quantum key exchange in Firefox: with a default Firefox (hybrid TLS on, no preference changes) visiting a post-quantum server, NSS vendor key creation and ML-KEM use show up by number and by name (counts vary by run):",
        ],
        evidence: "Firefox key-ops example",
    },
    // docs/usage.md:1907-1909 [para]
    KeyopsUnitRow {
        id: "u-firefox#u01",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  Post-quantum key exchange in Firefox: with a default Firefox",
        end: Some("  `--json` carries the same rows: the decapsulate row infers"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "```sh sudo p11scope inventory --pid \"$firefox_pid\" --manifest softoken.json --key-operations --key-sizes -v -o firefox-pqc.json ```",
        ],
        evidence: "Firefox key-ops example",
    },
    // docs/usage.md:1911-1918 [para]
    KeyopsUnitRow {
        id: "u-firefox#u02",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  Post-quantum key exchange in Firefox: with a default Firefox",
        end: Some("  `--json` carries the same rows: the decapsulate row infers"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "```text key operations: 103 keys on 1 provider; rev 58 partial; 48 sessions per-key tracking lost some calls; exact rows continue (reason: authority_lost) /opt/firefox/libsoftokn3.so: decapsulate 1 completed, 0 returned errors, 0 active operations (probably ML-KEM-768: 1) (i0) unknown keys: generate_key_pair 22 completed, 0 returned errors, 0 active operations (not_applicable) key row i0 object 16 decapsulate decapsulation_key (unknown): probably ML-KEM (from mechanism); ML-KEM-768 (from ciphertext length) unknown key row generate_key_pair/not_applicable: CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN terminals=15, CKM_NSS_ML_KEM_KEY_PAIR_GEN terminals=7 ```",
        ],
        evidence: "Firefox key-ops example",
    },
    // docs/usage.md:1920-1925 [para]
    KeyopsUnitRow {
        id: "u-json#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  `--json` carries the same rows: the decapsulate row infers",
        end: Some("  Inferred versus proven: the `probably ML-KEM` family and the"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "`--json` carries the same rows: the decapsulate row infers `ml_kem`/`ml_kem_768` from the standard mechanism id plus the 1088-octet ciphertext, while the unknown keygen row keeps both vendor ids by number (`3461563263` = `0xCE53437F`, `CKM_NSS_ECDHE_NO_PAIRWISE_CHECK_KEY_PAIR_GEN`; `3461563264` = `0xCE534380`, `CKM_NSS_ML_KEM_KEY_PAIR_GEN`):",
        ],
        evidence: "key-ops JSON claims",
    },
    // docs/usage.md:1927-1941 [para]
    KeyopsUnitRow {
        id: "u-json#u01",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  `--json` carries the same rows: the decapsulate row infers",
        end: Some("  Inferred versus proven: the `probably ML-KEM` family and the"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "```json {\"category\": \"decapsulate\", \"completed\": 1, \"object\": 16, \"role\": \"decapsulation_key\", \"metadata_at_use\": \"unknown\", \"inferred_family\": {\"status\": \"inferred\", \"value\": \"ml_kem\", \"completions\": 1}, \"inferred_size\": {\"status\": \"inferred\", \"detail\": {\"kind\": \"pqc_set\", \"parameter_set\": \"ml_kem_768\", \"evidence\": \"decapsulate_input\", \"octets\": 1088}, \"completions\": 1}} {\"category\": \"generate_key_pair\", \"reason\": \"not_applicable\", \"unit\": \"operations\", \"completed\": 22, \"failed\": 0, \"cancelled\": 0, \"unknown\": 0, \"active\": 0, \"mechanisms\": [{\"mechanism\": 3461563263, \"terminals\": 15}, {\"mechanism\": 3461563264, \"terminals\": 7}]} ```",
        ],
        evidence: "key-ops JSON claims",
    },
    // docs/usage.md:1943-1951 [para]
    KeyopsUnitRow {
        id: "u-inferred#u00",
        class: "Q",
        file: "docs/usage.md",
        after: None,
        start: "  Inferred versus proven: the `probably ML-KEM` family and the",
        end: Some("  The fixture PID and IDs vary by run. Mapping alone does not prove use;"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "Inferred versus proven: the `probably ML-KEM` family and the `ML-KEM-768` parameter set are inferences, labeled as such — the key's type and parameter set were never established, so no proven `pqc keys` spotlight names this use. The mechanism ids, names and counts are observed facts. Limits: ML-DSA is absent because Firefox TLS offers no ML-DSA signature schemes today, so a handshake needing one dies during negotiation before any verification can be observed; NSS also exposes no ML-DSA mechanisms to observe.",
        ],
        evidence: "inference-vs-proven claims",
    },
    // docs/overview.md:17-27 [para]
    KeyopsUnitRow {
        id: "ov-status#u00",
        class: "F",
        file: "docs/overview.md",
        after: None,
        start: "> **Status: v0.7.2** names more of the keys behind observed calls:",
        end: Some("Live capture requires a Linux x86-64 host with usable `uprobe_multi` load and"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "> **Status: v0.7.2** names more of the keys behind observed calls: > per-key rows carry inferred families, opt-in size evidence and > creation-template metadata, including post-quantum use. Exited callers > fold into per-module `departed_use` aggregates, reports survive more > output failures, and several key-operation loss paths are named more > precisely. Read the > [known limitations](../CHANGELOG.md#known-limitations) and > [known-limitations.md](known-limitations.md) before relying on a > capture. `--system` selects whole-machine scope; > [CHANGELOG.md](../CHANGELOG.md#qualification-of-this-release) records what > this release was qualified on.",
        ],
        evidence: "overview status quote",
    },
    // docs/schema/inventory-v1.md:235-320 [bullet]
    KeyopsUnitRow {
        id: "inv1-callers#u00",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "- `callers[]`: one record per *retained* caller incarnation — one",
        end: Some("- `modules[]`: one record per distinct physical module instance,"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "- `callers[]`: one record per *retained* caller incarnation — one (pid, start-time) generation running one executable image. `id` (`c0`, `c1`, …) is stable for the capture, minted monotonically, never reused: PID reuse and exec retire the old incarnation and mint a new one. A caller whose process is proven exited or exec-retired keeps its row until a published presentation has rendered it; the coordinator then folds the row into `budgets.callers.retired` (additive within v1) and removes it; rows that carried attributed calls fold their edges and instances into the per-module `departed_use` aggregate first (v0.7.2; counted in `budgets.callers.retired_with_calls`), so a busy host never fills the caller budget with churn. Contract change: exited callers no longer appear in `callers[]`, and their rows no longer appear in `edges[]`, `instances[]` or `semantic_edges[]` — consumers must read `departed_use` for folded history (see the migration note in CHANGELOG.md). The retired ID stays refused as a bounded ID range (`budgets.callers.late_refused` counts late evidence), so a late mapping never invents a caller with no row, and gaps keep naming the folded caller by label, while live pair targets drop into the Dropped machinery with their staged absolute. A row still referenced by pending work, an owner, a handoff, a pending binder row or the capture target keeps its facts until that consumer releases it. `image.authority` is `native_exact` (BPF task-cookie/exec-ID identity) or `scan_pinned` (pidfd/start-time pin with exe-identity exec detection); `exec_observed` is false when the exe identity was unreadable and exec changes were undetectable. `lifecycle` is `mapped`, `exited`, `exec_retired`, or `unknown` (with `lifecycle_reason` whenever the state is not plainly mapped). `launched_by` (additive within v1) names who launched the caller: up to four raw ancestors, nearest first, each with its `pid`, `start_time` (`clock_ticks_since_boot`, for generation comparison like the caller's own) and exe basename (`exe`), plus an optional `label` hook (absent in v0.7.0; a future lane fills interpreter labels). Init (pid 1 of the scope's pid namespace), the systemd user manager, container inits, a parent outside the child's pid namespace (fewer `NSpid` levels) and kernel threads are never recorded, and neither is the observer-visible parent of a caller that is itself a container init; a parent younger than its child proves pid reuse and stops the walk. Same-namespace child subreapers stay visible links (no `/proc` flag distinguishes them). Runs of adjacent identical wrappers (same exe and label) collapse in output: one link keeps the nearest `pid`/`start_time` with `folded` counting the additional ancestors (absent when zero). An ancestor whose exe link could not be pinned to the statted generation carries `exe: null` with the named `exe_gap` reason (the exit for a proved recycle or a dead generation, otherwise the unreadable link). `launched_by_origin` is `chain` (real ancestors), `init_parent` (the immediate parent is init-type, or there is no parent in this pid namespace; `launched_by` is empty, no gap is emitted, and `launched_by_unit` carries the caller's systemd unit/scope or null) or `gap` (empty chain with a stop gap). The unit follows `sd_pid_get_unit` (first valid unit past the leading slices of the `0:` cgroup path, under systemd's unit-name validity rules), or `sd_pid_get_user_unit` when `user@<uid>.service` is the first non-slice component (the first unit after the user manager, or nothing); a mid-path `user@` occurrence is a delegated name and leaves the system rule in place. A boundary above real ancestors ends the walk with no gap; any earlier stop keeps the ancestors read so far plus `launched_by_gap` (`subject` `caller parent chain` with a named `reason`: the launcher exited before read, hid behind `/proc` hidepid, the chain was truncated after four ancestors, or the cgroup transaction sampled no parentage). Chains are frozen at admission; counts and caller identity never change. Under `--system`, every process with attributable mappings registers as a caller on every pass, whatever `--max-scan-pids` is: a process the deep-scan cap left unselected registers when its `/proc/<pid>/maps` shows an executable (`x`) mapping, by exact `(device, inode)`, of a provider object a deep scan of another process pinned in the same pass, and every executable range of it is proven to be that very file (a *maps match*, below). A process is a caller of an object only through an executable mapping of it: ranges without `x` are neither proven nor counted, so a process that maps a provider file only without `x` (a scanner `mmap`-ing it read-only, or a loader between its first `r--` mapping and the text) is not its caller, and is no loss and no coverage gap (since v0.3.0 for maps matches; a deep scan has always examined only objects its process maps executable). The cap bounds only how many processes are deep-scanned, i.e. the discovery of objects no process seen so far maps. A collected member's mappings project onto a caller only when its generation joins the incarnation reconcile holds for the pid: equal start times (both present), and for a maps match equal exe identities (both present; a deep scan refuses only when both were read and differ). Members that fail the join are not projected (their existing edges read `uncertain`) and are counted in one `caller generation join refused` gap per pass by category (`generation_changed`, `exec_changed`, `confirm_unreadable`).",
        ],
        evidence: "callers[] record contract",
    },
    // docs/schema/inventory-v1.md:321-538 [bullet]
    KeyopsUnitRow {
        id: "inv1-modules#u00",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "- `modules[]`: one record per distinct physical module instance,",
        end: Some("- `edges[]`: one record per (caller incarnation, module instance)"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "- `modules[]`: one record per distinct physical module instance, keyed by (device, inode, SHA-256) — never by path. Two callers mapping different objects at the same path are distinct records; the path list is an attribute. `admission` carries the scan-only verdict (`admitted`, `refused`, `unresolved`) with class, endpoint count, and reasons, plus the scan-only note: manifest corroboration was not consulted. The run's attach set is the only admission source: `admitted` means the attach set holds the module's endpoints for this run. An object the attach set never judged (no comparable pin or digest) never reads `admitted` — the catalog's own admission is not taken over: it reads `unresolved` (or the catalog's `refused`, since nothing attaches either way) with a reason saying the attach set did not judge it. Within that one source the verdict only rises (`unresolved` < `refused` < `admitted`) and never falls back, so a module the attach set admits after a first refusal reads `admitted` — an instrumented module never reads `refused`; a lower later verdict is not applied but is disclosed in `reasons` (deduplicated, at most 8 entries). `admission.history` (additive within v1) lists each rise as `{from, to, at_ns}` in order (`[]` while the first verdict stands, at most two entries), and each rise is also a `module admission changed` gap. The verdict is judged against the Inventory endpoint budget (`--max-endpoints`, default 32768, range 1..=131072), not the 512-slot detailed ceiling `inspect --system` reports, so the two can disagree either way: an object `inspect` refuses can read `admitted` here, and one it admits can read `refused` here. Each pass lowers under that budget. An unaimed pass — system or cgroup scope without `--module` — keeps the same shared-scope reserve `inspect` applies to unaimed captures (uncorroborated providers — unlinked heuristic tables, proxy closure arrays — leave the larger of one quarter of the selected limit, rounded down, and 104 entries reserved, capped by the selected limit; below 104 the whole budget is reserved). A pass the operator aimed — `--pid`, or `--module` naming the providers to capture — admits first-come in discovery order with no reserve, as `inspect --system --module` does, and endpoints admitted earlier in the run stay counted for the whole run: an endpoint ID is never reused, so a module can be refused once earlier modules hold the budget. Refusals by the run's attach set — the run-lifetime endpoint or module-record budget, an object that could not be resolved or retained, and a module whose object changed identity since its endpoints were taken — are also recorded in `gaps[]` (`inventory attach set refused module`, or `inventory attach target changed identity`), once per module and refusal kind (bounded: past the bound one `inventory attach set refusal gaps bounded` gap is recorded and later refusals live in their verdicts only); a refusal by one pass's lowering reads `refused` with its reason and no gap. `lifecycle` is `mapped`, `unloaded` (a complete rescan proved it gone; sticky in `unloaded_observed` even across a reload), or `unknown` (no live mapping evidence remains). `unbound_use` is `null`, or `{first_ns, rows, reasons, entries, images, images_saturated, pids, pids_dropped, executables}`: native witness rows of this module that no caller edge carries — positive, monotonic module-level use, never attributed to a caller by pid. Only a row whose witness endpoint belongs to this one admitted module counts here; each row counts on at most one module. `first_ns` is the earliest row's first-association instant, `rows` the row count, and `reasons` counts rows per reason code: a binder reason (see `observation.native_witnesses`) or `no_mapping_edge` (the row bound to an identified caller incarnation that has no mapping edge to this module; a witness never invents a mapping). `entries` is the folded entry-count lower bound over the single-module rows: each staged row's held count at drop, saturating (a refresh read after the drop never merges, so a still-running producer's later entries are not included; a row read after its process exited carries all of them). `images` counts distinct unidentified caller images on this module — one per (capture domain, task cookie) that reached the committed single-module path — so one short-lived command calling the provider counts once however many rows it left. `no_mapping_edge` rows never count (their caller is identified), and the cookie itself never publishes. `images_saturated` is true once the per-module bound (4096, LIM-1, never lowered) is hit: `images` is then a lower bound. `pids` lists one `{pid_host, first_call_ns}` per collected image, oldest first call first: the kernel tgid in host (init-namespace) numbering with the earliest row's first-association instant. Historical only — never the process now holding that number — and never deduplicated (two images of one tgid list twice). The numbers themselves are never re-read through `/proc` and never a name; executable naming (the next paragraph) is the only `/proc` read over these images. `pids_dropped` counts the distinct images the bound turned away; the list is complete while it is zero. `executables` carries one complete executable record per collected image, in the same order as `pids`: `exe` (the resolved path, or null), `dev` (`{major, minor}`, the EXEC-joined kernel `s_dev` word decoded through the shared kdev decode — the mapped-device domain, like `modules[].identity.device`, and never the stat-domain `callers[].image.exe.dev`), `ino`, `resolution` (one of `proc_alive`, `scan_learned`, `system_index`, `path_unknown`, `exe_unavailable`, `no_exec_record`, `exec_record_lost`), `identity_ambiguous` (true when two or more distinct canonical paths verified to the same pair — btrfs snapshot clones across subvolumes share one kernel identity), `identity_candidates` (every verified spelling, sorted, the shown path included; the single spelling when unambiguous, empty when unresolved), `pid_host`, `first_call_ns`, and `calls_at_least` (the folded entry-count lower bound over this image's rows on this module). A path reads exactly on the resolved verdicts; a nonzero `{major, minor}`/`ino` triple reads exactly when an EXEC joined (all zero when no EXEC joined or the kernel read failed). An ambiguous image keeps its shown path (a learned spelling when the scan taught the pair, else the first index spelling, each sorted) and discloses the collision beside it — never `unknown` — while the caller stays one caller with unchanged counts. A single candidate still misattributes when the true spelling was never learned or indexed: only known collisions disclose. The concise `unidentified executables` line groups the run-wide images by executable with call counts (five groups, five host pids each, the rest counted); an ambiguous group keeps the executable name first with the candidates' full paths beside it (`tool (ambiguous: /snap/a/tool, /snap/b/tool)`, the sorted-first two plus `(+N more)` past two — controls escaped, counts unchanged); the verbose per-module line names every collected executable with its host pid, `dev major:minor`/`ino`, resolution source, first-call time, and — when ambiguous — every other verified spelling. Absent in captures that predate exe naming. The first binder-reason row of a module records one `used by an unidentified caller image` gap; a `no_mapping_edge` row records instead a `native witness without mapping evidence` gap naming the caller (once per caller and module). Witness gaps never carry a `pid`; the sole published tgid of an unbound row is its image's historical `pid_host` in `pids` above — the incarnation behind it is still what could not be identified. `departed_use` (v0.7.2) is `null`, or this module's aggregate of folded departed callers: proven-exited caller rows whose edges and instances left the snapshot after a presentation rendered them. The key is new but the fold moves rows out of `callers[]`/`edges[]`/`instances[]`/`semantic_edges[]`, so this is a contract change, not an additive one (see the `callers[]` row above). One caller's edges at several modules fold into each, so per-module caller counts may name one caller twice; `budgets.callers` counts each caller once. `first_ns` is the earliest fold instant, `callers`/`edges` the folded rows, `entries` the sums (`count`, `saturated` and `in_flight` rows, `first_min_ns`/`last_max_ns` bounds, `logical`/`forwarding` split as classified at the fold, per-observation counts and the coverage distribution with its instant bounds), `mapping` the state/evidence distributions with interruptions, instant bounds and the bounded distinct-reason set (`reasons_overflow` past 32), `semantics.labels` the per-label counts, `mechanisms` one row per folded mechanism id in the edge-row shape (calls/errors summed, operation categories unioned, recency maxed, function/return provenance unioned under the live per-edge bounds with `truncated` ORed; `null` while no folded row held one), `mechanisms_overflow` the rows past the 256-per-module / 4096 run-wide bounds (their calls and errors still folded), `operations` the edge keys summed with the settlement accounted (`settled_machines/pending/detached/ open` end here; `settled_active` keeps the machines' category/state distribution under a 64-row bound with its overflow; `null` while no folded row held claims), `instances` the folded load lifetimes (state distribution, `settled_live` rows torn down at the fold, reason distribution, instant bounds, API-return sums, lossy rows and loss reasons), and `identities` the folded callers' named rows (`caller`/`pid`/`start_time`/`incarnation`/`exe`/`authority`/ `lifecycle`/`lifecycle_reason`/instants/`exec_observed`/ `metadata_status`) up to the 4096-per-module / 16384 run-wide bounds (`identities_saturated`, `identities_dropped` past them). `folded_instances` (additive within v1) keeps the folded instances' join keys (`id`/`caller` rows) under the same 4096-per-module / 16384 run-wide bounds (`folded_instances_saturated`, `folded_instances_dropped` past them), so key-operation rows still join their provider and application after their instance row leaves `instances[]`. Launcher chains, app hints and metadata snapshots do not survive the fold (only the metadata status); coverage unknown-reason details stay in their gaps. `initialize` (additive within v1) is the per-module `C_Initialize` roll-up `{calls, ok, already_initialized, last_error_rv, status, detail}` over observed init returns since the semantic lane sealed, from joined (converted) and shed (unrouted) Events. `calls` counts every tapped return; `ok` counts `CKR_OK`; `already_initialized` counts `CKR_CRYPTOKI_ALREADY_INITIALIZED` (0x191), which proves initialised like OK; `last_error_rv` is the most recently observed other return as a `{rv, rv_hex, name}` row (`name` is the registered `CKR_*` name or `null`), or `null` when none was observed. `status` is `initialised` (an OK or already-initialized return was observed — proof that stands even under loss), `failed` (returns were observed but none proves initialised), `unseen` (sealed and quiet: `detail` reads \"no C_Initialize seen since the semantic lane started\" — the call may have run before the seal, so zero never claims \"never initialised\"), or `unknown` (the lane never sealed, or EVENTS loss — a `native capture events lost` or `native capture events loss unknown` gap — may have hidden evidence). Counts are exact observations since the seal; only the verdict fails closed. Boundary: the key is file identity, not load-instance authority — a same-file double-load (two loader mappings of one file, notably a `dlmopen` private-namespace double-load whose objects own distinct PKCS#11 session namespaces) merges into one record and one edge per caller. When the scan evidence shows the double load (duplicate executable file-offset coverage in the caller's process), the edge latches: its semantics read `unknown (same-file double-load)`, its calls establish no claim, and the `same-file double-load detected` gap names it; without that evidence the merge carries no marking. For `dlopen` in one namespace the merge is correct (same file → same loaded object → one session namespace). The additive instance projection below separates proven semantic instances; physical module and entry meanings stay the same. `provider_info` (additive within v1, Task 7 section version 8) is the per-module provider record `{cryptoki_major, cryptoki_minor, manufacturer, description, flags, library_major, library_minor}` from completed `C_GetInfo` calls, absent without a completed call. A refused (non-UTF8) string reads `null` with a `<field>_reason` reason beside it. Repeats are last-wins with no counters. See `Provider observations` below for the token/mechanism rows. An overlayfs copy-up pair is the converse: one merged path names two kernel files — the stale pre-copy-up lower file and the fresh upper file — and the identity key keeps them two records, each with the merge path in its path list. Both records publish the shared merge-view key `{dev, ino}`; each record's `sha256` is its own file's digest, which tells the two files apart whenever the copy-up changed a byte. A copy-up that changes no bytes (chmod, touch, an unwritten write handle) still admits the pair on the pre-copy-up marker alone, so the two records then share path, key, and digest with nothing to separate them. Inventory rows carry no `layer` marker; the capture profile's `discovery[]` row for the lower file does (`\"layer\": \"pre_copy_up\"` — see `observed-profile-v3.md`).",
        ],
        evidence: "modules[] record contract",
    },
    // docs/schema/inventory-v1.md:1743-1759 [para]
    KeyopsUnitRow {
        id: "inv1-class#u00",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "Top-level `layer_totals` (always present) splits entry counts: `logical_entries` (provider edges, plus the layer edges of callers with no entries at any non-closure module or with a refused backend, counted once) and `forwarding_entries` (closure-array forwarding-layer edges of provider-active callers without a refused backend, never summed into logical). An edge splits out only for callers that also entered a watched provider and have no refused backend; callers with no entries at any non-closure module, or with a refused backend, stay logical. One logical entry observed at both layers counts once, on its provider edge. `modules[].admission.class` names the forwarding layers (`closure_array`); consumers that sum entry counts must skip those modules' edges to count logical entries once, except for callers with no entries at any non-closure module, whose edges never split out. Folded edges keep the class the fold classified from their frozen exited state, so both totals use the same classification across the fold. Layer-self-answered entries appear only in the forwarding split, and one layer entry reaching several providers counts at each.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1761-1761 [head]
    KeyopsUnitRow {
        id: "inv1-class#u01",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 1,
        parts: &["## Event-log outcome (additive within v1)"],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1763-1766 [para]
    KeyopsUnitRow {
        id: "inv1-class#u02",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "A run with `--event-log` adds top-level `event_output`, the event log's final outcome, settled after the stream's completion tail (so the `-o` report and `--json` stdout carry the same value). Runs without `--event-log` omit the field.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1768-1770 [para]
    KeyopsUnitRow {
        id: "inv1-class#u03",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 3,
        parts: &[
            "```json \"event_output\": {\"status\": \"truncated\", \"lines_lost\": 12, \"bytes_lost\": 2400, \"reason\": \"broken_pipe\"} ```",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1772-1777 [bullet]
    KeyopsUnitRow {
        id: "inv1-class#u04",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 4,
        parts: &[
            "- `status`: `complete` (every line delivered, and for a file stream the writer never failed), `truncated` (an `--event-log -` reader was slow or closed, so lines shed with counters), or `failed` (the event writer failed and retired). `failed` describes the event log only: it can accompany a completed capture or a capture that itself failed to start or finish, which the report's own status and exit code state.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1778-1782 [bullet]
    KeyopsUnitRow {
        id: "inv1-class#u05",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 5,
        parts: &[
            "- `lines_lost` / `bytes_lost`: the stdout lines and line bytes shed, the same counters `totals` and `ended` carry as `stdout_lost`; always zero for a file stream. The outcome is taken after the stream's last line, so it also counts a shed `ended` line, which a reader never sees and whose own `stdout_lost` cannot include itself.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1783-1786 [bullet]
    KeyopsUnitRow {
        id: "inv1-class#u06",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 6,
        parts: &[
            "- `reason`: `none` for `complete`; `event_log_error` for `failed`; otherwise the first shed cause: `broken_pipe`, `slow_reader`, `write_error`, `zero_write` or `invalid_descriptor` (`unknown` when the cause was not classified).",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1788-1788 [para]
    KeyopsUnitRow {
        id: "inv1-class#u07",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 7,
        parts: &["Counts only: no event content, paths or payload bytes."],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1790-1790 [head]
    KeyopsUnitRow {
        id: "inv1-class#u08",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 8,
        parts: &["## Notes (additive within v1)"],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1792-1796 [para]
    KeyopsUnitRow {
        id: "inv1-class#u09",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 9,
        parts: &[
            "Top-level `notes` lists typed rows that record no loss, beside `gaps`; it is omitted when there are none. A note never counts toward PARTIAL: the coverage verdict reads only `gaps`, `gaps_suppressed` and the budget refusals. Each note has the gap fields (`caller`, `module`, `pid`, `subject`, `reason`, `repeats`) plus `kind`:",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1798-1803 [bullet]
    KeyopsUnitRow {
        id: "inv1-class#u10",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 10,
        parts: &[
            "- `activation_deferred` / `activation_unsettled`: a scoped native owner activation the one-commit-per-transaction gate deferred, or refused for want of a settled expected image. While it is pending it is a `gaps` row; once the same caller incarnation commits its native owner, the row becomes this note (the caller stayed scan-pinned meanwhile, so nothing was missed). A caller that never recovers keeps the gap. A later recurrence returns it to `gaps`.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1804-1806 [bullet]
    KeyopsUnitRow {
        id: "inv1-class#u11",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 11,
        parts: &[
            "- `member_demoted`: a member that scans after newcomers after repeated budget stops. The budget stops keep their own gaps; the note clears once a scan of the member completes.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1807-1808 [bullet]
    KeyopsUnitRow {
        id: "inv1-class#u12",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 12,
        parts: &[
            "- `fold_deferred_oversized`: a departed caller too costly to fold in one window stays in inventory, unfolded, with its evidence.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1810-1811 [para]
    KeyopsUnitRow {
        id: "inv1-class#u13",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 13,
        parts: &[
            "`notes_suppressed` (present with `notes`) counts distinct notes dropped past the `--max-gaps` bound, which notes share with gaps; it is not a loss.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-v1.md:1813-1824 [para]
    KeyopsUnitRow {
        id: "inv1-class#u14",
        class: "F",
        file: "docs/schema/inventory-v1.md",
        after: None,
        start: "Top-level `layer_totals` (always present) splits entry counts:",
        end: Some("## Example (abridged)"),
        shape_is_table: false,
        index: 14,
        parts: &[
            "A gap's or note's `caller` names a `callers[]` row or is `null`: a caller that folded out of `callers[]` keeps its `pid`, never a dangling id. Under the cgroup scope, membership walks that stop on the shared work limit while decode cursors are still resuming are counted in one `cgroup membership walk incomplete` gap until a complete walk follows. Resume cursors and resume history of member generations a complete walk no longer sees (or a metered generation proof shows gone) are dropped after each accepted pass. Each generation that loses an unfinished cursor names it as one counted `member exited before its scan finished` gap (attributed by pid). Its reason counts the generation's held decode cursors (`D of its T held decode cursors complete`): objects whose cursors the bounded cache did not hold (evicted under pressure, or never retained) are not counted, and the reason says so. A member that exits mid-decode never reads as converged — only its lasting `scan_in_progress` row is gone.",
        ],
        evidence: "entry-classification paragraph",
    },
    // docs/schema/inventory-events-v1.md:36-66 [bullet]
    KeyopsUnitRow {
        id: "ev-instances#u00",
        class: "F",
        file: "docs/schema/inventory-events-v1.md",
        after: None,
        start: "- `semantic_edge_observed` (additive): the corresponding snapshot",
        end: Some("- `object_observed` (additive): one object view as the snapshot"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "- `semantic_edge_observed` (additive): the corresponding snapshot `semantic_edges[]` row verbatim, keyed by `instance`, referencing the same caller/module IDs. `api_returns` and operation outcomes retain their separate units; child `entries.count` is null and never copies a physical count. No-call rows retain unknown labels and null details. Loss reasons and private identity exclusions are defined in [inventory v1](inventory-v1.md#semantic-instances-additive-within-v1). Both instance kinds stream change-driven, like `edge_observed`: one tracked record per instance with a separate dirty flag per kind; a commit writes a record for a row that is new or whose payload differs from its last record (a row that changes again while it waits keeps its single queue place and emits its current payload). At most 4,096 records of both kinds together per commit, first in first out; the rest wait, counted in that commit's `instance_events_deferred` and `semantic_edge_events_deferred` (with `instance_events` and `semantic_edge_events` counting the records the commit wrote). The exact sweep before `ended` writes every due or evicted row of both kinds, then settles all three kinds together: `ended.instance_events` and `ended.semantic_edge_events` count the sweep's records, `ended.instances_unretained` and `ended.semantic_edges_unretained` the rows whose last record retention deleted (0 unless the retention cannot hold them; when all three unretained counts are 0, every last retained record equals its snapshot row). Folded instances (additive within v1, v0.7.2): a streamed instance may be absent from the final snapshot `instances[]` and `semantic_edges[]` when the departed fold removed it after it streamed (every folded instance streamed at least one record of each kind: the fold waits for the first records). The streamed keys are then a superset of the snapshot, and the missing keys count into `budgets.instances.folded`. Consumers must therefore compare streamed instance keys as a superset of the snapshot, not an equality.",
        ],
        evidence: "instance_observed contract",
    },
    // docs/schema/inventory-events-v1.md:214-343 [bullet]
    KeyopsUnitRow {
        id: "ev-edges#u00",
        class: "F",
        file: "docs/schema/inventory-events-v1.md",
        after: None,
        start: "- `edge_observed`: one edge as the snapshot `edges[]` entry verbatim,",
        end: Some("### Compact identity context"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "- `edge_observed`: one edge as the snapshot `edges[]` entry verbatim, plus the three derived presentation states `presence`, `capture`, `activity` and additive `identity_context` — computed from the same model the dashboard renders, never new capture. Production streams emit it (both lanes, classic and `--dashboard` paths) change-driven: - During the run a commit writes a record for an edge that is new or whose class changed since the record the stream last carried for it. The class is the edge's entries (the count's power-of-two bucket — 0, 1, 2–3, 4–7, … — plus `saturated`, `in_flight` and `observation`), its full `entries.coverage`, and `presence`, `capture` and `activity` (per-pass: `recently observed` when the count rose since the previous pass — except an in-flight edge, or one with active operations, which reads `operation initialized / in flight` instead: in-flight and operation state take precedence over a rise). A change to compact identity context also makes the edge due, including a metadata-only change with an unchanged count/class. Both ordinary checks and changes that revert while queued compare this context; a reverted queued record is omitted only when its class, count and context are already carried and that record is still retained. Other fields (mapping instants and interruptions, semantics) do not trigger a record by themselves. The recorded `activity` is window-free; only the dashboard display renders its own trailing 5 s `recently observed` window (`DASHBOARD_ACTIVITY_WINDOW_NS`) from `entries.last_seen_ns`. Records and the snapshot do carry `entries.last_seen_ns` (the edge's last observed rise, exactly as serialized) — the trailing window over it is display-only, never the recorded signal. - Since v0.3.0 (C7), a count change that is not a class change emits at most once per edge per 10 s, with the latest count: an edge whose exact count drifted past its last carried count becomes due again once 10 s passed since that record. Every record carries the latest count, so a class record resets the cadence too. - Each record is exact as of its write (`at_ns`), but mid-run values lag between records: until the edge's next record or the final sweep, `entries.count` may have grown (so a mid-run count is a lower bound — within its power-of-two bucket, or within the 10 s cadence), and the mapping instants, `entries.last_seen_ns` and the semantics may be stale. Only the sweep's records are exact for the run's end. - At most 4,096 records per commit. Further changed edges wait in arrival order (first in, first out), are counted in that commit's `edge_events_deferred`, and are written by the next commits with their state at that time; with the 32,768-edge limit an edge waits at most 8 commits. - Mid-run, an edge whose last record was deleted by retention is re-sent by the next commits (within the same cap), but only while one copy of every edge's record fits the retention (the condition below); otherwise re-sending would only evict other edges' records on every pass, and the final sweep accounts for it instead. - Just before `ended`, on every clean termination, one exact sweep writes every edge whose full payload differs from its last record, whose last record was deleted by retention, or that has none, uncapped (at most the edge limit, 32,768 by default). Live mapped edges are always included (their mapping instants move every pass), so the sweep is close to a dump of the live edges. It then makes room for the `ended` line first (rotating now if `ended` would not fit the live file), so any deletion `ended` would cause happens before the count. If a record it still needs was deleted, it writes one more contiguous copy of every edge when the condition below holds. `ended.edge_events` counts the sweep's records and `ended.edges_unretained` the edges whose last record is not retained once that `ended` line is written. The count is exact: it is taken for the `ended` line's own length, so it includes a rotation that line causes (when `--event-rotate-bytes` is too small for even a fresh file to take it) and only that. - Folded edges (additive within v1, v0.7.2): a streamed edge may be absent from the final snapshot `edges[]` when the departed fold removed it after it streamed (every folded edge streamed at least once: the fold waits for the first record). The streamed keys are then a superset of the snapshot, and the missing keys count into `budgets.edges.folded`. Consumers must therefore compare streamed edge keys as a superset of the snapshot, not an equality. - Replay guarantee: when `ended.edges_unretained` is 0, the last retained `edge_observed` per (`caller`, `module`) equals the snapshot's `edges[]` entry (plus the three states and the compact context of the final immutable revision) and every snapshot edge has one. That always holds for a stream with no `retention_evicted`, where also `sum(pass_committed.edge_events) + ended.edge_events` equals the `edge_observed` lines. Under retention it holds whenever one copy of every edge's record fits beside `ended`, that is when (sum of the edges' record line bytes + 32 B per edge + the `ended` line + 256 B) ≤ (`--event-max-files` − 1) × (`--event-rotate-bytes` − largest record line − 32 B − 2 KiB). The mid-run refresh uses the same condition with 8 KiB in place of the `ended` line. Otherwise `edges_unretained` counts the edges whose record retention deleted (the loss is also accounted in `retention_evicted`); read the snapshot, or raise the retention. A stream without `ended` was cut short; its last records may lag the run's end. - Volume: the original edge facts are typically 0.7–0.8 KiB, more with semantic mechanisms and operations. A commit writes at most 4,096 records (about 3 MB of the original edge facts, plus context), which happens only while that many edges change class or identity context or drift past their 10 s count cadence every pass (for example repeated health regressions demoting and restarting every watch). The sweep writes up to one record per edge (32,768 at the limit, about 24 MB of the original edge facts, plus context), twice in the fallback above. Size `--event-rotate-bytes` × (`--event-max-files` − 1) to at least the live edges × the record size, plus that margin, for the replay guarantee to hold under retention; the defaults (1 MiB × 5 files) must be sized for the actual contextual records. Compact identity adds at most 65,536 encoded bytes per emitted edge (typically much less); this bound does not apply to the existing semantic edge facts. Escaping and context bytes participate in the line-size, capacity, final-tail reservation and exact `edges_unretained` accounting above. The additional context bound alone permits up to 256 MiB per capped commit or 2 GiB per 32,768-edge sweep, twice when a fallback dump is required; these are limits, not typical volume or a bound on the full existing semantic payload. Use actual line sizes when choosing retention. - The producer keeps one digest per edge, bounded by the edge limit. - Order: a commit writes its `caller_event` lines, its gap lines, its `edge_observed` records, then its `pass_committed`, then at most one `totals` when `--event-interval` is due; at the end the exact gap flush precedes the edge sweep, which precedes `ended`. Its `entries` object is the snapshot's verbatim, including the additive `entries.coverage` (see `inventory-v1.md`). `capture` is `armed` (usage actually covered: counted, witnessed, or watched), `scan only` (a live mapping no usage producer instruments), `refused`, `retired`, `coverage lost` (the reason is in `entries.coverage`), or `watch ended` (a `watched_no_use` frozen when native capture stopped or its scope custody was lost before stop: `until_ns` is set, so the watch is a fact about `since_ns..until_ns` only, never `armed`). `activity` is `recently observed`, `operation initialized / in flight`, `used (recency unknown)` (witnessed use), `quiet` (only under a loss-free count or an ongoing watch — a fact), `unknown (lossy)`, `not covered` (nothing covers the edge's usage), or `unknown` (no live mapping, or a watch that ended: its interval stays in `entries.coverage`). The dashboard shows a watch that ended as `entries ?`.",
        ],
        evidence: "edge_observed contract",
    },
    // docs/troubleshooting.md:55-55 [para]
    KeyopsUnitRow {
        id: "tb-paranoid#u00",
        class: "Q",
        file: "docs/troubleshooting.md",
        after: None,
        start: "With privileges the same row reads (documented shape, `sudo doctor -v`):",
        end: Some("Why: at paranoid 3 and above every `perf_event_open` needs"),
        shape_is_table: false,
        index: 0,
        parts: &["With privileges the same row reads (documented shape, `sudo doctor -v`):"],
        evidence: "privileged paranoid row",
    },
    // docs/troubleshooting.md:57-59 [para]
    KeyopsUnitRow {
        id: "tb-paranoid#u01",
        class: "Q",
        file: "docs/troubleshooting.md",
        after: None,
        start: "With privileges the same row reads (documented shape, `sudo doctor -v`):",
        end: Some("Why: at paranoid 3 and above every `perf_event_open` needs"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "``` kernel.perf_event_paranoid ........ ok ",
            Q_PARANOID_REASON,
            " ```",
        ],
        evidence: "privileged paranoid row",
    },
    // docs/privacy/allowlist-v3.md:123-127 [para]
    KeyopsUnitRow {
        id: "v3-i1#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "Their existing exclusions are unchanged except the opt-in operation-length",
        end: Some("Implementation, schema changes, decoder review and the evidence below must"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "Their existing exclusions are unchanged except the opt-in operation-length rows (`Operation length cell`, `Operation length scalar`, `KEM length lift`) and the token PIN-bound fields (the PIN min/max fields in `Token info ranges`). The v1 length exclusion still governs profile, trace and default inventory.",
        ],
        evidence: "I1 exception sentences",
    },
    // docs/privacy/allowlist-v3.md:2167-2176 [para]
    KeyopsUnitRow {
        id: "v3-i2#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "**Status: IMPLEMENTED since v0.7.0 by owner ruling 2026-11-08.** The",
        end: Some(
            "| Field | Source, authority and validation | Retention and public output | Failure and required evidence |",
        ),
        shape_is_table: false,
        index: 0,
        parts: &[
            "**Status: IMPLEMENTED since v0.7.0 by owner ruling 2026-11-08.** The ruling, as corrected the same day, authorizes the following: runtime basenames (`python3`, `java`, `node`, `perl`, `ruby`) do not tell the operator who called; a narrow app-identity extension is authorized for those runtimes only. Shells (`sh`/`bash`/`dash`) get no labels — a shell cannot load a provider — and native executables keep the plain name with no packaging hints. It supersedes the FB-PRIV 2026-10-03 no-comm/no-argv rule in part, for the three rows below only. v1 and v2 bytes and exclusions are unchanged: metrics and profile gain nothing, and no BPF, provider-memory, or target-memory read is added.",
        ],
        evidence: "I2 app-identity status",
    },
    // docs/privacy/allowlist-v3.md:2294-2294 [row]
    KeyopsUnitRow {
        id: "v3-i3tab#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: Some("## Learned provider file first loader (v0.7.0)"),
        start: "| Field | Source, authority and validation | Retention and public output | Failure and required evidence |",
        end: Some("Capture cost is bounded and disclosed: finite fanotify queue and marks,"),
        shape_is_table: true,
        index: 0,
        parts: &[
            "| Field | Source, authority and validation | Retention and public output | Failure and required evidence |",
        ],
        evidence: "loader-pin table",
    },
    // docs/privacy/allowlist-v3.md:2296-2296 [row]
    KeyopsUnitRow {
        id: "v3-i3tab#u01",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: Some("## Learned provider file first loader (v0.7.0)"),
        start: "| Field | Source, authority and validation | Retention and public output | Failure and required evidence |",
        end: Some("Capture cost is bounded and disclosed: finite fanotify queue and marks,"),
        shape_is_table: true,
        index: 1,
        parts: &[
            "| First loading program (`first_loaded_by.exe`) on a learned provider module record | The `/proc/<pid>/exe` link text (readlink, lossy UTF-8) of the process whose `FAN_OPEN` the drain received, where the pid comes from the event pidfd's fdinfo and the read is bracketed by pidfd liveness (not exited before, same pid and not exited after), read at event receipt before the ELF proof. A run-tree-learned file (owned `run` captures, no fanotify) names the same field from the same link, where the pid comes from the proving scan view's retained pidfd instead, bracketed the same way and captured at scan time while the view is held; staging never re-resolves the bare pid. A file a stopped run member maps (the run-tree first-map stop below) names it from that member's own pidfd the same way, while the member is stopped. No pid number is published; no argv, environ, cwd, comm, payload, key, or PIN is read or retained. The exe is program identity only; it proves no operator attestation and no trust. | Public as `first_loaded_by: {exe, exe_unknown_reason, pre_attach_loads}` on the learned module's discovery record, exactly one of exe / reason non-null, plus the distinct-loader opens count before staging. The learned file's own path publishes as the module path (existing module-path disclosure). Files first staged at capture end publish the same record explicitly unattached. | A loader already exited, unreadable, or lost to the bracket reads the finite `loader exe link unreadable` reason and the file still stages. A recycled pid is never named (bracket). Residual: a loader that exec's a different program between the open and the drain's read can be named by its new image; one-shot loaders usually exit first and read unknown. Required evidence: live/exited pidfd-bracket twins, pin-refusal twin, terminal-record twin, and the two-round system cell. |",
        ],
        evidence: "loader-pin table",
    },
    // docs/privacy/allowlist-v3.md:2297-2297 [row]
    KeyopsUnitRow {
        id: "v3-i3tab#u02",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: Some("## Learned provider file first loader (v0.7.0)"),
        start: "| Field | Source, authority and validation | Retention and public output | Failure and required evidence |",
        end: Some("Capture cost is bounded and disclosed: finite fanotify queue and marks,"),
        shape_is_table: true,
        index: 2,
        parts: &[
            "| Foreign-loader mount namespace pin inputs (IMPLEMENTED in v0.7.2) | For every proved loader candidate, the drain reads the loader's `/proc/<pid>/stat` start time and the `/proc/<pid>/ns/mnt` identity at event receipt, bracketed by the event pidfd's liveness (not exited before, same pid and not exited after); the pin keeps the pid number, the start time and the mount namespace, and no pidfd. Staging opens `/proc/<pid>/mountinfo` by number only when the retained table misses the mount, and accepts the lookup only when a re-read of the start time and the mount namespace matches the pin before and after the read, with an exact mount-id match. No other pid fields, argv, environ, cwd, comm, payload, key, or PIN is read or retained. | In memory for the lookup, then dropped; publication: none. | Failure falls back to the first error text; no mount table content, argv, environ, payload, key or PIN reaches output. |",
        ],
        evidence: "loader-pin table",
    },
    // docs/privacy/allowlist-v3.md:2298-2298 [row]
    KeyopsUnitRow {
        id: "v3-i3tab#u03",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: Some("## Learned provider file first loader (v0.7.0)"),
        start: "| Field | Source, authority and validation | Retention and public output | Failure and required evidence |",
        end: Some("Capture cost is bounded and disclosed: finite fanotify queue and marks,"),
        shape_is_table: true,
        index: 3,
        parts: &[
            "| Run-tree first-map stop (owned `run` on its own run cgroup, whatever the pause policy) | A standalone kernel hook on `uprobe_mmap` reads, for a task in the run cgroup other than the owned child, only the new mapping's `VM_EXEC` flag, its address range and its file's superblock device and inode number, and keeps one pending row per stopped member tgid (tgid, that file identity, the hook's monotonic time, the mapping range) plus a bounded clearance table of file identities. Before reading a stopped member, userspace confirms the pinned member is still in the run cgroup tree (its `/proc/<pid>/cgroup` line). It then reads the member's `/proc/<pid>/maps` rows (ranges, permissions, device, inode, path spelling) through its retained pidfd custody, and after them its whole `mountinfo` (bounded at 4 MiB), keeping only the device numbers of FUSE (`fuse`, `fuse.*`, `fuseblk`, `fuseblk.*`) and overlay mounts. A file on a listed FUSE device is not opened (its server may be a stopped member); two FUSE cases are still opened: a neighbor file on an overlay whose layer is FUSE (its row names the overlay device) and a FUSE superblock not mounted in the member's namespace. Each other executable mapped file is opened read-only through `map_files` (with `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`) or, without either or after a failed `map_files` open, by path through the member's root; it is accepted only with the inode number maps printed (or, through `map_files`, the kernel row's), and the stopping mapping only with the kernel row's inode (by path also the one maps printed), matched by exact range and, on another device than the hook's, only on an overlay mount. It runs the same ELF provider proof as file learning, and names `first_loaded_by.exe` from the stopped member's pidfd (row above). A stopped member that cannot be pinned or placed in the run tree is resumed at its 1 s bound (through a fresh pidfd when one opens, else by number), only while its `/proc/<pid>/stat` start time precedes the stop (or, unreadable, while its `cgroup` line does not place it outside). The run's watchdog (a separate `p11scope` process in its own session, outside the run cgroup) reads its own `/proc/self/mountinfo` once at start (whether `/proc` uses `hidepid`), and, only after an observer death, a capture end that left a member it could not resume, or a capture end whose grace-period wait was not proven, the run cgroup tree's `cgroup.procs`, and each listed process's per-task `stat` states and `cgroup` line; it keeps only `CAP_KILL` (plus `CAP_SYS_PTRACE` when `/proc` uses `hidepid`) and sets no-new-privileges, and reports a failed drop under `-v`. At capture end and at a watchdog loss the observer switches the hook off and waits one RCU grace period (an update of a private map-in-map, else `membarrier`) before any table read. No memory content, argv, environ, cwd, comm, payload, key or PIN is read. | Nothing new publishes: a proved provider stages as an ordinary run-learned file with its existing module record and `first_loaded_by`; non-provider files leave only a kernel clearance row (file identity) and counts. Kernel rows and engine state are dropped at capture end; `-v` diagnostics print counts, member PIDs and error text. | Every refusal (table full, signal refused, identity unread, maps or file unreadable) lets the member run unprotected and counts; a row is withdrawn only once its member's resume is certain or the member is proven gone, and a non-member's row is withdrawn untouched. The fixed learned first-use row is filed for: a hold past 1 s from the kernel stop; a refused staging; unreadable maps or mountinfo; an unproven stopping file (also when another mapped file holds the member for its provider); a FUSE-backed mapped file; a move out of the run cgroup; any kernel stop refusal (read at release, after the grace-period wait, or an unreadable counter); a lost watchdog with a held or pending member, or with a stop-staged provider not attached yet. Capture end detaches the hook, waits the grace period and resumes every held member; without a proven wait it reads each member's maps before its resume, yields 20 ms, scans the table again and ends the watchdog by its sweeps (after a lost watchdog no sweep remains: a stop landing after those rescans stays until a manual SIGCONT). An observer death leaves members to the watchdog's SIGCONT sweeps (scheduled up to 1.6 s; a bounded walk of 256 cgroups, depth 8; the direct child is exempt), a start failure ends the watchdog in order, and a lost watchdog disables the stops and resumes every held and pending member at once (an unpinnable one by number, under the same start-time check). Residual: a kill of observer and watchdog together can leave a member stopped (SIGCONT resumes it); a suspended or hung observer keeps a held member stopped until it runs again; the watchdog's sweep also resumes a member stopped on purpose; a job-control shell sees a brief stop of its child; a file a member maps first between its resume and its row's withdrawal is not stopped, and its first-use row can be missed when another stop staged it. Required evidence: non-provider resume, provider hold-until-attach, bound and release twins, the grace-period ordering seam and the unsettled fallback twins (engine tests), the map-in-map wait in the privileged cell, and the live first-child repros. |",
        ],
        evidence: "loader-pin table",
    },
    // README.md:13-19 [para]
    KeyopsUnitRow {
        id: "rm-status#u00",
        class: "R",
        file: "README.md",
        after: None,
        start: "> **Status: v0.7.2** answers \"which application used which key, and how\", with opt-in",
        end: Some("## Install"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "> **Status: v0.7.2** answers \"which application used which key, and how\", with opt-in > live key operations (`inventory --key-operations`) now carrying inferred key families, > opt-in sizes (`--key-sizes`) and creation-template curves, streaming inventory events > (`--event-log -` with `--event-interval`), and a published observer image > (`ghcr.io/mingulov/p11scope:latest`). Read the [known > limitations](CHANGELOG.md#known-limitations) before relying on a capture; > [CHANGELOG.md](CHANGELOG.md#qualification-of-this-release) records what this release was qualified on.",
        ],
        evidence: "README status block",
    },
    // README.md:109-109 [head]
    KeyopsUnitRow {
        id: "rm-reqs#u00",
        class: "R",
        file: "README.md",
        after: None,
        start: "## Requirements",
        end: Some("p11scope sends no telemetry and makes no network connections."),
        shape_is_table: false,
        index: 0,
        parts: &["## Requirements"],
        evidence: "README requirements",
    },
    // README.md:111-111 [bullet]
    KeyopsUnitRow {
        id: "rm-reqs#u01",
        class: "R",
        file: "README.md",
        after: None,
        start: "## Requirements",
        end: Some("p11scope sends no telemetry and makes no network connections."),
        shape_is_table: false,
        index: 1,
        parts: &["- Linux x86-64 with BTF (`/sys/kernel/btf/vmlinux`)."],
        evidence: "README requirements",
    },
    // README.md:112-112 [bullet]
    KeyopsUnitRow {
        id: "rm-reqs#u02",
        class: "R",
        file: "README.md",
        after: None,
        start: "## Requirements",
        end: Some("p11scope sends no telemetry and makes no network connections."),
        shape_is_table: false,
        index: 2,
        parts: &[
            "- Kernel 6.6+ (or a working backport) for live capture. Older kernels can only run scan inventory.",
        ],
        evidence: "README requirements",
    },
    // README.md:113-113 [bullet]
    KeyopsUnitRow {
        id: "rm-reqs#u03",
        class: "R",
        file: "README.md",
        after: None,
        start: "## Requirements",
        end: Some("p11scope sends no telemetry and makes no network connections."),
        shape_is_table: false,
        index: 3,
        parts: &[
            "- Root, or the [documented minimal capability set](docs/usage.md#run-without-sudo) (`CAP_BPF`, `CAP_CHECKPOINT_RESTORE`, `CAP_DAC_READ_SEARCH`, `CAP_PERFMON`, `CAP_SYS_PTRACE`; no `CAP_SYS_ADMIN` on the default lane).",
        ],
        evidence: "README requirements",
    },
    // README.md:95-95 [para]
    KeyopsUnitRow {
        id: "rm-doctor#u00",
        class: "R",
        file: "README.md",
        after: None,
        start: "`doctor` reports host readiness (real captured output; rows vary by host):",
        end: Some("Rows vary by host; `run with -v for details` lists every check."),
        shape_is_table: false,
        index: 0,
        parts: &["`doctor` reports host readiness (real captured output; rows vary by host):"],
        evidence: "README doctor sample caption",
    },
    // README.md:97-102 [para]
    KeyopsUnitRow {
        id: "rm-doctor#u01",
        class: "R",
        file: "README.md",
        after: None,
        start: "`doctor` reports host readiness (real captured output; rows vary by host):",
        end: Some("Rows vary by host; `run with -v for details` lists every check."),
        shape_is_table: false,
        index: 1,
        parts: &[
            "``` Doctor: requested-lane checks passed. verdict: capture available Next: choose --pid <PID> or --cgroup <PATH> to assess a target scope. run with -v for details ```",
        ],
        evidence: "README doctor sample caption",
    },
    // deploy/k8s/README.md:290-299 [para]
    KeyopsUnitRow {
        id: "k8s-podnote#u00",
        class: "A",
        file: "deploy/k8s/README.md",
        after: None,
        start: "**Read-only root**: the root filesystem is read-only; the only writable path",
        end: Some("Resources: requests 50m CPU / 128 Mi, limits 1 CPU / 768 Mi. Every capture"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "**Read-only root**: the root filesystem is read-only; the only writable path is the `scratch` emptyDir at `/tmp` (capped at 256 Mi by `sizeLimit`; the kubelet evicts the pod past it), so captures write `-o /tmp/<name>`. Kubelet creates that mount 0777 without the sticky bit, which the observer's output trust check refuses; `k8s-profile-entry.sh` restores 1777 first. If `-o` cannot be committed, the finished report is rescued to the per-user recovery directory on the container's writable layer (`/var/tmp/p11scope-recovered-<euid>/`), not to `kubectl logs` (the stdout rescue fires only if that save also fails); copy it out before the pod exits.",
        ],
        evidence: "k8s recovery-dir pod note",
    },
    // docs/privacy/allowlist-v3.md:118-122 [para]
    KeyopsUnitRow {
        id: "v3-hdrstatus#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "Apart from the sections whose own status asserts implementation, approval, or reviewed or qualified implementation,",
        end: Some("Their existing exclusions are unchanged except the opt-in operation-length"),
        shape_is_table: false,
        index: 0,
        parts: &[
            "Apart from the sections whose own status asserts implementation, approval, or reviewed or qualified implementation, this document does not enable capture, describe implemented fields, or qualify a release. The implemented contracts remain [v1](allowlist-v1.md) and [v2](allowlist-v2.md), whose bytes are unchanged.",
        ],
        evidence: "v3 header disclaimer sentence",
    },
    // docs/privacy/allowlist-v3.md:559-559 [head]
    KeyopsUnitRow {
        id: "v3-stagea#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Stage A continuity witness (Task 3; IMPLEMENTED addendum)",
        end: Some("Kernel-side state, owned by the exact observer:"),
        shape_is_table: false,
        index: 0,
        parts: &["## Stage A continuity witness (Task 3; IMPLEMENTED addendum)"],
        evidence: "Stage A implemented status",
    },
    // docs/privacy/allowlist-v3.md:561-567 [para]
    KeyopsUnitRow {
        id: "v3-stagea#u01",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Stage A continuity witness (Task 3; IMPLEMENTED addendum)",
        end: Some("Kernel-side state, owned by the exact observer:"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "This addendum is additive and IMPLEMENTED: the hooks are built into the wide Detailed objects, gated by the program classifier, and consumed by instance attach. It names the only new state the Task 3 Stage A continuity mechanism keeps. It does not enable any semantic field above; it only supplies the private load-instance authority that \"Instance, session and object lifetime\" requires. v1 and v2 are unchanged.",
        ],
        evidence: "Stage A implemented status",
    },
    // docs/privacy/allowlist-v3.md:846-846 [head]
    KeyopsUnitRow {
        id: "v3-invcaller#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Inventory caller identity (owner ruling FB-PRIV)",
        end: Some("## Unidentified caller host pids (owner ruling 2026-11-07)"),
        shape_is_table: false,
        index: 0,
        parts: &["## Inventory caller identity (owner ruling FB-PRIV)"],
        evidence: "caller identity implemented status",
    },
    // docs/privacy/allowlist-v3.md:848-851 [para]
    KeyopsUnitRow {
        id: "v3-invcaller#u01",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Inventory caller identity (owner ruling FB-PRIV)",
        end: Some("## Unidentified caller host pids (owner ruling 2026-11-07)"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "**Status: IMPLEMENTED in v0.2.0 by owner ruling FB-PRIV (2026-10-03).** It adds no capture: every field comes from `/proc` reads the inventory scan lane already makes, and it changes no v1/v2 exclusion (trace, profile and inspect outputs are untouched).",
        ],
        evidence: "caller identity implemented status",
    },
    // docs/privacy/allowlist-v3.md:853-855 [para]
    KeyopsUnitRow {
        id: "v3-invcaller#u02",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Inventory caller identity (owner ruling FB-PRIV)",
        end: Some("## Unidentified caller host pids (owner ruling 2026-11-07)"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "| Field | Source, authority and validation | Retention and public output | Failure and required evidence | | --- | --- | --- | --- | | Inventory caller `pid`, `start_time`, `image.exe` (`dev`, `ino`, `mtime_secs`, `mtime_nanos`, `path`) | `/proc/<pid>/stat` starttime and the `/proc/<pid>/exe` link (readlink plus stat) of a process whose maps hold an admitted provider object, read by the scan lane at admission and revalidation. No `cmdline`, `environ`, argument or memory read, and no retained or published `comm` (start-time sampling reads the whole stat line and parses around the comm field, discarding it). The native lane publishes a kernel tgid only for unidentified caller images (row below): CALLER_USE rows bind through a pidfd TASK_COOKIE query, and a bound row's kernel tgid is never published. | Public per caller incarnation in `p11scope/inventory/v1` (`callers[]`), the inventory event stream's caller records, and the inventory dashboard/pager. PIDs are in the observer's `/proc` numbering (`pid_namespace`). `gaps[].pid` repeats the `/proc` pid of the caller or admission subject a gap names; no native witness gap carries a row's kernel tgid. | An unreadable value is `null`, never guessed. The path is the exe link observed at admission, not identity: incarnation identity is the pidfd/start-time pin plus `dev`/`ino`/`mtime`. Documented in [inventory v1](../schema/inventory-v1.md#privacy). |",
        ],
        evidence: "caller identity implemented status",
    },
    // docs/privacy/allowlist-v3.md:2541-2541 [head]
    KeyopsUnitRow {
        id: "v3-observerenv#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Observer environment evidence (v0.7.2)",
        end: Some("## Internal routing reads (v0.7.2)"),
        shape_is_table: false,
        index: 0,
        parts: &["## Observer environment evidence (v0.7.2)"],
        evidence: "observer env evidence row",
    },
    // docs/privacy/allowlist-v3.md:2543-2544 [para]
    KeyopsUnitRow {
        id: "v3-observerenv#u01",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Observer environment evidence (v0.7.2)",
        end: Some("## Internal routing reads (v0.7.2)"),
        shape_is_table: false,
        index: 1,
        parts: &[
            "**Status: documented in v0.7.2.** The observer records its own operator switches in run evidence. No target environ is ever read.",
        ],
        evidence: "observer env evidence row",
    },
    // docs/privacy/allowlist-v3.md:2546-2548 [para]
    KeyopsUnitRow {
        id: "v3-observerenv#u02",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Observer environment evidence (v0.7.2)",
        end: Some("## Internal routing reads (v0.7.2)"),
        shape_is_table: false,
        index: 2,
        parts: &[
            "| Field | Source, authority and validation | Retention and public output | Failure and required evidence | | --- | --- | --- | --- | | Observer switches (`evidence.p11scope_env`) | The observer's own process environment, read at evidence assembly: `P11SCOPE_BROAD_ADMIT` (experiment-only broad provider admission; anything but exactly `1` keeps the narrow default), `P11SCOPE_LOADER_ENV_SANITIZED` (discover loader-environment marker; a forged value is rejected, never trusted), `P11SCOPE_DISABLE_FILE_LEARNING` (disables kernel file-open learning under `--system`; exactly `1` disables it, anything else keeps learning on). No target environ read. | Published verbatim as `{name, effect, value}` per switch (`value` null when unset or empty); a finite-state (unset / `1` / other) output comes later. | Unset or empty reads null. |",
        ],
        evidence: "observer env evidence row",
    },
    // docs/privacy/allowlist-v3.md:2550-2550 [head]
    KeyopsUnitRow {
        id: "v3-routing#u00",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Internal routing reads (v0.7.2)",
        end: None,
        shape_is_table: false,
        index: 0,
        parts: &["## Internal routing reads (v0.7.2)"],
        evidence: "internal routing reads row",
    },
    // docs/privacy/allowlist-v3.md:2552-2553 [para]
    KeyopsUnitRow {
        id: "v3-routing#u01",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Internal routing reads (v0.7.2)",
        end: None,
        shape_is_table: false,
        index: 1,
        parts: &[
            "**Status: documented in v0.7.2.** These reads route internal decisions; no target content publishes from them.",
        ],
        evidence: "internal routing reads row",
    },
    // docs/privacy/allowlist-v3.md:2555-2557 [para]
    KeyopsUnitRow {
        id: "v3-routing#u02",
        class: "P",
        file: "docs/privacy/allowlist-v3.md",
        after: None,
        start: "## Internal routing reads (v0.7.2)",
        end: None,
        shape_is_table: false,
        index: 2,
        parts: &[
            "| Field | Source, authority and validation | Retention and public output | Failure and required evidence | | --- | --- | --- | --- | | Status fields, own label, mem probe | `/proc/<pid>/status` `Seccomp:`/`Seccomp_filters:` (target) and the observer's own `/proc/self` and `/proc/thread-self` status for the uretprobe hazard verdict; `NSpid:` parsed for namespace-aware pid mapping; `Tgid:` from `/proc/<pid>/status` for the fallback pin; the observer's own AppArmor label (`/proc/self/attr/apparmor/current`, else `/proc/self/attr/current`); `/proc/<pid>/mem` opened, never read, as an access probe. | Verdicts, mappings and pins stay internal. The observer's own label appears in the confinement gap reason and the same one-time stderr warning on confined hosts; counts ride gap reasons. | Unreadable inputs fail open to unknown with a named gap. |",
        ],
        evidence: "internal routing reads row",
    },
];
struct KeyopsForbiddenRow {
    id: &'static str,
    text: &'static str,
    evidence: &'static str,
}
const KEYOPS_FORBIDDEN: &[KeyopsForbiddenRow] = &[
    KeyopsForbiddenRow {
        id: "N00",
        text: "status: proposed row; records the owner ruling of 2026-10-03. it adds no capture: every field comes from /proc reads the inventory scan lane already makes, and it changes no v1/v2 exclusion (trace, profile and inspect outputs are untouched).",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N01",
        text: "caller, incarnation and pair state stays bounded: a proven-exited caller row is retired only after a published presentation rendered it, into the exact budgets.callers.retired aggregate; rows that carried attributed calls fold their edges and instances into the exact per-module modules[].departed_use aggregate first (every count summed, every function/rv breakdown unioned, every folded caller named up to the shared identity bounds), counted in budgets.callers.retired_with_calls, so churn alone never fills the 4096-caller budget.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N02",
        text: "the stop-time scan gap now says processes missed by the latest scan rather than processes missed by every scan; the detail explains that the processes were live at stop but absent from the latest completed pass.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N03",
        text: "a caller whose process is proven exited or exec-retired keeps its row until a published presentation has rendered it; the coordinator then folds the row into the exact budgets.callers.retired aggregate (additive within v1) and removes it; rows that carried attributed calls fold their edges and instances into the per-module departed_use aggregate first (v0.7.2; counted in budgets.callers.retired_with_calls), so a busy host never fills the caller budget with churn.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N04",
        text: "a run member other than the command you named is briefly stopped the first time it maps an executable file the capture has not seen, under every pause policy; the observer proves the file, attaches a provider's probes, and resumes it before that file's code runs, so even a descendant that cold-loads the provider is caught.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N05",
        text: "exited callers > fold into exact aggregates, reports survive more output failures, and > several key-operation loss paths are named more precisely.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N06",
        text: "exited callers fold into exact aggregates, reports survive more output failures, and several key-operation loss paths are named more precisely.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N07",
        text: "fixed in 0.7.2: run, inventory --cgroup and inventory --system captures no longer drop attached providers when processes turn over, so calls no longer go missing without a gap row.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N08",
        text: "folded edges keep the class the fold classified from their frozen exited state, so both totals stay exact across the fold.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N09",
        text: "hkdf (ckk_hkdf, value lengths 12/48) and edwards/montgomery (ec_edwards/ec_montgomery with ed25519/ed448/x25519/x448) keys label without a query; versions 1–5 stay frozen and byte-stable.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N10",
        text: "observer memory still grows slowly with process churn, even though exited callers fold into exact per-module aggregates.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N11",
        text: "shipped in 0.7.2 and no longer planned: bounded inventory-observer caller memory on long busy-host captures — exited callers fold into exact per-module aggregates (named identities, exact counts) instead of holding retained slots, so retained callers stay bounded instead of climbing toward the caller refusal.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N12",
        text: "since 0.7.2 the inventory observer bounds the caller rows it retains on long captures: exited callers fold into exact per-module aggregates instead of holding their rows open.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N13",
        text: "text gains parenthetical tallies plus -v per-row lines, cbom qualification counts inferred use without reading inferred facts, and versions 1–6 stay frozen and byte-stable.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N14",
        text: "the event stream keeps its shape but its edge and instance keys are a superset of the final snapshot (every folded row streamed at least once); the missing keys count exactly into budgets.edges.folded and budgets.instances.folded.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N15",
        text: "the pid is used only through the held pidfd bracket; no pid number is published.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N16",
        text: "the streamed keys are then a superset of the snapshot, and the missing keys count exactly into budgets.edges.folded — never silently lost.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N17",
        text: "the streamed keys are then a superset of the snapshot, and the missing keys count exactly into budgets.instances.folded — never silently lost.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N18",
        text: "then the subset refuses with incomplete_provider, the summary reads key operations: <file>'s function table cannot be verified without --manifest; rerun with --manifest (naming the provider by its file name; with zero or several modules the line stays generic, provider function tables ...), and per-key rows need a rerun with --manifest <manifest.json>.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N19",
        text: "this shape is also named ki-v072-proxy-phantom-inflight in the proxy outer-layer judge.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N20",
        text: "version 8 is taken by the separate provider-information section; versions 1–7 stay frozen and byte-stable.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N21",
        text: "with the opt-in but a refused semantic subset (unverifiable scan tables, see above), it names the rerun instead: key operations: <file>'s function table cannot be verified without --manifest; rerun with --manifest (with zero or several modules the line stays generic, provider function tables ...); when the refusal happens on the manifest path, it instead reads key operations: <file>'s function table cannot be verified from the supplied --manifest inputs; check the manifest.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N22",
        text: "with the pause armed (the default), descendants are stopped too, but only briefly: the first time a member of the run cgroup maps an executable file the capture has not seen, the kernel stops it (sigstop) before it runs that file's code.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N23",
        text: "--pause never still does not pause the command you name, but it no longer disables these descendant first-map stops.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N24",
        text: "callers[] carries only retained (live) incarnations: a caller whose process provably exited or exec-retired keeps its row until a published presentation has rendered it, then the row leaves callers[] and its edges and instances leave edges[], instances[] and semantic_edges[], folding into the new per-module departed_use aggregate (exact counts, mechanism rows in the edge-row shape, and named identities up to the documented bounds).",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N25",
        text: "departed_use (v0.7.2) is null, or this module's exact aggregate of folded departed callers: proven-exited caller rows whose edges and instances left the snapshot after a presentation rendered them.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N26",
        text: "first_ns is the earliest fold instant, callers/edges the folded rows, entries the exact sums (count, saturated and in_flight rows, first_min_ns/last_max_ns bounds, logical/forwarding split as classified at the fold, per-observation counts and the coverage distribution with its instant bounds), mapping the state/evidence distributions with interruptions, instant bounds and the bounded distinct-reason set (reasons_overflow past 32), semantics.labels the per-label counts, mechanisms one row per folded mechanism id in the edge-row shape (calls/errors summed, operation categories unioned, recency maxed, function/return provenance unioned under the live per-edge bounds with truncated ored; null while no folded row held one), mechanisms_overflow the rows past the 256-per-module / 4096 run-wide bounds (their calls and errors still folded), operations the edge keys summed with the settlement accounted (settled_machines/pending/detached/ open end here; settled_active keeps the machines' category/state distribution under a 64-row bound with its overflow; null while no folded row held claims), instances the folded load lifetimes (state distribution, settled_live rows torn down at the fold, reason distribution, instant bounds, api-return sums, lossy rows and loss reasons), and identities the folded callers' named rows (caller/pid/start_time/incarnation/exe/authority/ lifecycle/lifecycle_reason/instants/exec_observed/ metadata_status) up to the 4096-per-module / 16384 run-wide bounds (identities_saturated, identities_dropped past them).",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N27",
        text: "v0.7.2 names more of the keys behind observed calls, folds exited callers into exact aggregates, and discloses key-operation loss more precisely.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
    KeyopsForbiddenRow {
        id: "N28",
        text: "run-tree first-map stop (owned run with the pause chain armed on its own run cgroup) a standalone kernel hook on uprobe_mmap reads, for a task in the run cgroup other than the owned child, only the new mapping's vm_exec flag, its address range and its file's superblock device and inode number, and keeps one pending row per stopped member tgid (tgid, that file identity, the hook's monotonic time, the mapping range) plus a bounded clearance table of file identities.",
        evidence: "false claim removed by the lane (fix4 base); must not return anywhere",
    },
];
struct KeyopsProducer {
    file: &'static str,
    anchor_trimmed: &'static str,
    ordinal: usize,
}
struct KeyopsQuoteRow {
    id: &'static str,
    producer: KeyopsProducer,
    from: &'static str,
    to: &'static str,
    doc_quote: &'static str,
    evidence: &'static str,
}
const KEYOPS_QUOTES: &[KeyopsQuoteRow] = &[
    KeyopsQuoteRow {
        id: "Q-refused-plain",
        producer: KeyopsProducer {
            file: "src/inventory/present.rs",
            anchor_trimmed: "\"key operations: the function table of {path} cannot be verified \\",
            ordinal: 2,
        },
        from: "{path}",
        to: "<path>",
        doc_quote: Q_REFUSED_PLAIN,
        evidence: "emitted producer string; doc side pinned by scope rows via Q_REFUSED_PLAIN",
    },
    KeyopsQuoteRow {
        id: "Q-refused-manifest",
        producer: KeyopsProducer {
            file: "src/inventory/present.rs",
            anchor_trimmed: "\"key operations: the function table of {path} cannot be verified \\",
            ordinal: 1,
        },
        from: "{path}",
        to: "<path>",
        doc_quote: Q_REFUSED_MANIFEST,
        evidence: "emitted producer string; doc side pinned by scope rows via Q_REFUSED_MANIFEST",
    },
    KeyopsQuoteRow {
        id: "Q-manifest",
        producer: KeyopsProducer {
            file: "src/inventory/present.rs",
            anchor_trimmed: "\"key operations: requested, but per-key tracking needs --manifest\"",
            ordinal: 1,
        },
        from: "",
        to: "",
        doc_quote: Q_MANIFEST_NEEDS,
        evidence: "emitted producer string; doc side pinned by scope rows via Q_MANIFEST_NEEDS",
    },
    KeyopsQuoteRow {
        id: "Q-retire",
        producer: KeyopsProducer {
            file: "src/render.rs",
            anchor_trimmed: "pub(crate) const COVERAGE_RETIRED_REASON: &str =",
            ordinal: 1,
        },
        from: "",
        to: "",
        doc_quote: Q_RETIRE_REASON,
        evidence: "emitted producer string; doc side pinned by scope rows via Q_RETIRE_REASON",
    },
    KeyopsQuoteRow {
        id: "Q-paranoid",
        producer: KeyopsProducer {
            file: "src/doctor.rs",
            anchor_trimmed: "\"{v} - uprobe-multi links are not gated; this process holds \\",
            ordinal: 1,
        },
        from: "{v}",
        to: "4",
        doc_quote: Q_PARANOID_REASON,
        evidence: "emitted producer string; doc side pinned by scope rows via Q_PARANOID_REASON",
    },
];
struct KeyopsProducerRow {
    id: &'static str,
    producer: KeyopsProducer,
    expected: &'static str,
    evidence: &'static str,
}
const KEYOPS_PRODUCERS: &[KeyopsProducerRow] = &[
    KeyopsProducerRow {
        id: "P-refused-generic-manifest",
        producer: KeyopsProducer {
            file: "src/inventory/present.rs",
            anchor_trimmed: "\"key operations: provider function tables cannot be verified \\",
            ordinal: 1,
        },
        expected: "key operations: provider function tables cannot be verified from the supplied --manifest inputs; check the manifest",
        evidence: "generic manifest variant",
    },
    KeyopsProducerRow {
        id: "P-refused-generic-plain",
        producer: KeyopsProducer {
            file: "src/inventory/present.rs",
            anchor_trimmed: "\"key operations: provider function tables cannot be verified \\",
            ordinal: 2,
        },
        expected: "key operations: provider function tables cannot be verified without --manifest; rerun with --manifest",
        evidence: "generic plain variant",
    },
    KeyopsProducerRow {
        id: "P-scan-missed",
        producer: KeyopsProducer {
            file: "src/discovery/inventory_coordinator.rs",
            anchor_trimmed: "\"processes missed by every scan\".into(),",
            ordinal: 1,
        },
        expected: "processes missed by every scan",
        evidence: "stop-time gap subject",
    },
    KeyopsProducerRow {
        id: "P-scan-detail",
        producer: KeyopsProducer {
            file: "src/discovery/inventory_coordinator.rs",
            anchor_trimmed: "\"{} process(es) live at stop were never enumerated by a completed pass; their provider mappings are unknown ({pids})\",",
            ordinal: 1,
        },
        expected: "{} process(es) live at stop were never enumerated by a completed pass; their provider mappings are unknown ({pids})",
        evidence: "stop-time gap detail",
    },
];
struct KeyopsLineRow {
    id: &'static str,
    file: &'static str,
    after_trimmed: Option<&'static str>,
    end_trimmed: Option<&'static str>,
    line_trimmed: &'static str,
    evidence: &'static str,
}
const KEYOPS_LINES: &[KeyopsLineRow] = &[
    KeyopsLineRow {
        id: "L-hook-common",
        file: "src/cli.rs",
        after_trimmed: Some("fn capture_option("),
        end_trimmed: None,
        line_trimmed: "\"--hook-symbol\" => add_hook(&mut common.hooks, args)?,",
        evidence: "profile/trace/run share capture_option",
    },
    KeyopsLineRow {
        id: "L-hook-inspect",
        file: "src/cli.rs",
        after_trimmed: Some(
            "fn parse_inspect(mut args: impl Iterator<Item = OsString>) -> Result<InspectArgs, CliError> {",
        ),
        end_trimmed: Some("fn parse_inventory_diff("),
        line_trimmed: "\"--hook-symbol\" => add_hook(&mut hooks, &mut args)?,",
        evidence: "inspect parses its own",
    },
    KeyopsLineRow {
        id: "L-hook-inventory",
        file: "src/cli.rs",
        after_trimmed: Some(
            "fn parse_inventory(mut args: impl Iterator<Item = OsString>) -> Result<InventoryArgs, CliError> {",
        ),
        end_trimmed: Some(
            "fn parse_doctor(mut args: impl Iterator<Item = OsString>) -> Result<DoctorArgs, CliError> {",
        ),
        line_trimmed: "\"--hook-symbol\" => add_hook(&mut hooks, &mut args)?,",
        evidence: "inventory parses its own",
    },
];
struct KeyopsHelpRow {
    id: &'static str,
    argv: &'static [&'static str],
    expected_stdout: &'static str,
    evidence: &'static str,
}
const KEYOPS_HELP: &[KeyopsHelpRow] = &[
    KeyopsHelpRow { id: "H-top", argv: &["--help"], evidence: "top-level help",
        expected_stdout: concat!(
            "p11scope observes PKCS#11 provider use without changing the target.
",
            "
",
            "Choose a task:
",
            "  doctor: check host and target readiness before capture.
",
            "  inspect: list mapped providers; mapping is not evidence of calls.
",
            "  profile: summarize aggregate completed calls and latency.
",
            "  trace: show completed call events.
",
            "  run: start and observe your own command after --.
",
            "  inventory: separate mapped modules from observed usage entries.
",
            "  inventory diff: compare two saved inventory files offline.
",
            "  inventory cbom: export a saved file as CycloneDX CBOM offline.
",
            "Use p11scope <command> --help for examples and mode-specific guidance.
",
            "
",
            "usage:
",
            "  p11scope --version
",
            "  p11scope help [command]
",
            "  p11scope profile [--pid <n> | --cgroup <path> | --system] [--mode profile|metrics] [--duration <...>] [-o <out.json>] [-v] [--quiet]
",
            "  p11scope trace [--pid <n> | --cgroup <path> | --system] [--duration <...>] [--max-events <n>] [-o <out.file>] [-v] [--quiet]
",
            "  p11scope run [--mode profile|metrics | --trace] [--pause never|auto|always] [--user <name|uid>] [-o <out>] [-v] [--quiet] -- CMD [ARGS...]
",
            "  p11scope inspect --pid <n> [--json] [-v] [--quiet]
",
            "  p11scope inspect --system [--json] [-v] [--quiet]
",
            "  p11scope inventory --pid <n> [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
",
            "  p11scope inventory --cgroup <path> [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
",
            "  p11scope inventory --system [--capture auto|scan|native] [--manifest <m.json>]... [--duration <...>] [--json] [-v] [--quiet] [-o <out.json>]
",
            "  p11scope inventory diff BEFORE.json AFTER.json [--json] [-o DIFF.json] [-v] [--quiet]
",
            "  p11scope inventory cbom INPUT.json [--json] [-o OUT.cdx.json] [-v] [--quiet]
",
            "  p11scope doctor [--pid <n>] [--cgroup <path>] [--extra-strict] [-v] [--quiet]
",
            "  p11scope-discover --module <provider.so> [-o <manifest.json>] [--isolation trusted|isolated]   (offline helper; executes provider code)
",
            "
",
            "discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file.
",
            "Live capture needs root; inspect, inventory diff, inventory cbom and inventory --capture scan do not.
",
            "Default text output is concise: the main results, one coverage line, and a hint. -v, --verbose shows full detail; --quiet prints only the summary head.
",
            "Complete output: --json on inspect/inventory (incl. inventory diff, cbom); -o FILE on profile/run/inventory; trace streams text to -o FILE or -o -; inventory streams --event-log; doctor is text-only.
",
            "--help and --version also answer to -h and -V.
",
            "Environment (advanced; normally unset): P11SCOPE_BROAD_ADMIT, P11SCOPE_LOADER_ENV_SANITIZED, P11SCOPE_DISABLE_FILE_LEARNING; docs/usage.md documents every P11SCOPE_* input.
",
            "
",
            "examples:
",
            "  sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L
",
            "  sudo p11scope profile --pid 4242 --duration 30s -o profile.json
",
            "  sudo p11scope inventory --system --duration 30s
",
            "
",
            "exit codes: 0 ok; 1 the command failed; 2 wrong arguments. run exits with its command's status.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-profile", argv: &["profile", "--help"], evidence: "profile help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope profile [--pid <n> | --cgroup <path> | --system] [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--mode profile|metrics] [--counter-mode counts|timestamps|latency] [--select-endpoint <FUNCTION>] [--duration <30|30s|5m|1h>] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--hook-symbol <NAME[:functionlist|interfacelist|interface]>]...
",
            "                   [--unsafe-unvalidated-metadata]
",
            "                   [--allow-uretprobe-on-confined-target]
",
            "                   [--track-short-lived]
",
            "                   [--ring-bytes <n[K|M]>] [--drain-interval-ms <n>]
",
            "                   [--attach-backend auto|multi|singles]
",
            "                   [--max-scan-pids <n>]
",
            "                   [-v] [--quiet]
",
            "
",
            "examples (4242 is an example PID, not a detected target):
",
            "  p11scope profile --pid 4242 --duration 30s -o profile.json
",
            "  p11scope profile --system --mode metrics --duration 30s -o metrics.json
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--ring-bytes <n[K|M]> sizes the capture's EVENTS ring (default 32M, 4M with --mode metrics, which writes no per-call records; 4K..64M, a power of two; one ring per capture, held as locked kernel memory). If a report counts lost events under very heavy call rates, raise it up to 64M.
",
            "--manifest is explicit operator attestation of exact accepted function-name/offset claims; matching a digest is not attestation. Claims are checked against the scan when possible.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads, using offsets already proven from the file or a manifest. It is not a scan filter (that is --module) and carries no function claims (that is --manifest).
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "scan-only discovery names functions from the standard table without confirming them; aggregate counts/RVs/latency remain available. Scanning continues for the life of the capture, not just at attach.
",
            "Provider identity is pinned by SHA-256 at attach and checked for in-place change during capture.
",
            "Aggregate across the selected scope; counts are not per application.
",
            "--mode metrics is the lighter maps-only profile mode; metrics is not a subcommand.
",
            "--counter-mode counts|timestamps|latency selects the metrics measurement for profile or run with --mode metrics.
",
            "counts reports calls and errors without timing; timestamps adds total and max call time; latency adds a latency histogram.
",
            "Omit --counter-mode to keep existing metrics behavior. Selections can refuse with a named reason, including on kernels without bpf_loop helper support, on builds without counter objects, past the mode's endpoint ceiling, and where the kernel verifier rejects the counter programs.
",
            "--select-endpoint <FUNCTION> with --mode metrics and --counter-mode names one endpoint for full
",
            "detail while aggregate counters continue; the name must match exactly one watched function (narrow with --module if it matches several), once at
",
            "start (a provider loaded after start needs --prearm-module <provider.so>). The detail is the function's
",
            "own counter values between selection and close; an exec of the watched process in between withholds it with a named
",
            "reason, a leader exit that is the last lifecycle record ends the window cleanly, and
",
            "--cgroup/--system refuse by name.
",
            "The selection attempt is recorded in the report; aggregate and detail counts are never summed.
",
            "Exactly one of --pid, --cgroup, or --system is required; --cgroup includes descendants.
",
            "--track-short-lived also records exec-time detail (extra detail; default off): the kernel records exec-time
",
            "executable identity for grouping by linkage.
",
            "Refused beside --counter-mode: it arms Detailed captures only.
",
            "On --cgroup/--system captures it groups unmatched exits by linkage; on --pid it groups the target's own execs.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture needs root and usable uprobe_multi host capability (normally Linux 6.6+).
",
            "Ctrl-C or SIGTERM ends capture cleanly and writes the final -o report.
",
            "--output-owner UID[:GID] trusts -o directories owned by UID and hands the report to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o.
",
            "Default text output is concise: totals, coverage, and the function and mechanism tables. -v, --verbose adds every gap and reason, Evidence, and timing plus informational stderr notes. --quiet prints only the totals and coverage. Evidence counts probes: one entry and one return probe per watched function, so probes run at twice functions.
",
            "exit codes: 0 ok (partial results still exit 0); 1 capture failed; 2 wrong arguments.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-trace", argv: &["trace", "--help"], evidence: "trace help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope trace   [same scope and discovery options] [--duration <...>] [--max-events <n>] [-o <out.file>] [--output-owner <UID[:GID]>]
",
            "                   [--ring-bytes <n[K|M]>] [--drain-interval-ms <n>]
",
            "                   [--attach-backend auto|multi|singles]
",
            "                   [--hook-symbol <NAME[:functionlist|interfacelist|interface]>]...
",
            "                   [--unsafe-unvalidated-metadata]
",
            "                   [--allow-uretprobe-on-confined-target]
",
            "                   [--track-short-lived]
",
            "                   [--max-scan-pids <n>]
",
            "                   [-v] [--quiet]
",
            "
",
            "example (4242 is an example PID, not a detected target):
",
            "  p11scope trace --pid 4242 --duration 10s --max-events 1000
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--ring-bytes <n[K|M]> sizes the capture's EVENTS ring (default 32M; 4K..64M, a power of two; one ring per capture, held as locked kernel memory). If a report counts lost events under very heavy call rates, raise it up to 64M.
",
            "--manifest is explicit operator attestation of exact accepted function-name/offset claims; matching a digest is not attestation. Claims are checked against the scan when possible.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads, using offsets already proven from the file or a manifest. It is not a scan filter (that is --module) and carries no function claims (that is --manifest).
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "scan-only discovery names functions from the standard table without confirming them; aggregate counts/RVs/latency remain available. Scanning continues for the life of the capture, not just at attach.
",
            "Provider identity is pinned by SHA-256 at attach and checked for in-place change during capture.
",
            "Trace reports completed call events; PID/TID are diagnostic identifiers.
",
            "Executable names require verified event-image evidence; missing identity stays unknown.
",
            "Exactly one of --pid, --cgroup, or --system is required; --cgroup includes descendants.
",
            "--track-short-lived also records exec-time detail (extra detail; default off): the kernel records exec-time
",
            "executable identity for grouping by linkage.
",
            "On --cgroup/--system captures it groups unmatched exits by linkage; on --pid it groups the target's own execs.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture needs root and usable uprobe_multi host capability (normally Linux 6.6+).
",
            "Without --max-events, trace stops at a 10,000,000-event default cap; TRUNCATED names the effective cap.
",
            "-o copies the trace to a file; -o - uses stdout only.
",
            "--output-owner UID[:GID] trusts -o directories owned by UID and hands the report to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o.
",
            "Ctrl-C or SIGTERM ends capture cleanly.
",
            "Trace events print the same at every verbosity; -v, --verbose additionally shows informational stderr notes (discovery, timing) and restores the EVIDENCE record on stdout.
",
            "exit codes: 0 ok (partial results still exit 0); 1 capture failed; 2 wrong arguments.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-run", argv: &["run", "--help"], evidence: "run help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope run     [same discovery options] [--mode profile|metrics | --trace [--max-events <n>]] [--counter-mode counts|timestamps|latency] [--select-endpoint <FUNCTION>] [--duration <...>]
",
            "                   [-o <out>] [--output-owner <UID[:GID]>] [--pause never|auto|always] [--kill-on-timeout] [--user <name|uid>]
",
            "                   [--hook-symbol <NAME[:functionlist|interfacelist|interface]>]...
",
            "                   [--unsafe-unvalidated-metadata]
",
            "                   [--allow-uretprobe-on-confined-target]
",
            "                   [--max-scan-pids <n>]
",
            "                   [--attach-backend auto|multi|singles]
",
            "                   [--track-short-lived]
",
            "                   [--ring-bytes <n[K|M]>] [--drain-interval-ms <n>] [-v] [--quiet] -- CMD [ARGS...]
",
            "
",
            "example:
",
            "  sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so -L  # Debian/Ubuntu
",
            "  sudo p11scope run --pause auto -- pkcs11-tool --module /usr/lib64/pkcs11/libsofthsm2.so -L  # Fedora/RHEL
",
            "  sudo p11scope run --pause auto --user alice -- pkcs11-tool --module ... -L
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--ring-bytes <n[K|M]> sizes the capture's EVENTS ring (default 32M, 4M with --mode metrics, which writes no per-call records; 4K..64M, a power of two; one ring per capture, held as locked kernel memory). If a report counts lost events under very heavy call rates, raise it up to 64M.
",
            "--manifest is explicit operator attestation of exact accepted function-name/offset claims; matching a digest is not attestation. Claims are checked against the scan when possible.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads, using offsets already proven from the file or a manifest. It is not a scan filter (that is --module) and carries no function claims (that is --manifest).
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "scan-only discovery names functions from the standard table without confirming them; aggregate counts/RVs/latency remain available. Scanning continues for the life of the capture, not just at attach.
",
            "Provider identity is pinned by SHA-256 at attach and checked for in-place change during capture.
",
            "run starts CMD itself and captures the command with its child processes; it takes no --pid/--cgroup/--system.
",
            "Without permission to create its cgroup, run observes only CMD itself and names the gap in the report.
",
            "Everything after -- belongs to CMD, including its flags and non-UTF-8 arguments.
",
            "CMD inherits the observer's environment unchanged, except SUDO_* and P11SCOPE_* (named on stderr under -v when withheld).
",
            "Under sudo the child runs as the invoker with the invoker's groups and HOME/USER/LOGNAME/SHELL from the passwd entry (plus XDG_RUNTIME_DIR when /run/user/<uid> is the invoker's own); -v prints the restored identity.
",
            "Profile and metrics counts are aggregate, not per application; --trace selects completed events.
",
            "--max-events <n> caps the streamed events with --trace (TRUNCATED names the effective cap); profile and metrics runs refuse it.
",
            "--counter-mode counts|timestamps|latency selects the metrics measurement for profile or run with --mode metrics.
",
            "counts reports calls and errors without timing; timestamps adds total and max call time; latency adds a latency histogram.
",
            "Omit --counter-mode to keep existing metrics behavior. Selections can refuse with a named reason, including on kernels without bpf_loop helper support, on builds without counter objects, past the mode's endpoint ceiling, and where the kernel verifier rejects the counter programs.
",
            "--select-endpoint <FUNCTION> with --mode metrics and --counter-mode names one endpoint for full
",
            "detail while aggregate counters continue; the name must match exactly one watched function (narrow with --module if it matches several), once at
",
            "start (a provider loaded after start needs --prearm-module <provider.so>; with run it is usually
",
            "required). The detail is the function's own counter values between selection and close; an exec of the owned child in between withholds it with a named reason
",
            "while a leader exit that is the last lifecycle record ends the window cleanly.
",
            "The selection attempt is recorded in the report; aggregate and detail counts are never summed.
",
            "--pause auto (default) pauses only when the child would load unobserved; never does not pause the child (for runs that must not delay it) though its descendants still stop at their first map of an unseen executable; always pauses on every load.
",
            "--kill-on-timeout ends the child when --duration expires instead of leaving it running.
",
            "--track-short-lived also records exec-time detail (extra detail; default off): the kernel records exec-time
",
            "executable identity and the child's own execs are grouped by linkage.
",
            "Refused beside --counter-mode: it arms Detailed captures only.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture needs root and usable uprobe_multi host capability (normally Linux 6.6+).
",
            "Ctrl-C or SIGTERM ends the capture cleanly.
",
            "Default text output is concise: totals, coverage, and the function and mechanism tables. -v, --verbose adds every gap and reason, Evidence, and timing plus informational stderr notes. --quiet prints only the totals and coverage. Evidence counts probes: one entry and one return probe per watched function, so probes run at twice functions. Under --trace, events print the same at every level; -v adds stderr notes.
",
            "-v/--verbose prints one line naming the run-as identity (running CMD as USER (uid N); the sudo-drop path adds (groups and home restored)).
",
            "--user <name|uid> (root only, like strace -u) starts CMD as that account with its groups and home environment; --user root stays root on purpose.
",
            "--output-owner UID[:GID] trusts -o directories owned by UID and hands the report to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o.
",
            "exit codes: the command's exit status; 1 if observing failed; 2 for wrong arguments.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-inspect", argv: &["inspect", "--help"], evidence: "inspect help",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope inspect --pid <n> [--module <provider.so>]... [--exclude-module <path-or-name>]... [--hook-symbol <...>]... [--json]
",
            "                   [-v] [--quiet]
",
            "  p11scope inspect --system [--module <provider.so>]... [--exclude-module <path-or-name>]... [--hook-symbol <...>]... [--json] [--max-scan-pids <n>]
",
            "                   [-v] [--quiet]
",
            "
",
            "example (4242 is an example PID, not a detected target):
",
            "  p11scope inspect --pid 4242 --json
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "Inspect reports mapped providers and discovery evidence; a mapping does not prove a call.
",
            "Choose --pid or --system. --json preserves the same discovery facts for scripts.
",
            "Unreadable or unexamined identities remain unknown.
",
            "Inspect reads mappings without live capture; it loads a short-lived kernel identity check for overlay/9p original-file proofs, and without CAP_BPF/CAP_PERFMON those providers become named gaps.
",
            "Default text output is concise: the mapped providers, one coverage line, and a hint. -v, --verbose shows every gap and reason with per-table data. --quiet prints only the summary head.
",
            "exit codes: 0 ok (partial results still exit 0); 1 the target could not be read; 2 wrong arguments.
",
            "
",
        ), },
    KeyopsHelpRow { id: "H-inventory", argv: &["inventory", "--help"], evidence: "inventory help incl key-ops lines",
        expected_stdout: concat!(
            "usage:
",
            "  p11scope inventory --pid <n> [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--key-operations] [--key-sizes] [--provider-info] [--hook-symbol <...>]... [--duration <...>] [--json] [--quiet] [-v] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--max-gaps <n>] [--max-endpoints <n>] [--capture auto|scan|native] [--caller-metadata none|cgroup]
",
            "                   [--attach-backend auto|multi|singles] [--dashboard]
",
            "                   [--event-log <f.jsonl|-> [--event-rotate-bytes <n[K|M]>] [--event-max-files <n>] [--event-interval <dur>]]
",
            "                   [--diagnostics <f.jsonl> [--diagnostics-pid <n>]]
",
            "  p11scope inventory --cgroup <path> [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--key-operations] [--key-sizes] [--provider-info] [--hook-symbol <...>]... [--duration <...>] [--json] [--quiet] [-v] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--max-scan-pids <n>] [--max-gaps <n>] [--max-endpoints <n>] [--capture auto|scan|native] [--caller-metadata none|cgroup]
",
            "                   [--attach-backend auto|multi|singles] [--dashboard]
",
            "                   [--event-log <f.jsonl|-> [--event-rotate-bytes <n[K|M]>] [--event-max-files <n>] [--event-interval <dur>]]
",
            "                   [--diagnostics <f.jsonl> [--diagnostics-pid <n>]]
",
            "  p11scope inventory --system [--module <provider.so>]... [--exclude-module <path-or-name>]... [--manifest <m.json>]... [--prearm-module <provider.so>]... [--forwarding-module <path-or-name>]...
",
            "                   [--key-operations] [--key-sizes] [--provider-info] [--hook-symbol <...>]... [--duration <...>] [--json] [--quiet] [-v] [-o <out.json>] [--output-owner <UID[:GID]>]
",
            "                   [--max-scan-pids <n>] [--max-gaps <n>] [--max-endpoints <n>] [--capture auto|scan|native] [--caller-metadata none|cgroup]
",
            "                   [--attach-backend auto|multi|singles] [--identity-backend auto|userspace|kernel] [--dashboard]
",
            "                   [--event-log <f.jsonl|-> [--event-rotate-bytes <n[K|M]>] [--event-max-files <n>] [--event-interval <dur>]]
",
            "                   [--diagnostics <f.jsonl> [--diagnostics-pid <n>]]
",
            "  p11scope inventory diff BEFORE.json AFTER.json [--json] [-o DIFF.json] [--output-owner <UID[:GID]>] [-v] [--quiet]
",
            "  p11scope inventory cbom INPUT.json [--json] [-o OUT.cdx.json] [--output-owner <UID[:GID]>] [-v] [--quiet]
",
            "
",
            "example (4242 is an example PID, not a detected target):
",
            "  p11scope inventory --pid 4242 --capture scan --json -o inventory.json
",
            "  p11scope inventory --cgroup <path> --capture native --duration 30s --diagnostics inventory-debug.jsonl --diagnostics-pid 4242 -o inventory.json
",
            "  sudo p11scope inventory --system --duration 30s
",
            "
",
            "notes: discovery scans the target's mapped memory - no manifest and no helper are required for providers whose function table is in the file. Providers that build the table at run time need a manifest: run p11scope-discover --module <provider.so> -o <manifest.json> and pass --manifest <manifest.json>.
",
            "Choose exactly one of --pid, --cgroup, or --system; --cgroup includes descendants.
",
            "Idle cgroup usage remains unknown: endpoint samples do not prove continuous membership.
",
            "Cgroup discovery is bounded and cooperative; --max-scan-pids limits deep scans, not the cgroup tree.
",
            "--module narrows the scan to named providers.
",
            "--exclude-module <path-or-name> is repeatable and does the opposite: discovery stays automatic, except excluded files get no probes and use no slots.
",
            "--manifest is repeatable explicit operator attestation for the optional Detailed subset; requires auto or native.
",
            "--prearm-module <provider.so> is repeatable: it pins the named provider file before any mapping and watches the file from before it loads through the inventory lane, with one interval row per input; requires auto or native.
",
            "--forwarding-module <path-or-name> is repeatable: it declares named files as forwarding layers (interposing shims such as pkcs11-spy), splitting their calls out of headline totals exactly like a closure-array layer under the same gates. A full path matches by path and inode; a bare name matches by basename. Without the declaration the observer never guesses a forwarding role.
",
            "--key-operations also tracks which key each operation used (needs --capture auto or native; start the observer before the application for best coverage). Without it you still get per-provider function and mechanism counts.
",
            "--key-sizes also infers key sizes from operation lengths (needs --key-operations; off by default - token-reported and creation-template sizes and inferred families are still shown without it).
",
            "--provider-info also captures provider, token and mechanism info (needs --capture auto or native; off by default - without it provider_observations stays absent).
",
            "Per-key results appear under object_observations in --json and in the key operations: line.
",
            "Inventory separates mapped modules from observed usage entries; entries are not completed calls.
",
            "--max-endpoints selects capture-lifetime physical endpoint IDs: 1-131072, default 32768; unloading does not refund IDs.
",
            "--capture scan disables usage BPF and leaves usage unknown. auto prefers native and falls back to scan with a named gap (needs root for live capture; without root a PID capture still reports its scan). native fails if unavailable.
",
            "Inventory rescans in passes; a process that starts after its last pass is reported, not scanned (system and pid scopes).
",
            "System inventory selects its identity backend separately; --identity-backend auto may load identity BPF even with --capture scan.
",
            "For system inventory that loads no BPF, use: p11scope inventory --system --capture scan --identity-backend userspace
",
            "--identity-backend selects the system sweep identity proof backend: auto (default) defers any
",
            "identity load until the first nonempty proof plan, userspace never loads identity BPF, kernel
",
            "validates numbering/BTF, strict load and functional probe before capture starts. System scope
",
            "only; explicit use under --pid/--cgroup is refused.
",
            "--quiet prints only the summary head (totals plus application/module edges) and silences scan progress; --json, -o and logs are unchanged.
",
            "Default text output is concise: the summary head plus the limits line. -v, --verbose shows full detail (every gap and reason, per-caller/module/edge data, budgets, timing) plus informational stderr notes.
",
            "--json and -o contain the same inventory facts; --event-log appends bounded JSONL history with rotation.
",
            "--output-owner UID[:GID] trusts output directories owned by UID and hands files to UID:GID (GID defaults to UID); root only, for a container bind mount owned by the host user. Needs -o, --event-log or --diagnostics.
",
            "--event-log - streams that history to stdout instead (no rotation; refused beside --json and --dashboard; the text summary moves to stderr). --event-interval <dur> adds periodic totals events to either sink.
",
            "--diagnostics writes bounded native count decisions after capture stops; requires auto or native and a separate regular file.
",
            "--diagnostics-pid selects that PID's diagnostics without changing capture scope; global health records remain included.
",
            "A missing observation or incomplete retained history does not establish zero activity.
",
            "Compare saved files offline with inventory diff, and export one saved file as CycloneDX CBOM with inventory cbom; see docs/usage.md.
",
            "--attach-backend auto (default) uses one multi-uprobe link per attach group where one links, else safe per-offset fallback; multi forces multi, singles forces per-offset.
",
            "Live capture (auto/native) needs root and usable uprobe_multi host capability (normally Linux 6.6+); --capture scan does not.
",
            "exit codes: 0 ok (partial results still exit 0); 1 nothing could be observed; 2 wrong arguments.
",
            "
",
        ), },
];

fn keyops_collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn keyops_find_line(lines: &[&str], text: &str, start_at: usize) -> Option<usize> {
    lines
        .iter()
        .skip(start_at)
        .position(|line| *line == text)
        .map(|pos| pos + start_at)
}

fn keyops_resolve_scope<'a>(
    lines: &'a [&'a str],
    after: Option<&str>,
    start: &str,
    end: Option<&str>,
    id: &str,
) -> &'a [&'a str] {
    let mut base = 0;
    if let Some(mark) = after {
        base = keyops_find_line(lines, mark, 0)
            .unwrap_or_else(|| panic!("row={id}: after anchor missing: {mark:?}"))
            + 1;
    }
    let s = keyops_find_line(lines, start, base)
        .unwrap_or_else(|| panic!("row={id}: start anchor missing: {start:?}"));
    let e = match end {
        Some(mark) => keyops_find_line(lines, mark, s + 1)
            .unwrap_or_else(|| panic!("row={id}: end anchor missing: {mark:?}")),
        None => lines.len(),
    };
    assert!(e > s, "row={id}: empty scope");
    &lines[s..e]
}

fn keyops_push_unit(cur: &mut Vec<&str>, units: &mut Vec<String>) {
    if !cur.is_empty() {
        let norm = keyops_collapse(&cur.join("\n"));
        if !norm.is_empty() {
            units.push(norm);
        }
        cur.clear();
    }
}

fn keyops_extract_units(scope: &[&str]) -> Vec<String> {
    let mut units = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut mode: Option<char> = None;
    for line in scope {
        if line.trim().is_empty() {
            keyops_push_unit(&mut cur, &mut units);
            mode = None;
        } else if line.starts_with('#') || line.starts_with("<a ") {
            keyops_push_unit(&mut cur, &mut units);
            units.push(keyops_collapse(line));
            mode = None;
        } else if line.starts_with("- ") {
            keyops_push_unit(&mut cur, &mut units);
            cur.push(line);
            mode = Some('b');
        } else {
            if mode != Some('b') && mode != Some('p') {
                mode = Some('p');
            }
            cur.push(line);
        }
    }
    keyops_push_unit(&mut cur, &mut units);
    units
}

fn keyops_ordered_rest(t: &str) -> bool {
    let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return false;
    }
    let rest = &t[digits..];
    rest.starts_with(". ") || rest.starts_with(") ")
}

fn keyops_has_structural_opener(t: &str) -> bool {
    t.starts_with("```")
        || t.starts_with("- ")
        || t.starts_with("* ")
        || t.starts_with("+ ")
        || keyops_ordered_rest(t)
        || t.starts_with('>')
        || t.starts_with('#')
}

fn keyops_is_sep_cell(cell: &str) -> bool {
    let cell = cell.strip_prefix(':').unwrap_or(cell);
    let cell = cell.strip_suffix(':').unwrap_or(cell);
    cell.len() >= 3 && cell.chars().all(|ch| ch == '-')
}

fn keyops_extract_table_rows(scope: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for line in scope {
        if !line.starts_with('|') {
            continue;
        }
        let inner = line.trim().trim_matches('|');
        if !inner.is_empty() && inner.split('|').all(|cell| keyops_is_sep_cell(cell.trim())) {
            continue;
        }
        out.push(keyops_collapse(line));
    }
    out
}

fn keyops_canon_line(line: &str, lineno: usize, rel: &str) -> String {
    let mut s = line.trim().to_string();
    for _ in 0..8 {
        let t = s.trim_start().to_string();
        if t.starts_with("```") {
            return String::new();
        }
        if t.starts_with("- ") || t.starts_with("* ") || t.starts_with("+ ") {
            s = t[2..].to_string();
            continue;
        }
        let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
        if digits > 0 {
            let rest = &t[digits..];
            if let Some(after) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
                s = after.to_string();
                continue;
            }
        }
        if let Some(after) = t.strip_prefix('>') {
            s = after.to_string();
            continue;
        }
        if t.starts_with('#') {
            let u = t.trim_start_matches('#');
            s = u.strip_prefix(' ').unwrap_or(u).to_string();
            continue;
        }
        break;
    }
    if keyops_has_structural_opener(s.trim_start()) {
        panic!("REFUSAL kind=NESTING_OVER_CAP file={rel} line={lineno}");
    }
    s.trim().to_string()
}

fn keyops_reduce_links(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let mut matched = false;
        for image in [true, false] {
            let open = if image {
                if chars[i] != '!' || chars.get(i + 1) != Some(&'[') {
                    continue;
                }
                i + 2
            } else {
                if chars[i] != '[' {
                    continue;
                }
                i + 1
            };
            let mut j = open;
            while j < chars.len() && chars[j] != ']' {
                j += 1;
            }
            if j >= chars.len() || chars.get(j + 1) != Some(&'(') {
                continue;
            }
            let mut k = j + 2;
            while k < chars.len() && chars[k] != ')' {
                k += 1;
            }
            if k >= chars.len() {
                continue;
            }
            for &c in &chars[open..j] {
                out.push(c);
            }
            i = k + 1;
            matched = true;
            break;
        }
        if !matched {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn keyops_normalize_text(s: &str) -> String {
    let linked = keyops_reduce_links(s);
    let demarked = linked
        .replace('`', "")
        .replace("**", "")
        .replace("__", "")
        .replace('|', " ");
    keyops_collapse(&demarked.to_lowercase())
}

fn keyops_file_stream(path: &std::path::Path, rel: &str) -> String {
    let bytes =
        fs::read(path).unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    let text =
        std::str::from_utf8(&bytes).unwrap_or_else(|_| panic!("REFUSAL kind=DECODE file={rel}"));
    let mut parts = Vec::new();
    let mut fence_open = false;
    for (idx, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fence_open = !fence_open;
            continue;
        }
        let canon = keyops_canon_line(line, idx + 1, rel);
        if !canon.is_empty() {
            parts.push(canon);
        }
    }
    if fence_open {
        panic!("REFUSAL kind=UNTERMINATED_FENCE file={rel}");
    }
    keyops_normalize_text(&parts.join(" "))
}

fn keyops_unescape_rust(lit: &str) -> String {
    let chars: Vec<char> = lit.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c != '\\' {
            out.push(c);
            continue;
        }
        let d = *chars
            .get(i)
            .unwrap_or_else(|| panic!("keyops: trailing backslash"));
        i += 1;
        match d {
            '\n' => {
                while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                    i += 1;
                }
            }
            'n' => out.push('\n'),
            't' => out.push('\t'),
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            other => panic!("keyops: unhandled Rust escape: {other:?}"),
        }
    }
    out
}

fn keyops_extract_literal(
    lines: &[&str],
    anchor_trimmed: &str,
    ordinal: usize,
    id: &str,
) -> String {
    let mut seen = 0;
    let mut at = None;
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == anchor_trimmed {
            seen += 1;
            if seen == ordinal {
                at = Some(i);
                break;
            }
        }
    }
    let mut j = at.unwrap_or_else(|| {
        panic!("row={id}: producer anchor {anchor_trimmed:?} has fewer than {ordinal} hits")
    });
    while !lines[j].contains('"') {
        j += 1;
    }
    let mut buf = lines[j]
        .split_once('"')
        .map(|(_, rest)| rest.to_string())
        .unwrap_or_default();
    let mut k = j;
    loop {
        let chars: Vec<char> = buf.chars().collect();
        let mut esc = false;
        let mut end = None;
        let mut pos = 0;
        let mut ci = 0;
        while ci < chars.len() {
            let c = chars[ci];
            ci += 1;
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                end = Some(pos);
                break;
            }
            pos += c.len_utf8();
        }
        if let Some(p) = end {
            buf.truncate(p);
            return keyops_unescape_rust(&buf);
        }
        k += 1;
        buf.push('\n');
        buf.push_str(lines[k]);
    }
}

type KeyopsScopeKey<'a> = (
    &'a str,
    &'a str,
    Option<&'a str>,
    &'a str,
    Option<&'a str>,
    bool,
);

fn keyops_check_scopes(k_only: bool) {
    let mut order: Vec<KeyopsScopeKey<'_>> = Vec::new();
    for row in KEYOPS_UNITS {
        if (row.class == "K") != k_only {
            continue;
        }
        let key = (
            row.id.split('#').next().unwrap_or(row.id),
            row.file,
            row.after,
            row.start,
            row.end,
            row.shape_is_table,
        );
        if !order.iter().any(|seen| seen == &key) {
            order.push(key);
        }
    }
    let mut checked_scopes = 0;
    for (sid, file, after, start, end, is_table) in order {
        let rows: Vec<&KeyopsUnitRow> = KEYOPS_UNITS
            .iter()
            .filter(|row| {
                row.file == file
                    && row.after == after
                    && row.start == start
                    && row.end == end
                    && row.shape_is_table == is_table
            })
            .collect();
        assert!(!rows.is_empty(), "scope {sid} has no rows");
        let mut by_index = rows;
        by_index.sort_by_key(|row| row.index);
        for (pos, row) in by_index.iter().enumerate() {
            assert_eq!(row.index, pos, "scope {sid}: row index gap at {}", row.id);
        }
        let text = read(file);
        let lines: Vec<&str> = text.lines().collect();
        let scope = keyops_resolve_scope(&lines, after, start, end, by_index[0].id);
        let got = if is_table {
            keyops_extract_table_rows(scope)
        } else {
            keyops_extract_units(scope)
        };
        let want: Vec<String> = by_index.iter().map(|row| row.parts.concat()).collect();
        assert_eq!(
            got.len(),
            want.len(),
            "scope {sid} ({file}): extracted {} units, registry has {}; evidence: {}",
            got.len(),
            want.len(),
            by_index[0].evidence
        );
        for (pos, (g, w)) in got.iter().zip(want.iter()).enumerate() {
            assert_eq!(
                g, w,
                "row={} (scope {sid} unit {pos}): unit text changed; evidence: {}",
                by_index[pos].id, by_index[pos].evidence
            );
        }
        checked_scopes += 1;
    }
    assert!(checked_scopes > 0, "no keyops scopes checked");
}

fn keyops_surface_files() -> Vec<std::path::PathBuf> {
    fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in
            fs::read_dir(dir).unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        {
            let path = entry.expect("docs directory entry").path();
            if path.is_dir() {
                collect(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
                out.push(path);
            }
        }
    }
    let mut out = vec![
        std::path::PathBuf::from("README.md"),
        std::path::PathBuf::from("CHANGELOG.md"),
    ];
    collect(std::path::Path::new("docs"), &mut out);
    collect(std::path::Path::new("deploy"), &mut out);
    out.sort();
    out
}

fn keyops_check_forbidden() {
    assert!(!KEYOPS_FORBIDDEN.is_empty(), "no forbidden rows");
    for row in KEYOPS_FORBIDDEN {
        assert!(
            !row.text.is_empty(),
            "row={} is an empty needle (matches everything)",
            row.id
        );
    }
    for path in keyops_surface_files() {
        let rel = path.to_str().expect("UTF-8 documentation path");
        let stream = keyops_file_stream(&path, rel);
        for row in KEYOPS_FORBIDDEN {
            assert!(
                !stream.contains(row.text),
                "row={} (forbidden claim matched in normalized stream of {rel}); evidence: {}",
                row.id,
                row.evidence
            );
        }
    }
}

fn keyops_check_quotes() {
    for row in KEYOPS_QUOTES {
        let text = read(row.producer.file);
        let lines: Vec<&str> = text.lines().collect();
        let mut emitted = keyops_extract_literal(
            &lines,
            row.producer.anchor_trimmed,
            row.producer.ordinal,
            row.id,
        );
        if !row.from.is_empty() {
            emitted = emitted.replace(row.from, row.to);
        }
        assert_eq!(
            emitted, row.doc_quote,
            "row={} (quoted string drifted from its producer); evidence: {}",
            row.id, row.evidence
        );
    }
}

fn keyops_check_producers() {
    for row in KEYOPS_PRODUCERS {
        let text = read(row.producer.file);
        let lines: Vec<&str> = text.lines().collect();
        let emitted = keyops_extract_literal(
            &lines,
            row.producer.anchor_trimmed,
            row.producer.ordinal,
            row.id,
        );
        assert_eq!(
            emitted, row.expected,
            "row={} (producer string changed); evidence: {}",
            row.id, row.evidence
        );
    }
}

fn keyops_check_lines() {
    for row in KEYOPS_LINES {
        let text = read(row.file);
        let lines: Vec<&str> = text.lines().collect();
        let mut base = 0;
        if let Some(mark) = row.after_trimmed {
            base = lines
                .iter()
                .position(|line| line.trim() == mark)
                .unwrap_or_else(|| panic!("row={}: after anchor missing: {mark:?}", row.id))
                + 1;
        }
        let mut top = lines.len();
        if let Some(mark) = row.end_trimmed {
            top = lines[base..]
                .iter()
                .position(|line| line.trim() == mark)
                .unwrap_or_else(|| panic!("row={}: end anchor missing: {mark:?}", row.id))
                + base;
        }
        let hits = lines[base..top]
            .iter()
            .filter(|line| line.trim() == row.line_trimmed)
            .count();
        assert_eq!(
            hits, 1,
            "row={} ({}): want the exact line once in its region, found {hits}; evidence: {}",
            row.id, row.file, row.evidence
        );
    }
}

fn keyops_check_help() {
    for row in KEYOPS_HELP {
        let out = Command::new(env!("CARGO_BIN_EXE_p11scope"))
            .args(row.argv)
            .output()
            .unwrap_or_else(|error| panic!("row={} (run --help: {error})", row.id));
        assert!(
            out.status.success(),
            "row={} (--help {:?} exited {})",
            row.id,
            row.argv,
            out.status
        );
        assert!(
            out.stderr.is_empty(),
            "row={} (--help {:?} wrote {} stderr bytes)",
            row.id,
            row.argv,
            out.stderr.len()
        );
        let stdout = String::from_utf8(out.stdout)
            .unwrap_or_else(|error| panic!("row={} (--help not UTF-8: {error})", row.id));
        assert_eq!(
            stdout, row.expected_stdout,
            "row={} (generated --help {:?} changed); evidence: {}",
            row.id, row.argv, row.evidence
        );
    }
}

/// The key-operations truth claims stay closed by enumeration: every
/// release-doc claim site this lane owns is an exact unit row above with
/// its anchor and grounding evidence. Any edit, move, addition, removal
/// or duplication inside a scope fails here until the row carries the new
/// wording with new evidence. Quoted strings compare exactly against
/// their producers, and `--help` rows compare against generated output.
#[test]
fn release_docs_keep_turnover_pause_scan_and_fold_truth() {
    keyops_check_scopes(false);
    keyops_check_quotes();
    keyops_check_producers();
    keyops_check_lines();
    keyops_check_help();
}

/// KI wording rows of the same registry: KI titles, bodies, Since lines,
/// conditional markers and both KI indexes, each an exact unit.
#[test]
fn current_known_issues_name_proxy_zero_call_and_conditional_verdicts() {
    keyops_check_scopes(true);
}

/// Removed false claims must not return anywhere in the release-docs
/// surface (README, CHANGELOG, docs, deploy): each file is reduced to
/// one normalized stream (structure stripped, markup reduced, case
/// unified) and every normalized forbidden claim must be absent from
/// every stream. Inputs the canonicalizer cannot fully reduce refuse
/// with a typed reason instead of passing.
#[test]
fn release_docs_carry_no_forbidden_claim_units() {
    keyops_check_forbidden();
}

/// The stream normalizer reduces markup identically on every input
/// shape the mirror checks (shared vectors with matrix.py).
#[test]
fn keyops_normalize_text_pins_edge_cases() {
    for (raw, want) in [
        ("**Bold** and `code`", "bold and code"),
        ("[text](https://example.invalid/u)", "text"),
        ("![alt](img.png) tail", "alt tail"),
        ("[unclosed", "[unclosed"),
        ("[a](u1) and [b](u2)", "a and b"),
        ("a | b", "a b"),
        ("__x__ + **y**", "x + y"),
        ("MiXeD CaSe", "mixed case"),
        ("[[a]](u)", "[[a]](u)"),
        ("[a](u)v", "av"),
        ("a_b c*d", "a_b c*d"),
        ("", ""),
        ("   ", ""),
        ("A — B … C", "a — b … c"),
        ("µM", "µm"),
    ] {
        assert_eq!(keyops_normalize_text(raw), want, "normalize {raw:?}");
    }
}

/// The per-operation scan cap the current docs quote is the one the code
/// applies. Hashing draws only on the window allowance (no per-operation
/// leg), so current docs name a per-scan cap, never per-scan/hash.
/// Released CHANGELOG entries keep their historical wording and stay out
/// of this contract.
#[test]
fn documented_scan_operation_cap_matches_the_code() {
    let scan = read("src/discovery/scan.rs");
    let expression = scan
        .lines()
        .find_map(|line| line.trim().strip_prefix("per_object_bytes: "))
        .expect("ScanLimits::default sets per_object_bytes")
        .trim_end_matches(',');
    let bytes: u64 = expression
        .split('*')
        .map(|factor| factor.trim().parse::<u64>().expect("a numeric factor"))
        .product();
    assert_eq!(bytes % (1024 * 1024), 0, "{expression}");
    let quoted = format!("{} MiB per scan operation", bytes / (1024 * 1024));
    for path in ["docs/overview.md", "docs/usage.md"] {
        let flat = read(path).split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            !flat.contains("per scan/hash operation"),
            "{path} must not state a per-hash operation cap"
        );
        assert!(flat.contains(&quoted), "{path} must state {quoted:?}");
        let stated = flat.matches("MiB per scan operation").count();
        assert_eq!(
            stated,
            flat.matches(&quoted).count(),
            "{path} states another per-operation cap"
        );
    }
}

#[test]
fn daemonset_posture_is_hardened_and_documented() {
    // MED (DaemonSet privilege posture): node-root-capable by design, so
    // the manifest ships the cheap hardening (read-only root + a size-capped
    // scratch emptyDir) and documents the least-privilege variant + seccomp backlog.
    let daemonset = read("deploy/k8s/20-daemonset.yaml");
    for marker in [
        "readOnlyRootFilesystem: true",
        "emptyDir:",
        "sizeLimit:",
        "mountPath: /tmp",
        "mountPath: /var/tmp",
        "Least-privilege variant",
        "allowPrivilegeEscalation: false",
        "type: RuntimeDefault",
        "- ALL",
    ] {
        assert!(
            daemonset.contains(marker),
            "deploy/k8s/20-daemonset.yaml is missing: {marker}"
        );
    }
    assert!(
        !daemonset.contains("privileged: true"),
        "the observer must not run privileged"
    );
    let readme = read("deploy/k8s/README.md").to_lowercase();
    assert!(
        readme.contains("read-only root") && readme.contains("least-privilege variant"),
        "deploy/k8s/README.md must document the read-only-root + least-privilege-variant posture"
    );
}

#[test]
fn k8s_entry_hardens_the_scratch_mount() {
    // K1 regression: kubelet creates the scratch emptyDir 0777 without the
    // sticky bit, which the observer's output trust check refuses. The entry
    // script must restore classic /tmp mode before exec, paired with the
    // manifest's scratch mount at the same path.
    let entry = read("scripts/k8s-profile-entry.sh");
    assert!(
        entry.contains("chmod 1777 /tmp /var/tmp"),
        "k8s-profile-entry.sh must harden /tmp and /var/tmp before exec"
    );
    let daemonset = read("deploy/k8s/20-daemonset.yaml");
    assert!(
        daemonset.contains("mountPath: /tmp"),
        "the hardened path must stay the manifest's scratch mount"
    );
    // K3 regression: a direct `kubectl exec ... p11scope inventory --system
    // -o /tmp/...` (the documented inventory command) runs without the entry
    // script, so the pod itself must harden the mount at start.
    assert!(
        daemonset.contains(
            r#"command: ["/bin/sh", "-c", "chmod 1777 /tmp /var/tmp && exec sleep infinity"]"#
        ),
        "the observer container must harden /tmp and /var/tmp at pod start"
    );
}

#[test]
fn gate_scripts_pin_the_toolchain() {
    for path in [
        "scripts/verify-canaries.sh",
        "scripts/verify-induced-gaps.sh",
        "scripts/verify-inspect-doctor.sh",
        "scripts/matrix/verify-fork-scope.sh",
        "scripts/matrix/verify-proxy-stack.sh",
    ] {
        run_ok("sh", &["-n", path]);
        for line in read(path).lines().map(str::trim_start) {
            if !line.starts_with('#')
                && (line.starts_with("cargo ") || line.contains(" cargo build"))
            {
                assert!(
                    line.contains("$(cat .release-rust-version)"),
                    "unpinned cargo command in {path}: {line}"
                );
            }
        }
    }
}

#[test]
fn production_bpf_toolchain_is_frozen() {
    let toolchain = read("crates/ebpf/rust-toolchain.toml");
    let build = read("build.rs");
    let tools = read("build_support/bpf_tools.rs");
    let ci = read(".github/workflows/ci.yml");

    assert!(toolchain.contains("channel = \"nightly-2026-05-20\""));
    assert!(build.contains("#[path = \"build_support/bpf_tools.rs\"]\nmod bpf_tools;"));
    assert!(build.contains("bpf_tools::bpf_cargo_command_from_env()"));
    assert!(tools.contains("\"+nightly-2026-05-20\""));
    assert!(!tools.contains("\"+nightly\""));
    assert!(ci.contains("toolchain install nightly-2026-05-20 "));
    assert!(!ci.contains("toolchain install nightly "));
}

/// The lines of the YAML block introduced by `header`, up to the next line at the
/// same or shallower indent. Blank lines and comments belong to the block.
///
/// Three guards used to bound the checks job as "everything before
/// `\n  archive-log:\n`", which is not the same thing: inserting a job between the
/// two put it inside, and renaming `archive-log` fell back to the whole file, in
/// both cases silently widening a claim that is about one job. Panicking on a
/// missing header is the point — a silent fallback is what made that invisible.
fn block_under<'a>(source: &'a str, header: &str) -> &'a str {
    let indent = header.len() - header.trim_start().len();
    let opened = format!("\n{header}\n");
    let start = source
        .find(&opened)
        .unwrap_or_else(|| panic!("ci.yml has no {:?} block", header.trim()))
        + opened.len();
    let body = &source[start..];
    let end = body
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .find(|at| {
            let line = body[*at..].split('\n').next().unwrap_or_default();
            let trimmed = line.trim_start();
            !trimmed.is_empty() && !trimmed.starts_with('#') && line.len() - trimmed.len() <= indent
        })
        .unwrap_or(body.len());
    &body[..end]
}

/// The hosted check jobs that together replaced the single `checks-and-e2e`
/// job. They run on every push and pull request; the BPF comparison follows
/// tests. Every one gates the run: `archive-log` keeps each one's log and `quarantine`
/// fires when any one fails.
const CHECK_JOBS: [&str; 6] = [
    "lint",
    "audit",
    "tests",
    "bpf-noninterference",
    "contracts",
    "scripts",
];

/// Every job that runs project Cargo after reconstructing the pinned
/// dependency sources: the check jobs plus the coverage shards and report.
const CARGO_JOBS: [&str; 8] = [
    "lint",
    "audit",
    "tests",
    "bpf-noninterference",
    "contracts",
    "scripts",
    "coverage",
    "coverage-report",
];

#[test]
fn hosted_pipeline_requires_exact_default_bpf_comparison() {
    let ci = read(".github/workflows/ci.yml");
    let driver = read("scripts/check-bpf-noninterference.py");
    assert_hosted_bpf_noninterference(&ci).unwrap();
    assert_bpf_snapshot_dependency_preparation(&driver).unwrap();
    assert_hosted_bpf_external_lane_calls(&ci).unwrap();
    let comparison = job_block(&ci, "bpf-noninterference");
    let call = r#"python3 -I scripts/check-bpf-noninterference.py \"#;
    for changed in [
        comparison.replacen(
            "set -euo pipefail",
            "set -euo pipefail\n          scripts/verify-inspect-doctor.sh",
            1,
        ),
        comparison.replacen(call, &format!("sudo {call}"), 1),
        comparison.replacen(
            call,
            &format!("{call} && scripts/verify-inspect-doctor.sh"),
            1,
        ),
    ] {
        let changed = ci.replacen(comparison, &changed, 1);
        assert!(
            assert_hosted_bpf_external_lane_calls(&changed).is_err(),
            "an additional or altered external comparison lane must be rejected"
        );
    }
    for marker in [
        "needs: [dedupe, tests]",
        "!cancelled() && needs.dedupe.outputs.run == 'true'",
        "fetch-depth: 0",
        // Pinned baseline v0.6.0 tag: the v0.6.0 release objects, plus
        // the reviewed PQC parameter-set allowed transition for the
        // v0.7.0 line; all enumerated in the ci.yml comment.
        "BASELINE_TAG=v0.6.0",
        "--allowed-change-record \"$GITHUB_WORKSPACE/scripts/bpf-noninterference-allowed.json\"",
        "--repeat-baseline",
        "--candidate \"$GITHUB_SHA\"",
        "--work \"$comparison_root/integration\"\n",
        "test -s \"$comparison_root/integration/comparison.json\"",
        "${{ runner.temp }}/bpf-noninterference/*/candidate/",
    ] {
        let block = job_block(&ci, "bpf-noninterference");
        let changed = ci.replacen(block, &block.replacen(marker, "", 1), 1);
        assert!(
            assert_hosted_bpf_noninterference(&changed).is_err(),
            "removing {marker:?} must reject the comparison job"
        );
    }
    let revived = ci.replacen(
        "--work \"$comparison_root/integration\"\n",
        "--work \"$comparison_root/integration\" --host-compiler-transition\n",
        1,
    );
    assert!(
        assert_hosted_bpf_noninterference(&revived).is_err(),
        "reviving the removed host compiler transition must reject the comparison job"
    );
    let prepare = r#"command(["python3", "-I", "scripts/prepare-dependencies.py"]"#;
    let fetch = r#""fetch", "--locked", "--manifest-path", str(logical / "Cargo.toml")"#;
    for marker in [
        prepare,
        fetch,
        r#""fetch", "--locked", "--manifest-path", str(logical / "crates/ebpf/Cargo.toml")"#,
        r#""fetch", "--locked", "--manifest-path", nightly["manifest"]"#,
        r#"env["CARGO_NET_OFFLINE"] = "true""#,
        r#"host_env["CARGO_NET_OFFLINE"] = "true""#,
        r#"build_log = command([host_cargo, "build", "--locked", "--offline", "--lib""#,
        "with logical_source_alias(source, logical) as verify:",
        "\n        verify()\n        result = run_command(*args, **kwargs)",
        "result = run_command(*args, **kwargs)\n        verify()\n",
        r#""--no-deps", "--format-version", "1", "--manifest-path", str(logical / "Cargo.toml")]"#,
        r#""--no-default-features", "--message-format=json", "--manifest-path", str(logical / "Cargo.toml")]"#,
    ] {
        assert!(
            assert_bpf_snapshot_dependency_preparation(&driver.replacen(marker, "", 1)).is_err(),
            "removing {marker:?} must reject snapshot preparation"
        );
    }
    let moved = driver
        .replacen(prepare, "", 1)
        .replacen(fetch, &format!("{fetch}\n{prepare}"), 1);
    assert!(assert_bpf_snapshot_dependency_preparation(&moved).is_err());
    for manifest in [
        r#"str(logical / "Cargo.toml")"#,
        r#"str(logical / "crates/ebpf/Cargo.toml")"#,
    ] {
        let poisoned = driver.replacen(manifest, r#""/unreviewed/Cargo.toml""#, 1);
        assert!(assert_bpf_snapshot_dependency_preparation(&poisoned).is_err());
    }
}

/// The `scripts` check job: it prints the UNRUN block and runs every
/// validator `--self-test` and every lane this pipeline runs in full, so the
/// UNRUN labels' "in this job" means this block. Bounded by its own header
/// rather than by whatever happens to follow it.
fn checks_job(ci: &str) -> &str {
    block_under(ci, "  scripts:")
}

/// One named job's block.
fn job_block<'a>(ci: &'a str, job: &str) -> &'a str {
    block_under(ci, &format!("  {job}:"))
}

/// The directories the lane derivations walk, asserted to be all of them: a lane
/// dropped into a new subdirectory would otherwise get no UNRUN line and no
/// hosted self-test while the block still claims "every privileged script under
/// scripts/". `__pycache__` is generated, never tracked.
fn script_dirs() -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir("scripts")
        .expect("walk scripts")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .filter(|name| name != "__pycache__")
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "ci",
            "demo",
            "fixtures",
            "matrix",
            "native",
            "provider-matrix"
        ],
        "a new directory under scripts/: teach the UNRUN and self-test derivations \
         about it, or a privileged lane there is invisible to both"
    );
    std::iter::once("scripts".to_string())
        .chain(
            found
                .into_iter()
                .filter(|name| name != "fixtures")
                .map(|name| format!("scripts/{name}")),
        )
        .collect()
}

#[test]
fn every_admitted_script_directory_is_scanned() {
    assert_eq!(
        script_dirs(),
        [
            "scripts",
            "scripts/ci",
            "scripts/demo",
            "scripts/matrix",
            "scripts/native",
            "scripts/provider-matrix"
        ],
        "every admitted non-fixture directory must participate in the lane derivations"
    );
}

/// A step's command, with the `- run:` / `run:` shape (a `- name:` label puts the
/// command on its own line) and any trailing YAML comment normalised away, so
/// neither a label nor a comment changes what a test believes ran.
fn command_of(line: &str) -> Option<&str> {
    let line = line
        .split_once(" #")
        .map_or(line, |(code, _)| code.trim_end());
    line.trim()
        .strip_prefix("- run: ")
        .or_else(|| line.trim().strip_prefix("run: "))
}

/// The default embedded object is covered by the ordinary `cargo test` gate;
/// the diagnostic object exists only under `unsafe-unvalidated-metadata`, so it
/// needs its own hosted step — one test, not the whole target
/// (`immutable_policy_maps` correctly asserts `ATTR_BOOL_BITS` is absent).
#[test]
fn hosted_pipeline_checks_the_diagnostic_inventory() {
    let ci = read(".github/workflows/ci.yml");
    // Position is not load-bearing and pinning it made an innocent edit to a
    // neighbouring step panic inside `between()`; the step only has to be in the
    // lint job, after the clippy gate it complements.
    let checks = job_block(&ci, "lint");
    let lines: Vec<&str> = checks.lines().map(str::trim).collect();
    let clippy_at = lines
        .iter()
        .position(|line| {
            command_of(line).is_some_and(|call| {
                call
                    == "cargo +\"$(cat .release-rust-version)\" clippy --locked --offline --workspace --all-targets -- -D warnings"
            })
        })
        .expect("the lint job must run the clippy gate");
    // `--nocapture` so the inventory report the wave cites as exit evidence
    // actually reaches the hosted log.
    let prefix = "cargo +\"$(cat .release-rust-version)\" test --locked --offline --features unsafe-unvalidated-metadata --test artifact_contracts -- ";
    let command_at = lines
        .iter()
        .position(|line| line.starts_with(prefix))
        .expect("the lint job must run the diagnostic-object inventory test");
    assert!(
        command_at > clippy_at,
        "the diagnostic-object inventory test must run after the clippy gate"
    );
    // libtest exits 0 when a filter matches nothing, and a rename, an `#[ignore]`,
    // a `#[cfg]` that excludes the test, or a deleted `#[test]` all empty the
    // filter identically. Guarding the source text against each spelling is
    // whack-a-mole, so the step itself must prove a test ran.
    assert!(
        lines.iter().any(|line| {
            *line
                == r#"grep -q "^test result: ok. 1 passed" "$RUNNER_TEMP/diagnostic-inventory.log""#
        }),
        "the diagnostic-object step must assert that exactly one test ran"
    );
    // `|| true` on that line, or continue-on-error on the step, voids the proof
    // while leaving every pin above satisfied.
    assert!(
        !ci.lines().map(str::trim).any(|line| {
            // As a step's first key it renders `- continue-on-error:`, and YAML
            // allows whitespace before the colon.
            let key = line.strip_prefix("- ").unwrap_or(line);
            !key.starts_with('#')
                && key
                    .split_once(':')
                    .is_some_and(|(name, _)| name.trim() == "continue-on-error")
        }),
        "no step in this workflow may set continue-on-error: it would turn a failed \
         proof into a green job"
    );
    let arguments = lines[command_at].strip_prefix(prefix).unwrap_or_default();
    for token in ["--exact", "--nocapture"] {
        assert!(
            arguments
                .split_whitespace()
                .any(|argument| argument == token),
            "the diagnostic step needs {token}: --nocapture puts the inventory report in \
             the log, --exact stops a future test whose name merely starts with this one \
             from making the step report `2 passed` and turning the job red"
        );
    }
    assert!(
        arguments.ends_with(r#"| tee "$RUNNER_TEMP/diagnostic-inventory.log""#),
        "the report must be teed to the log that the grep proof reads"
    );
    // The filter must still name a real test, so this fails at `cargo test` time
    // rather than only on the runner.
    let filter = lines[command_at]
        .strip_prefix(prefix)
        .unwrap_or_default()
        .split_whitespace()
        .find(|token| !token.starts_with('-'))
        .expect("the diagnostic step carries a test filter");
    let source = read("tests/artifact_contracts.rs");
    let (before, _) = source
        .split_once(&format!("\nfn {filter}()"))
        .unwrap_or_else(|| {
            panic!(
                "ci.yml filters the hosted diagnostic-object step on `{filter}`, \
                 which names no test"
            )
        });
    // Whitelist the attribute rather than blacklisting spellings: `#[ignore]`,
    // `#[ignore = "..."]`, `#[cfg(...)]` and `#[cfg_attr(..., ignore)]` all empty
    // the filter, and enumerating them is a losing game.
    let attributes: Vec<&str> = before
        .rsplit("\n}\n")
        .next()
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("#["))
        .collect();
    assert_eq!(
        attributes,
        ["#[test]"],
        "`{filter}` must carry exactly #[test] and nothing else: a conditional attribute \
         empties the hosted filter, and this whitelist is deliberately strict"
    );
}

/// Owner decision 2026-09-05: every validator self-test runs hosted, by a
/// mechanical rule rather than an enumerated list, so a lane cannot be added
/// without its hosted self-test. The rule keys on the literal `--self-test`, so
/// a validator spelling its flag any other way is invisible to it — the one that
/// does (`receipt-fcntl-experiment.py`, positional `self-test`) is covered inside
/// the ordinary `cargo test` gate by `tests/receipt_build_subjects.rs`. `scripts/gates.sh` is the local entry point
/// that only invokes the others; `lib.sh`, `cleanup-traps.sh` and `fixtures/`
/// are not validators. `scripts/run-python-suites.py` is the suite driver whose
/// RUN registry names other suites' flags as data, not its own argv parsing.
fn is_self_test_capable(path: &str) -> bool {
    if [
        "scripts/gates.sh",
        "scripts/lib.sh",
        "scripts/cleanup-traps.sh",
        // Suite-driver registry data is not capability: the RUN row
        // `("test_h4a_prepost_userspace.py", ["--self-test"])` names another
        // file's flag, and the driver's own argv parsing implements only
        // `--list`/`--check` plus suite names. Without this exclusion the
        // detector demands a hosted `run-python-suites.py --self-test` step
        // that would fail on the runner, which has no such flag.
        "scripts/run-python-suites.py",
        // Strict-runner documentation is not capability: the docstring
        // names the strict runners' `--self-test` modes, but the
        // loader's own argv parsing implements only
        // `ROOT RUNNER MODE SUITE [TEST...]`. Without this exclusion
        // the detector demands a hosted `strict-selftest.py
        // --self-test` step that would fail on the runner, which has
        // no such flag.
        "scripts/strict-selftest.py",
    ]
    .contains(&path)
    {
        return false;
    }
    // A comment merely mentioning --self-test does not make the
    // script self-test-capable; without this, a line explaining that
    // a script has no self-test would demand a hosted step for it.
    read(path)
        .lines()
        .any(|line| !line.trim_start().starts_with('#') && line.contains("--self-test"))
}

#[test]
fn hosted_pipeline_runs_every_unprivileged_self_test() {
    let ci = read(".github/workflows/ci.yml");
    // The claim is about this job, so only its steps count.
    let ci_lines: Vec<&str> = checks_job(&ci).lines().map(str::trim).collect();
    let mut expected: BTreeSet<String> = BTreeSet::new();
    for dir in script_dirs() {
        for entry in fs::read_dir(dir).expect("walk scripts") {
            let path = entry.expect("script entry").path();
            let path = path.to_str().expect("utf-8 script path");
            let interpreter = match path.rsplit_once('.') {
                Some((_, "sh")) => "",
                Some((_, "py")) => "python3 -I ",
                _ => continue,
            };
            if !is_self_test_capable(path) {
                continue;
            }
            expected.insert(format!("- run: {interpreter}{path} --self-test"));
        }
    }
    // Two-way, so a count floor is not doing the work: a capable script with no
    // step and a step whose script lost its self-test both fail here. The second
    // direction matters — a stale step keeps printing green for an oracle that no
    // longer exists.
    let hosted: BTreeSet<String> = ci_lines
        .iter()
        .map(|line| {
            line.split_once(" #")
                .map_or(*line, |(code, _)| code.trim_end())
        })
        .filter_map(|line| {
            line.strip_prefix("- run: ")
                .or_else(|| line.strip_prefix("run: "))
        })
        .filter(|call| call.ends_with(" --self-test"))
        .map(|call| format!("- run: {call}"))
        .collect();
    assert_eq!(
        hosted, expected,
        "the hosted `--self-test` steps must be exactly the self-test-capable scripts"
    );
}

/// Negative twin of `hosted_pipeline_runs_every_unprivileged_self_test`: a
/// data-only `--self-test` mention must demand no hosted step. Fails pre-fix,
/// when the detector classifies the driver's registry row as capability. The
/// two-way guard lives on in the main test's unchanged `assert_eq`: a capable
/// script with no step and a stale step whose oracle is gone both still fail
/// there.
#[test]
fn hosted_self_test_detector_ignores_registry_data_mentions() {
    // Premise: the registry still carries a non-comment --self-test mention,
    // so this twin is load-bearing rather than vacuous.
    assert!(
        read("scripts/run-python-suites.py")
            .lines()
            .any(|line| { !line.trim_start().starts_with('#') && line.contains("--self-test") }),
        "twin premise: scripts/run-python-suites.py must still carry a \
         data-only --self-test mention"
    );
    // The detector must not classify registry data as capability ...
    assert!(
        !is_self_test_capable("scripts/run-python-suites.py"),
        "registry data naming another file's --self-test flag must not demand \
         a hosted step"
    );
    // ... and the hosted job must carry no such step.
    let ci = read(".github/workflows/ci.yml");
    assert!(
        !checks_job(&ci)
            .lines()
            .any(|line| line.trim().contains("run-python-suites.py --self-test")),
        "no hosted step may invoke the suite driver with --self-test"
    );
    // Positive control: a genuinely capable script is still detected, so the
    // exclusion cannot silently empty the whole derivation.
    assert!(
        is_self_test_capable("scripts/verify-canaries.sh"),
        "positive control: verify-canaries.sh implements --self-test"
    );
}

fn privileged_python_command_invoked(source: &str, file: &str) -> bool {
    // This additional recognizer reads the literal command forms used by the
    // owned launcher. It never executes shell text or treats argv payload as a
    // second command. The existing direct-sudo heuristic remains separate.
    fn words(line: &str) -> Option<Vec<String>> {
        let mut result = Vec::new();
        let mut word = String::new();
        let mut started = false;
        let mut quote = None;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            if let Some(delimiter) = quote {
                if ch == delimiter {
                    quote = None;
                } else if ch == '\\' && delimiter == '"' {
                    word.push(chars.next()?);
                } else {
                    word.push(ch);
                }
                continue;
            }
            match ch {
                '#' if !started => break,
                '\'' | '"' => {
                    quote = Some(ch);
                    started = true;
                }
                '\\' => {
                    word.push(chars.next()?);
                    started = true;
                }
                ch if ch.is_ascii_whitespace() => {
                    if started {
                        result.push(std::mem::take(&mut word));
                        started = false;
                    }
                }
                '<' | '>' | ';' | '|' | '&' => {
                    if started {
                        result.push(std::mem::take(&mut word));
                        started = false;
                    }
                    let mut operator = ch.to_string();
                    if ch == '<' && chars.peek() == Some(&'<') {
                        operator.push(chars.next()?);
                        if chars.peek() == Some(&'-') {
                            operator.push(chars.next()?);
                        }
                    }
                    result.push(operator);
                }
                _ => {
                    word.push(ch);
                    started = true;
                }
            }
        }
        if quote.is_some() {
            return None;
        }
        if started {
            result.push(word);
        }
        Some(result)
    }

    fn invokes(words: &[String], file: &str) -> bool {
        let mut args = words;
        if args.first().is_some_and(|word| word == "exec") {
            args = &args[1..];
        }
        if args.first().is_some_and(|word| word == "timeout") {
            args = &args[1..];
            while args.first().is_some_and(|word| word.starts_with('-')) {
                let value = matches!(args[0].as_str(), "-s" | "--signal" | "-k" | "--kill-after");
                args = &args[1..];
                if value {
                    let Some((_, rest)) = args.split_first() else {
                        return false;
                    };
                    args = rest;
                }
            }
            let Some((_, rest)) = args.split_first() else {
                return false;
            };
            args = rest; // The literal timeout duration.
        }
        match args.first().map(String::as_str) {
            Some("owned_launch") => {
                if args.get(1).map(String::as_str) != Some("root")
                    || args.get(5).map(String::as_str) != Some("--")
                {
                    return false;
                }
                args = &args[6..];
            }
            Some("sudo") => {
                args = &args[1..];
                while args.first().is_some_and(|word| word.starts_with('-')) {
                    let option = &args[0];
                    let value = matches!(option.as_str(), "-u" | "--user" | "-g" | "--group");
                    let end = option == "--";
                    args = &args[1..];
                    if end {
                        break;
                    }
                    if value {
                        let Some((_, rest)) = args.split_first() else {
                            return false;
                        };
                        args = rest;
                    }
                }
            }
            _ => return false,
        }
        let Some((python, rest)) = args.split_first() else {
            return false;
        };
        if python.rsplit('/').next() != Some("python3") {
            return false;
        }
        args = rest;
        while args
            .first()
            .is_some_and(|word| matches!(word.as_str(), "-I" | "-B" | "-u"))
        {
            args = &args[1..];
        }
        args.first()
            .is_some_and(|script| script.rsplit('/').next() == Some(file))
    }

    let mut command = String::new();
    let mut heredocs = std::collections::VecDeque::new();
    for line in source.lines() {
        if let Some((delimiter, strip_tabs)) = heredocs.front() {
            let candidate = if *strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if candidate == delimiter {
                heredocs.pop_front();
            }
            continue;
        }
        if command.is_empty() && line.trim_start().starts_with('#') {
            continue;
        }
        let continued = line.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 1;
        command.push_str(if continued {
            &line[..line.len() - 1]
        } else {
            line
        });
        if continued {
            command.push(' ');
            continue;
        }
        let Some(parsed) = words(&command) else {
            // A quoted shell word can span physical lines. Keep its context so
            // command-looking text inside it remains data.
            command.push('\n');
            continue;
        };
        command.clear();
        for pair in parsed.windows(2) {
            if matches!(pair[0].as_str(), "<<" | "<<-") {
                heredocs.push_back((pair[1].clone(), pair[0] == "<<-"));
            }
        }
        if invokes(&parsed, file) {
            return true;
        }
    }
    false
}

#[test]
fn hosted_python_privilege_recognizes_continued_sudo() {
    let source = r#"exec sudo -n --preserve-env=SOFTHSM2_CONF \
        python3 -I scripts/system-scope-supervisor.py \
        --receipt "$OWNED_RECEIPT" --root-group -- "$@"
"#;
    assert!(privileged_python_command_invoked(
        source,
        "system-scope-supervisor.py"
    ));
}

#[test]
fn hosted_python_privilege_recognizes_owned_root_launch() {
    for source in [
        r#"owned_launch root - out err -- python3 -I scripts/system-scope-sample.py"#,
        r#"owned_launch root - "$dir/sampler stdout" "$dir/sampler.stderr" -- \
            python3 -I "$PWD/scripts/system-scope-sample.py" \
            --pid "$STARGET_PID" --starttime "$STARGET_STARTTIME"
"#,
    ] {
        assert!(
            privileged_python_command_invoked(source, "system-scope-sample.py"),
            "owned root command was missed: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_rejects_non_invocations() {
    for source in [
        "# sudo python3 -I scripts/helper.py\n",
        r#"printf '%s\n' 'sudo python3 -I scripts/helper.py'"#,
        r#"message="sudo python3 -I scripts/helper.py""#,
        r#"python3 -I scripts/helper.py --message sudo"#,
        r#"owned_launch user - out err -- python3 -I scripts/helper.py --message sudo"#,
        r#"sudo python3 -I scripts/other.py --message scripts/helper.py"#,
        r#"sudo python3 -I scripts/helper.py.extra"#,
        r#"sudo python3 -c 'print("scripts/helper.py")'"#,
        r#"some_sudo python3 -I scripts/helper.py"#,
        r#"cat <<'BODY'
sudo python3 -I scripts/helper.py
owned_launch root - out err -- python3 -I scripts/helper.py
BODY
"#,
        r#"printf '%s\n' "sudo \
            python3 -I scripts/helper.py""#,
    ] {
        assert!(
            !privileged_python_command_invoked(source, "helper.py"),
            "a name mention became a privileged invocation: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_rejects_multiline_quoted_data() {
    for source in [
        "message=\"description\nowned_launch root - out err -- python3 -I scripts/helper.py\n\"\n",
        "printf '%s\\n' 'description\nsudo python3 -I scripts/helper.py\n'\n",
    ] {
        assert!(
            !privileged_python_command_invoked(source, "helper.py"),
            "quoted data became a privileged invocation: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_retains_direct_sudo_forms() {
    for source in [
        "sudo python3 -I scripts/helper.py\n",
        "exec sudo -n python3 -I scripts/helper.py\n",
        r#"timeout --signal=TERM --kill-after=5s 30s \
            sudo -n python3 -I "$PWD/scripts/helper.py" mapping
"#,
        "# This comment does not continue \\\nsudo python3 -I scripts/helper.py\n",
    ] {
        assert!(
            privileged_python_command_invoked(source, "helper.py"),
            "a real sudo command was missed: {source}"
        );
    }
}

#[test]
fn hosted_python_privilege_covers_real_owned_launcher_call_sites() {
    assert!(privileged_python_command_invoked(
        &read("scripts/system-scope-owned.sh"),
        "system-scope-supervisor.py"
    ));
    assert!(privileged_python_command_invoked(
        &read("scripts/system-scope-measure.sh"),
        "system-scope-sample.py"
    ));
    assert!(privileged_python_command_invoked(
        &read("scripts/system-scope-measure.sh"),
        "system-scope-receipt.py"
    ));
}

/// Every predicate the `COMMAND_BOUNDARY` sudo exclusion relies on: one
/// quoted sudo line, the table present, the full assignment verbatim, the
/// quoted line a bare literal, and exactly two literal `COMMAND_BOUNDARY`
/// mentions (definition plus the sole scanner membership use). This pins
/// literal reuse and assignment-shape edits only; a use that constructs
/// the name without the contiguous token is out of scope for this text pin.
fn checker_sudo_exclusion_holds(text: &str) -> Result<(), &'static str> {
    let quoted: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("\"sudo\"") || line.contains("'sudo'"))
        .collect();
    if quoted.len() != 1 {
        return Err("quotes sudo != 1x");
    }
    if !text.contains("COMMAND_BOUNDARY") {
        return Err("lost COMMAND_BOUNDARY");
    }
    if !text.contains(
        "COMMAND_BOUNDARY = {\n    \";\", \"&&\", \"||\", \"|\", \"then\", \"do\", \"done\", \"fi\", \"if\", \"else\", \"elif\",\n    \"python3\", \"sudo\", \"env\", \"PY\", \"EOF\",\n}\n",
    ) {
        return Err("boundary assignment changed");
    }
    if quoted[0].contains('(') || quoted[0].contains('[') || quoted[0].contains('=') {
        return Err("quoted sudo is no longer a bare literal");
    }
    if text.matches("COMMAND_BOUNDARY").count() != 2 {
        return Err("COMMAND_BOUNDARY use count != 2");
    }
    Ok(())
}

#[test]
fn sudo_exclusion_pin_rejects_computed_reuse() {
    let text = read("scripts/check-known-failing.py");
    assert!(checker_sudo_exclusion_holds(&text).is_ok());
    let probe = "\n\ndef review_probe_computed_privileged_call():\n    subprocess.run([sorted(COMMAND_BOUNDARY)[12], \"-n\", \"true\"], check=False)\n";
    assert!(
        checker_sudo_exclusion_holds(&(text.clone() + probe)).is_err(),
        "the pin must reject a computed reuse of the boundary set"
    );
}

/// A green hosted job must never imply a privileged or container lane ran.
/// The pipeline names every such lane verbatim as `UNRUN: <path>` (the
/// `verify-capability-tier.sh` idiom) in the log and the job summary, as its
/// first step after checkout so a later failure cannot suppress the list. The
/// set is derived here — every privileged script under `scripts/` minus the
/// ones the job runs
/// in full — and the label says whether the script's `--self-test` runs in
/// this job, so a lane whose self-test is hosted is not mislabelled as absent.
/// The same test owns the workflow's gate pins: the lint offline gates
/// (including the shipped musl/P0 configurations) and the release preview's
/// FULL and P0 builds.
#[test]
fn hosted_pipeline_names_every_unrun_privileged_lane() {
    let ci = read(".github/workflows/ci.yml");
    let script_roots = script_dirs();
    // A heuristic in both directions: it reads words, so an unprivileged script
    // whose prose happens to say "kind" is flagged, and a lane needing only
    // `setcap` or `runuser` is not. It errs toward declaring more UNRUN, which is
    // the honest direction; the set it produces is pinned exactly below.
    let is_privileged = |script: &str| {
        read(script)
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .any(|line| {
                line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|word| {
                        matches!(
                            word,
                            "sudo"
                                | "docker"
                                | "podman"
                                // `kind` is deliberately absent. It is the only
                                // English word in this list, so it fires on any
                                // script that reads a field named "kind" -- the
                                // PKCS#11 surface vocabulary uses exactly that,
                                // and the provider matrix lane is unprivileged.
                                // Nothing is lost: kind is Kubernetes IN Docker
                                // and cannot run without `docker` or `podman`,
                                // which both remain, and every lane naming kind
                                // today also names docker, kubectl or sudo.
                                | "kubectl"
                                | "bpftool"
                                | "capsh"
                                | "nsenter"
                                | "unshare"
                        )
                    })
            })
    };
    // A python helper names sudo and bpftool in its docstrings and in the evidence
    // it parses, so scanning its own text calls every validator privileged. What
    // actually makes one privileged is how it is invoked:
    // `sudo python3 -I scripts/dump-owned-bpf-maps.py`.
    let sudo_invoked = |script: &str| {
        // Its own text counts only for a quoted `sudo` argv token; the docstrings
        // and parsed evidence that made a plain word-scan useless never quote it.
        // `scripts/check-known-failing.py` is excluded from that rule: its one
        // quoted "sudo" is a shell-token boundary in COMMAND_BOUNDARY for parsing
        // workflow text, never a sudo argv invocation (it only runs the typed
        // probe, the cargo wrapper and cell --list-cells, all unprivileged).
        // The pin this exclusion relies on is checked by
        // `checker_sudo_exclusion_holds` (one quoted line, full assignment
        // verbatim, bare literal, exactly two literal mentions); a self-test
        // proves it rejects a direct computed reuse of the set.
        let own_text_quotes_sudo = read(script).lines().map(str::trim).any(|line| {
            !line.starts_with('#') && (line.contains("\"sudo\"") || line.contains("'sudo'"))
        });
        if script == "scripts/check-known-failing.py" {
            checker_sudo_exclusion_holds(&read(script))
                .expect("check-known-failing.py sudo exclusion pin failed: re-review the sudo_invoked exclusion");
        }
        if own_text_quotes_sudo && script != "scripts/check-known-failing.py" {
            return true;
        }
        let file = script.rsplit('/').next().unwrap_or(script).to_string();
        script_roots.iter().any(|dir| {
            fs::read_dir(dir)
                .expect("walk scripts")
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension().is_some_and(|e| e == "sh"))
                .any(|entry| {
                    let source = read(entry.path().to_str().unwrap_or_default());
                    source.lines().map(str::trim).any(|line| {
                        !line.starts_with('#')
                            && line.contains("sudo")
                            && line.contains(file.as_str())
                    }) || privileged_python_command_invoked(&source, &file)
                })
        })
    };
    // Fail closed. `- run: <script>` is a full lane run and
    // `- run: <script> --self-test` is not. The attach lane's exact
    // `--diagnose-skips` call still runs both full lanes and their oracles;
    // it only adds bounded failure attribution. Every other way of invoking
    // a lane (`bash scripts/x.sh`, `./scripts/x.sh`, a call inside a `run: |`
    // block, an extra argument) is refused rather than quietly treated as "did
    // not run in full", which would leave this job printing `UNRUN:` for a lane
    // that had just run. Comments and the block's own lines are not invocations.
    // Both extensions, because the derivation below covers `.py` too — a `.py`
    // lane run in full would otherwise stay on the UNRUN list. The split is the
    // inverse of a path character rather than a list of separators: enumerating
    // separators is what let `scripts/x.sh;` through, and the list was still
    // missing backtick, brackets and comma one round later.
    fn is_lane(token: &str) -> bool {
        token.contains("scripts/") && (token.ends_with(".sh") || token.ends_with(".py"))
    }
    fn lane_call(line: &str) -> Option<(&str, bool)> {
        // `- name:` above a step is an ordinary edit, so accept bare `run:` too.
        let call = line
            .strip_prefix("- run: ")
            .or_else(|| line.strip_prefix("run: "))?;
        if call == "scripts/verify-attach-e2e.sh --diagnose-skips" {
            return Some(("scripts/verify-attach-e2e.sh", true));
        }
        let call = call.strip_prefix("python3 -I ").unwrap_or(call);
        let (command, tail) = call.split_once(' ').unwrap_or((call, ""));
        match (command.starts_with("scripts/") && is_lane(command), tail) {
            (true, "") => Some((command, true)),
            (true, "--self-test") => Some((command, false)),
            _ => None,
        }
    }
    // Exercise the same classifier that derives hosted_full below. Broader
    // flag or path matching would silently change the UNRUN/scope claims.
    for (line, command, full) in [
        (
            "- run: scripts/verify-attach-e2e.sh --diagnose-skips",
            "scripts/verify-attach-e2e.sh",
            true,
        ),
        (
            "run: scripts/verify-attach-e2e.sh --diagnose-skips",
            "scripts/verify-attach-e2e.sh",
            true,
        ),
        (
            "run: scripts/verify-attach-e2e.sh",
            "scripts/verify-attach-e2e.sh",
            true,
        ),
        (
            "run: scripts/verify-attach-e2e.sh --self-test",
            "scripts/verify-attach-e2e.sh",
            false,
        ),
        (
            "run: python3 -I scripts/run-python-suites.py",
            "scripts/run-python-suites.py",
            true,
        ),
        (
            "run: python3 -I scripts/run-python-suites.py --self-test",
            "scripts/run-python-suites.py",
            false,
        ),
    ] {
        assert_eq!(lane_call(line), Some((command, full)), "{line:?}");
    }
    for line in [
        "run: scripts/verify-attach-e2e.sh --unknown",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips --unknown",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips --self-test",
        "run: scripts/verify-attach-e2e.sh --self-test --diagnose-skips",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips --diagnose-skips",
        "run: scripts/verify-attach-e2e.sh --diagnose-skips && scripts/verify-inspect-doctor.sh",
        "run: echo scripts/verify-attach-e2e.sh --diagnose-skips",
        "name: scripts/verify-attach-e2e.sh --diagnose-skips",
        "scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: ./scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: /elsewhere/scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: scripts/fixtures/verify-attach-e2e.sh --diagnose-skips",
        "run: bash scripts/verify-attach-e2e.sh --diagnose-skips",
        "run: scripts/verify-inspect-doctor.sh --diagnose-skips",
        "run: python3 -I scripts/run-python-suites.py --diagnose-skips",
        "run: python3 -I scripts/verify-attach-e2e.sh --diagnose-skips",
    ] {
        assert_eq!(lane_call(line), None, "unreviewed invocation {line:?}");
    }
    let names_lane = |line: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '/' | '_' | '-'))
            .any(is_lane)
    };
    let dependency_helpers = [
        "scripts/prepare-dependencies.py",
        "scripts/prepared-dependency-tools.sh",
        "scripts/check-prepared-dependencies.py",
    ];
    let named_scripts = |line: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '/' | '_' | '-'))
            .filter(|token| is_lane(token))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let is_exact_dependency_helper_call = |line: &str| {
        let line = line.strip_prefix("- ").unwrap_or(line);
        matches!(
            line,
            "run: python3 -I scripts/prepare-dependencies.py"
                | "run: python3 -I scripts/prepare-dependencies.py --check"
                | ". scripts/prepared-dependency-tools.sh"
                | r#""$P11SCOPE_PREPARED_PYTHON" -I scripts/check-prepared-dependencies.py \"#
        )
    };
    let named_prepare = "run: python3 -I scripts/prepare-dependencies.py";
    let unnamed_prepare = format!("- {named_prepare}");
    assert!(is_exact_dependency_helper_call(named_prepare));
    assert!(is_exact_dependency_helper_call(&unnamed_prepare));
    let helper_plus_lane = format!("{unnamed_prepare} && scripts/verify-inspect-doctor.sh");
    assert!(!is_exact_dependency_helper_call(&helper_plus_lane));
    assert!(
        named_scripts(&helper_plus_lane)
            .iter()
            .any(|script| !dependency_helpers.contains(&script.as_str()))
    );
    let mut hosted_full: BTreeSet<&str> = BTreeSet::new();
    // Scoped to the checks job: the label says "runs in this job", so a step that
    // exists only in another job must not satisfy it. The full-run sweep below
    // stays on the whole file — a lane run from any job has run.
    let checks = checks_job(&ci);
    let run_calls: BTreeSet<&str> = checks
        .lines()
        .map(str::trim)
        .filter_map(command_of)
        .collect();
    // A lane named anywhere but the checks job is refused rather than credited as
    // a full run: `hosted_full` feeds the `scope:` line, whose text is a claim
    // about THIS job, so the two must be scoped alike.
    // SYSPLAN residual: three jobs outside the checks job may name lanes, each
    // with its gate pinned. None runs on the push/PR success path (manual
    // dispatch or post-failure evidence only), so the checks job's UNRUN and
    // scope: claims keep their exact meaning. A new script in any of these
    // jobs fails here until this table is taught about it first. The required
    // unprivileged comparison job is admitted separately below.
    let manual_jobs: [(&str, &str, &[&str]); 3] = [
        (
            "privileged-e2e",
            "github.event_name == 'workflow_dispatch'",
            &["scripts/system-scope-measure.sh"],
        ),
        (
            "release-preview",
            "github.event_name == 'workflow_dispatch'",
            &[
                "scripts/build-release.sh",
                "scripts/export-source.py",
                "scripts/release-notices.py",
                "scripts/package-release.py",
            ],
        ),
        (
            "quarantine",
            concat!(
                "if: ${{ failure() && (needs.tests.result == 'failure' || ",
                "needs.contracts.result == 'failure' || needs.scripts.result == 'failure' || ",
                "needs.bpf-noninterference.result == 'failure') }}",
            ),
            &["scripts/run-flake-quarantine.sh"],
        ),
    ];
    fn manual_job_reference_admitted(
        job: &str,
        line: &str,
        script: &str,
        lanes: &[&str],
        dependency_helpers: &[&str],
    ) -> bool {
        // Schema validation reads these two pinned assignments; it does not
        // execute the Knative lane or add it to the job's runnable lane set.
        let read_only_pin = job == "release-preview"
            && script == "scripts/knative-e2e.sh"
            && matches!(
                line,
                "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh)"
                    | "digest=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh)"
            );
        dependency_helpers.contains(&script) || lanes.contains(&script) || read_only_pin
    }
    let preview_lanes = manual_jobs
        .iter()
        .find(|(job, _, _)| *job == "release-preview")
        .unwrap()
        .2;
    for line in [
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh)",
        "digest=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh)",
    ] {
        assert!(manual_job_reference_admitted(
            "release-preview",
            line,
            "scripts/knative-e2e.sh",
            preview_lanes,
            &dependency_helpers,
        ));
        for job in ["checks", "privileged-e2e", "quarantine"] {
            assert!(
                !manual_job_reference_admitted(
                    job,
                    line,
                    "scripts/knative-e2e.sh",
                    preview_lanes,
                    &dependency_helpers,
                ),
                "read-only pin extraction is not admitted in {job}"
            );
        }
    }
    for line in [
        "scripts/knative-e2e.sh",
        "run: scripts/knative-e2e.sh",
        "bash scripts/knative-e2e.sh",
        "source scripts/knative-e2e.sh",
        ". scripts/knative-e2e.sh",
        "version=$(scripts/knative-e2e.sh)",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh) && true",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh); scripts/knative-e2e.sh",
        "digest=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh); bash scripts/knative-e2e.sh",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' ./scripts/knative-e2e.sh)",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/other.sh)",
        "version=$(sed -n 's/^CRDS_SHA256=//p' scripts/knative-e2e.sh)",
        "digest=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh)",
        "version=$(sed -n 's/KNATIVE_VERSION=//p' scripts/knative-e2e.sh)",
        "version=$(sed -n 's/^KNATIVE_VERSION=//p' scripts/knative-e2e.sh --run)",
    ] {
        assert!(
            !manual_job_reference_admitted(
                "release-preview",
                line,
                "scripts/knative-e2e.sh",
                preview_lanes,
                &dependency_helpers,
            ),
            "unreviewed Knative reference {line:?}"
        );
    }
    let mut outside = ci.replacen(checks, "", 1);
    for (job, gate, lanes) in manual_jobs {
        let block = block_under(&ci, &format!("  {job}:"));
        assert!(
            block.contains(gate),
            "{job} must carry its {gate} gate: without it the lane would run on the push/PR \
             path and the checks job's UNRUN claim would be false",
        );
        for line in block.lines().map(str::trim) {
            let line = line
                .split_once(" #")
                .map_or(line, |(code, _)| code.trim_end());
            if line.starts_with('#') || !names_lane(line) {
                continue;
            }
            for script in named_scripts(line) {
                assert!(
                    manual_job_reference_admitted(job, line, &script, lanes, &dependency_helpers),
                    "{job} names {script}, outside its documented lane set {lanes:?}: teach the \
                     table about it first",
                );
            }
        }
        for lane in lanes {
            assert!(
                block.lines().map(str::trim).any(|line| {
                    let line = line
                        .split_once(" #")
                        .map_or(line, |(code, _)| code.trim_end());
                    !line.starts_with('#') && line.contains(lane)
                }),
                "{job} never names its documented lane {lane}: the table rotted",
            );
        }
        outside = outside.replacen(block, "", 1);
    }
    // This required job runs an unprivileged build comparison outside checks.
    // Admit only its reviewed gates and two exact driver call lines; do not
    // credit it to this checks job's hosted_full or UNRUN/scope claims.
    assert_hosted_bpf_external_lane_calls(&ci).unwrap();
    let comparison = block_under(&ci, "  bpf-noninterference:");
    outside = outside.replacen(comparison, "", 1);
    // The other check jobs and the coverage jobs name two kinds of script and
    // no lane: the dependency helpers, and the test-gate partition helper,
    // which only narrows the workspace test gate's `--all-targets` (every call
    // of it is pinned verbatim by
    // `hosted_pipeline_partitions_the_workspace_test_gate`; its own
    // `--self-test` is an ordinary step of the checks job).
    let partition_helper = "scripts/ci-test-partition.py";
    let outside_line_admitted = |line: &str| {
        let scripts = named_scripts(line);
        let dependency_only = !scripts.is_empty()
            && scripts.iter().all(|script| {
                dependency_helpers.contains(&script.as_str()) || script == partition_helper
            });
        line.starts_with('#') || !names_lane(line) || dependency_only
    };
    for rejected in [
        "python3 -I scripts/check-bpf-noninterference.py \\",
        "run: scripts/verify-inspect-doctor.sh",
        "run: python3 -I scripts/prepare-dependencies.py && scripts/verify-inspect-doctor.sh",
    ] {
        assert!(
            !outside_line_admitted(rejected),
            "a known comparison or arbitrary lane outside its admitted job must be rejected"
        );
    }
    for line in outside.lines().map(str::trim) {
        let line = line
            .split_once(" #")
            .map_or(line, |(code, _)| code.trim_end());
        assert!(
            outside_line_admitted(line),
            "a lane is named outside the checks job: {line:?}. The UNRUN and scope \
             claims are about that job alone; running a lane elsewhere needs the \
             derivation taught about it first"
        );
    }
    for line in checks.lines().map(str::trim) {
        // Trailing YAML comments are not invocations.
        let line = line
            .split_once(" #")
            .map_or(line, |(code, _)| code.trim_end());
        if line.starts_with('#') || line.starts_with("UNRUN: ") || line.starts_with("scope: ") {
            continue;
        }
        if !names_lane(line) {
            continue;
        }
        let scripts = named_scripts(line);
        if !scripts.is_empty()
            && scripts
                .iter()
                .all(|script| dependency_helpers.contains(&script.as_str()))
        {
            assert!(
                is_exact_dependency_helper_call(line),
                "unreadable dependency preparation invocation {line:?}"
            );
            continue;
        }
        match lane_call(line) {
            Some((command, true)) => {
                hosted_full.insert(command);
            }
            Some((_, false)) => {}
            None => panic!(
                "unreadable lane invocation {line:?}: the UNRUN derivation reads only \
                 `run: <script>` and `run: <script> --self-test`, optionally via \
                 `python3 -I`, plus the exact direct call \
                 `run: scripts/verify-attach-e2e.sh --diagnose-skips`. \
                 If this line does not invoke a lane, keep the script path \
                 out of it; if it does, the derivation cannot tell, and the block would \
                 be wrong about what ran"
            ),
        }
    }
    // WP-1: lanes that run hosted in another workflow, not in ci.yml's
    // checks job, so they are not UNRUN hosted. Each must still be named
    // there, or the exclusion rots and this fails until the UNRUN line
    // returns or the table is taught about the move.
    let hosted_elsewhere = [
        "scripts/system-scope-measure.sh",
        "scripts/matrix/verify-container-image.sh",
        // The privileged provider-matrix cells: privileged-tests.yml runs
        // them as root through scripts/ci/run-cell-script.sh's name
        // dispatch, so the lane body is hosted there, not UNRUN.
        "scripts/ci/provider-matrix-cell.sh",
    ];
    let priv_yml = read(".github/workflows/privileged-tests.yml");
    for lane in &hosted_elsewhere {
        assert!(
            priv_yml.contains(lane),
            "{lane} no longer runs in privileged-tests.yml: re-add its UNRUN line or fix the table"
        );
    }
    let mut expected = BTreeSet::new();
    for dir in &script_roots {
        for entry in fs::read_dir(dir).expect("walk scripts") {
            let path = entry.expect("script entry").path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let path = path.to_str().expect("utf-8 script path").to_string();
            // Not just `verify-` lanes, and not just shell: `build-release.sh`
            // (the W8 release receipt), `attach-pod.sh`, `bench-overhead.sh` and
            // `dump-owned-bpf-maps.py` are privileged too, and each has a hosted
            // `--self-test` whose green step would otherwise stand unqualified.
            if (name.ends_with(".sh") || name.ends_with(".py"))
                && !["gates.sh", "lib.sh", "cleanup-traps.sh"].contains(&name)
                // Lazily: the walk also yields `scripts/fixtures/`, which is a
                // directory and cannot be read as a file.
                && (if name.ends_with(".py") {
                    sudo_invoked(&path)
                } else {
                    is_privileged(&path)
                })
                && !hosted_full.contains(path.as_str())
                && !hosted_elsewhere.contains(&path.as_str())
            {
                expected.insert(path);
            }
        }
    }

    // Match the action, not its version: bumping checkout is an innocent edit,
    // and pinning the tag made it fail here with a message about step order.
    // `- uses:` or, under a `- name:` label, a bare `uses:` — match the key.
    let after_checkout = checks
        .split_once("uses: actions/checkout@")
        .and_then(|(_, rest)| rest.split_once('\n'))
        .map(|(_, rest)| rest)
        .expect("the checks job must check out the repository");
    assert!(
        after_checkout
            .lines()
            .take_while(|line| !line.starts_with("      # UNRUN lanes begin"))
            // checkout's own `with:` block is indented deeper and is not a step.
            .all(|line| line.starts_with("        ")),
        "the UNRUN lanes block must be the first step after checkout"
    );
    let block = between(&ci, "# UNRUN lanes begin", "# UNRUN lanes end");
    let block_lines: Vec<&str> = block.lines().map(str::trim).collect();
    let named: BTreeSet<String> = block_lines
        .iter()
        .filter_map(|line| line.strip_prefix("UNRUN: "))
        .flat_map(|line| {
            line.split_whitespace()
                .filter(|t| t.starts_with("scripts/"))
        })
        .map(str::to_string)
        .collect();
    assert_eq!(
        named, expected,
        "UNRUN lines must name exactly the derived lane set"
    );
    // The block's positive claim is `scope:`, not a status: it is printed before
    // any of the work it names has run, so on a failed run it would otherwise be
    // archived asserting steps that never executed. Its lane list is derived in
    // both directions — it can neither omit a lane the job runs nor claim one it
    // does not.
    let scope_line = block_lines
        .iter()
        .find(|line| line.starts_with("scope: "))
        .expect("the block must also state this job's scope");
    let scope_named: BTreeSet<&str> = scope_line
        .split_whitespace()
        .map(|token| token.trim_end_matches(','))
        .filter(|token| token.starts_with("scripts/"))
        .collect();
    assert_eq!(
        scope_named, hosted_full,
        "the scope: line must name exactly the lanes this job runs in full"
    );
    // The rest of that line is prose, so pin the steps it claims.
    // Full strings: "test --locked" alone was also matched by the diagnostic
    // step, so deleting the workspace test gate left this claim standing.
    assert_hosted_offline_gates(&ci).unwrap();
    assert_release_preview_builds_full_and_p0(&ci).unwrap();
    let dockerfile = read("deploy/Dockerfile.observer");
    assert_release_preview_image_consumes_full_prebuild(&ci, &dockerfile).unwrap();
    // A removed shipped-configuration step must fail, not silently narrow the
    // push gate back to gnu FULL: drop each new lint gate line in turn.
    for gate in [
        "check --locked --offline --workspace --all-targets --target x86_64-unknown-linux-musl",
        "clippy --locked --offline --workspace --all-targets --target x86_64-unknown-linux-musl -- -D warnings",
        "check --locked --offline --workspace --all-targets --no-default-features --features stub-object-attributes",
        "check --locked --offline --workspace --all-targets --no-default-features --features stub-object-attributes --target x86_64-unknown-linux-musl",
    ] {
        let step = format!("- run: cargo +\"$(cat .release-rust-version)\" {gate}\n");
        let dropped = ci.replacen(&step, "", 1);
        assert!(
            assert_hosted_offline_gates(&dropped).is_err(),
            "removing the lint {gate} step must fail"
        );
        let online = gate.replacen(" --offline", "", 1);
        let online_ci = ci.replacen(gate, &online, 1);
        assert!(
            assert_hosted_offline_gates(&online_ci).is_err(),
            "removing --offline from the lint {gate} step must fail"
        );
    }
    // The same for the preview's P0 half: without its own receipt run and
    // packaging the job proves FULL only.
    for marker in [
        "scripts/build-release.sh --capture-mode p0",
        "python3 -I scripts/package-release.py \\\n            --capture-mode p0 \\",
    ] {
        let dropped = ci.replacen(marker, "", 1);
        assert!(
            assert_release_preview_builds_full_and_p0(&dropped).is_err(),
            "removing the preview {marker:?} step must fail"
        );
    }
    // The P0 pre-build must keep its own target dir: without it the P0
    // bytes overwrite the FULL binary the image copies.
    let default_dir = ci.replacen(" --target-dir target/p0-preview", "", 1);
    assert!(
        assert_release_preview_image_consumes_full_prebuild(&default_dir, &dockerfile).is_err(),
        "a P0 pre-build writing the default target dir must fail"
    );
    let bpf_driver = read("scripts/check-bpf-noninterference.py");
    assert_hosted_dependency_preparation(&ci, &bpf_driver).unwrap();
    for marker in [
        "--metadata \"Cargo.toml=$RUNNER_TEMP/root-metadata.json\"",
        "--metadata \"crates/ebpf/Cargo.toml=$RUNNER_TEMP/bpf-metadata.json\" --ledger",
    ] {
        let missing = ci.replacen(marker, "", 1);
        assert!(
            assert_hosted_dependency_preparation(&missing, &bpf_driver).is_err(),
            "removing either metadata context must fail preparation activation"
        );
    }
    let prepare = "run: python3 -I scripts/prepare-dependencies.py";
    let first_project =
        "run: cargo +\"$(cat .release-rust-version)\" fetch --locked --manifest-path Cargo.toml";
    let moved = ci.replacen(prepare, "", 1).replacen(
        first_project,
        &format!("{first_project}\n        {prepare}"),
        1,
    );
    assert!(
        assert_hosted_dependency_preparation(&moved, &bpf_driver).is_err(),
        "dependency reconstruction after the first project operation must fail"
    );
    for gate in ["check", "test", "clippy"] {
        let offline = format!("{gate} --locked --offline --workspace");
        let online = format!("{gate} --locked --workspace");
        let missing_offline = ci.replacen(&offline, &online, 1);
        assert!(
            assert_hosted_offline_gates(&missing_offline).is_err(),
            "removing --offline from the {gate} gate must fail"
        );
    }
    // The test gate runs in two places; dropping --offline from either share
    // must fail, not only from the first one found.
    let contracts = job_block(&ci, "contracts");
    let online_contracts = ci.replacen(
        contracts,
        &contracts.replace(
            "test --locked --offline --workspace",
            "test --locked --workspace",
        ),
        1,
    );
    assert!(
        assert_hosted_offline_gates(&online_contracts).is_err(),
        "removing --offline from the contracts share of the test gate must fail"
    );
    for path in &expected {
        for line in block_lines
            .iter()
            .filter(|line| line.contains(path.as_str()))
        {
            assert!(
                line.starts_with("UNRUN: "),
                "{path} appears in the block without the UNRUN: prefix: {line:?}"
            );
        }
        let interpreter = if path.ends_with(".py") {
            "python3 -I "
        } else {
            ""
        };
        let self_test = format!("{interpreter}{path} --self-test");
        let note = if run_calls.contains(self_test.as_str()) {
            "only its unprivileged self-test runs in this job"
        } else {
            "no self-test"
        };
        let expected_line = format!(
            "UNRUN: {path} (privileged/container lane body UNRUN hosted; {note}; local run needs owner approval)"
        );
        assert!(
            block_lines.contains(&expected_line.as_str()),
            "missing verbatim lane line: {expected_line}"
        );
    }
    assert!(
        block.contains(">>\"$GITHUB_STEP_SUMMARY\""),
        "the UNRUN block must append to the job summary"
    );
    // Step summaries are not archived; the job log is, and the whole archive-log
    // job exists to retain it. Dropping this `cat` would silently empty it.
    assert!(
        block_lines.contains(&"cat \"$RUNNER_TEMP/lanes.txt\""),
        "the UNRUN block must also print the list to the job log"
    );
    // A command substitution inside the heredoc cannot trip `set -e`, so a failed
    // rev-parse would render the exit anchor blank on a green step.
    assert!(
        block.contains("TREE=$(git rev-parse") && block.contains("tree $TREE"),
        "the tree hash must be assigned before the heredoc, not substituted inside it"
    );
}

/// The published observer image runs the observer by default: `docker run
/// IMAGE <p11scope args>` must reach p11scope, while the in-cluster entry
/// script stays available by explicit name for `kubectl exec`. The image
/// stays minimal (one digest-pinned base plus a scratch runtime, the staged
/// static binary, the entry script, the license texts) and keeps its
/// build-time smoke of the binaries and the licenses.
#[test]
fn observer_image_runs_p11scope_by_default() {
    let dockerfile = read("deploy/Dockerfile.observer");
    for marker in [
        "ENTRYPOINT [\"/usr/local/bin/p11scope\"]",
        "CMD [\"--help\"]",
        "COPY target/x86_64-unknown-linux-musl/release/p11scope /usr/local/bin/p11scope",
        "COPY scripts/k8s-profile-entry.sh /usr/local/bin/k8s-profile-entry",
        "COPY LICENSE /usr/share/licenses/p11scope/LICENSE",
        "COPY LICENSES/ /usr/share/licenses/p11scope/LICENSES/",
        "/usr/local/bin/p11scope --help >/dev/null",
        "/usr/local/bin/k8s-profile-entry --self-test",
        "test -f /usr/share/licenses/p11scope/LICENSE",
        "only effective for uid 0",
        // The image marker `doctor` reads to name `docker run` flags
        // instead of `setcap` (with `/.dockerenv` and
        // `/run/.containerenv` fallbacks).
        "ENV P11SCOPE_IMAGE=1",
    ] {
        require_contract_marker(&dockerfile, marker, "observer image")
            .expect("observer image contract");
    }
    let from = dockerfile
        .lines()
        .find(|line| line.starts_with("FROM "))
        .expect("the observer image has one base");
    assert!(
        from.contains("@sha256:"),
        "the observer base must stay digest-pinned: {from}"
    );
    assert!(
        !dockerfile.contains("ENTRYPOINT [\"/usr/local/bin/k8s-profile-entry\"]"),
        "the cluster entry script must not swallow docker run arguments"
    );
    let release = read("deploy/Dockerfile.observer-release");
    for marker in [
        "ENTRYPOINT [\"/usr/local/bin/p11scope\"]",
        "CMD [\"--help\"]",
        "ARG TARBALL",
        "ARG TARBALL_SHA256",
        "COPY ${TARBALL}",
        "COPY scripts/k8s-profile-entry.sh /usr/local/bin/k8s-profile-entry",
        "sha256sum -c",
        "/usr/local/bin/p11scope --help >/dev/null",
        "/usr/local/bin/k8s-profile-entry --self-test",
        "test -f /usr/share/licenses/p11scope/LICENSE",
        "test -f /usr/share/licenses/p11scope/notices/NOTICES.md",
        "RELEASE.json",
        "org.opencontainers.image.source",
        "only effective for uid 0",
        // The image marker `doctor` reads to name `docker run` flags
        // instead of `setcap` (with `/.dockerenv` and
        // `/run/.containerenv` fallbacks).
        "ENV P11SCOPE_IMAGE=1",
    ] {
        require_contract_marker(&release, marker, "observer release image")
            .expect("observer release image contract");
    }
    let release_from = release
        .lines()
        .find(|line| line.starts_with("FROM "))
        .expect("the release image has one base");
    assert!(
        release_from.contains("@sha256:"),
        "the release base must stay digest-pinned: {release_from}"
    );
    assert!(
        !release.contains("ENTRYPOINT [\"/usr/local/bin/k8s-profile-entry\"]"),
        "the cluster entry script must not swallow docker run arguments"
    );
    // A comment mentioning COPYRIGHT must not satisfy this: the release
    // file needs a real `test -f` for the installed file and the dev file
    // a real COPY instruction. The path is the final-image path, not the
    // build stage: a stage-only check would pass without installing.
    assert!(
        release.lines().any(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with('#')
                && trimmed.contains("test -f")
                && trimmed.contains("/usr/share/licenses/p11scope/COPYRIGHT")
        }),
        "observer release image must prove COPYRIGHT at the installed path"
    );
    assert!(
        dockerfile.lines().any(|line| {
            let trimmed = line.trim_start();
            (trimmed.starts_with("COPY ") || trimmed.starts_with("COPY\t"))
                && trimmed.contains("/usr/share/licenses/p11scope/COPYRIGHT")
        }),
        "observer image must COPY COPYRIGHT to the installed path"
    );
}

/// The observer images ship the smallest runtime with the same behaviour: a
/// scratch final stage, one digest-pinned static busybox installed only as
/// /bin/sh plus the applets the pod needs, the static observer, the entry
/// script and the license texts. No package manager, no TLS/crypto
/// libraries, no shell beyond busybox. The busybox pin, its notice and the
/// applet allowlist stay identical in both files; widening the set is a
/// contract change, not a quiet edit.
#[test]
fn observer_images_run_on_scratch_with_pinned_busybox() {
    // sh runs the entry script, the DaemonSet idle command and the posture
    // probes; cat/chmod/dirname/find/grep/mkdir/mktemp/printf/rm/test/tr are
    // what k8s-profile-entry.sh (including --self-test) invokes; sleep idles
    // the DaemonSet pod; touch proves the read-only root; tar serves
    // `kubectl cp`. `[` is test under its other name. `id` has no in-pod
    // consumer; `exec` is a shell builtin, not an applet.
    let applets = [
        "[", "cat", "chmod", "dirname", "find", "grep", "mkdir", "mktemp", "printf", "rm", "sh",
        "sleep", "tar", "test", "touch", "tr",
    ];
    let busybox_pin = "busybox:1.37.0-musl@sha256:f6a95d611e0a8780fabdb2aec43e31275b2720dfefa3e41b16835bfc42454478";
    for path in [
        "deploy/Dockerfile.observer",
        "deploy/Dockerfile.observer-release",
    ] {
        let dockerfile = read(path);
        let froms: Vec<&str> = dockerfile
            .lines()
            .filter(|line| line.starts_with("FROM "))
            .collect();
        assert!(!froms.is_empty(), "{path} has no FROM line");
        assert_eq!(
            froms[froms.len() - 1],
            "FROM scratch",
            "{path} must run its final stage FROM scratch"
        );
        assert_eq!(
            froms
                .iter()
                .filter(|line| line.contains(busybox_pin))
                .count(),
            1,
            "{path} must pin exactly one busybox base"
        );
        for marker in [
            "COPY --from=",
            "/bin/busybox",
            "notices/BUSYBOX.md",
            "ENV PATH=",
            "BusyBox v1.37.0",
            "mkdir -p /usr/share/licenses/p11scope/notices /tmp /var/tmp",
            "chmod 1777 /tmp /var/tmp",
        ] {
            require_contract_marker(&dockerfile, marker, path)
                .expect("observer scratch runtime contract");
        }
        for banned in ["apk add", "apt-get", "alpine:"] {
            assert!(
                !dockerfile.contains(banned),
                "{path} must not carry {banned:?}"
            );
        }
        let allowlist = dockerfile
            .lines()
            .find_map(|line| line.trim_start().strip_prefix("APPLETS='"))
            .and_then(|rest| rest.split('\'').next());
        assert!(
            allowlist.is_some(),
            "{path} must state its busybox applet allowlist"
        );
        let allowlist: Vec<&str> = allowlist.unwrap_or_default().split_whitespace().collect();
        assert_eq!(
            allowlist, applets,
            "{path} installs exactly the applets the pod needs"
        );
        assert_eq!(
            dockerfile
                .matches("/bin/busybox ls /bin | grep -c .")
                .count(),
            1,
            "{path} must check the /bin entry count exactly once"
        );
    }
}

/// A step cannot read its own job's log, and a `tee` wrapper would break every
/// exact-line pin above, so a second job fetches each finished check job's log
/// through the Actions API and keeps them as a run artifact. Its token gets
/// `actions: read` and nothing else; the top-level `contents: read` and the
/// check jobs stay as they are.
#[test]
fn hosted_pipeline_retains_the_job_log() {
    let ci = read(".github/workflows/ci.yml");
    let archive = block_under(&ci, "  archive-log:");
    // Comments and blank lines are not permissions; a trailing comment on one is
    // not part of its value either.
    fn permission_lines(block: &str) -> Vec<&str> {
        block
            .lines()
            .map(|line| {
                line.split_once(" #")
                    .map_or(line, |(code, _)| code.trim_end())
            })
            .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            .collect()
    }
    assert_eq!(
        permission_lines(block_under(&ci, "permissions:")),
        ["  contents: read"],
        "the workflow default must stay exactly contents: read - the check and coverage \
         jobs have no job-level block, so they inherit this while building third-party crates"
    );
    for job in CARGO_JOBS {
        assert!(
            !job_block(&ci, job).contains("    permissions:"),
            "{job} must not gain a job-level permissions block"
        );
    }
    assert_eq!(
        permission_lines(block_under(archive, "    permissions:")),
        ["      actions: read"],
        "archive-log must hold exactly one permission, actions: read"
    );
    // The archive covers every check job, as the Actions API names them: the
    // job id, except that each contracts shard is its own job, named by the
    // shard. A shard added to the matrix without a log, or a check job added
    // without one, fails here.
    let shards = contracts_shard_count(&ci).unwrap();
    for job in ["lint", "audit", "tests", "bpf-noninterference", "scripts"] {
        assert!(
            !job_block(&ci, job).contains("\n    name:"),
            "{job} must keep its job id as its name: archive-log finds its log by that name"
        );
    }
    assert!(
        job_block(&ci, "contracts").starts_with("    name: contracts-${{ matrix.shard }}\n"),
        "each contracts shard must be named contracts-<shard>: archive-log finds its log by that name"
    );
    let mut names = Vec::new();
    for job in CHECK_JOBS {
        if job == "contracts" {
            names.extend((1..=shards).map(|shard| format!("contracts-{shard}")));
        } else {
            names.push(job.to_string());
        }
    }
    let needs = format!("    needs: [{}]\n", CHECK_JOBS.join(", "));
    let listed = format!("      CHECK_JOBS: {}\n", names.join(" "));
    for required in [
        needs.as_str(),
        listed.as_str(),
        "for job in $CHECK_JOBS; do",
        // Not always(): a cancelled run must not publish a truncated log under
        // the same artifact name as a complete one. A deduplicated run skips
        // every check job and has no log to keep.
        "    if: ${{ !cancelled() && !contains(needs.*.result, 'skipped') }}\n",
        "- uses: actions/upload-artifact@",
        "if-no-files-found: error\n",
        "/actions/jobs/$JOB_ID/logs\"",
        "for attempt in ",
        // The jobs-list fetch retries bounded (a transient 502 killed a real
        // run's archive); selection stays exact-name and now fetches
        // id+created_at pairs so a rerun's duplicate name stays separable.
        "for list_attempt in 1 2 3; do",
        r#"select(.name == \"$job\") | \"\(.id) \(.created_at)\""#,
        // Retry exhaustion fails LOUD with the observed rows, never silent
        // under bash -e.
        r#"echo "job $job: no jobs-list entry after 3 attempts; last rows observed: [${JOB_ROWS:-none}]" >&2"#,
        // grep -c exits 1 on zero matches, which under bash -e would kill the
        // step silently, so the count carries `|| true` while the loud check
        // below owns the failure.
        r#"JOB_COUNT=$(printf '%s\n' "$JOB_ROWS" | grep -c '^[0-9][0-9]* ' || true)"#,
        // After a rerun one name can list twice: keep the latest attempt
        // (greatest created_at, greatest id breaking a tie) and exactly one
        // id — never splice two ids into one URL.
        r#"JOB_ID=$(printf '%s\n' "$JOB_ROWS" | grep '^[0-9][0-9]* ' | sort -k2,2 -k1,1n | tail -n 1 | cut -d' ' -f1)"#,
        r#"echo "job $job: no numeric job id among rows: [$JOB_ROWS]" >&2"#,
        // Every job echoes the archived id with the listed count/ids, so the
        // next listing-shape surprise is diagnosable from the log itself.
        r#"echo "job $job: archiving job id $JOB_ID ($JOB_COUNT listed: $JOB_IDS)""#,
        // Without this the loop's hardcoded exit number is load-bearing: shortening
        // the attempt list would fall through with the empty file `gh api` created.
        // A simple command, not an `&&` list: only this form aborts the step.
        r#"test -s "$RUNNER_TEMP/checks-logs/$job.log""#,
        // An attempt that wrote nothing must not count as success: the retry
        // window answers 200 with an empty body, and `if-no-files-found: error`
        // only checks that the file exists.
        "&& [ -s \"$RUNNER_TEMP/checks-logs/$job.log\" ]; then",
    ] {
        assert!(archive.contains(required), "archive-log lacks {required:?}");
    }
    // Keep every dependency, but auxiliary flake triage follows test-lane
    // failures. Lint/audit failures keep their required gates red alone.
    let quarantine = job_block(&ci, "quarantine");
    let quarantine_gate = concat!(
        "    if: ${{ failure() && (needs.tests.result == 'failure' || ",
        "needs.contracts.result == 'failure' || needs.scripts.result == 'failure' || ",
        "needs.bpf-noninterference.result == 'failure') }}\n",
    );
    assert!(
        quarantine.starts_with(&format!("{needs}{quarantine_gate}")),
        "quarantine must need every check job and run only on a relevant test failure"
    );
}

/// The workspace test gate and the coverage gate each run as one command split
/// across parallel jobs. The split must be a partition, so this pins it from
/// both ends: the contracts matrix names every shard 1..=N of the N its command
/// uses, the coverage matrix is itself a complete partition (rest plus every
/// contracts shard 1..=M of its own M, which may be smaller than N to stay
/// within the hosted concurrency limit), the report unpacks exactly those M
/// shards, and no check job runs the gate in any other form. Inside each job the partition helper
/// fails closed on its own (its `--self-test` runs in the checks job): a
/// contracts shard proves from libtest's summary that it ran exactly its
/// assigned tests, and the unpack refuses a missing or duplicated shard.
#[test]
fn hosted_pipeline_partitions_the_workspace_test_gate() {
    let ci = read(".github/workflows/ci.yml");
    let shards = contracts_shard_count(&ci).unwrap();
    assert!(shards >= 2, "a one-shard split is not a split");
    let contracts = job_block(&ci, "contracts");
    let coverage = job_block(&ci, "coverage");
    let report = job_block(&ci, "coverage-report");
    for (job, block) in [("contracts", contracts), ("coverage", coverage)] {
        // A failing shard must not cancel its siblings: their results are the
        // rest of the evidence.
        assert!(
            block.contains("    strategy:\n      fail-fast: false\n      matrix:\n"),
            "{job} must run every shard to completion (fail-fast: false)"
        );
    }
    // Exactly the two shares of the gate, and the gate in no other form.
    let rest = format!("{PARTITION_RUN}rest -- {WORKSPACE_TEST_GATE} --no-fail-fast");
    let shard = format!(
        "{PARTITION_RUN}\"contracts:${{{{ matrix.shard }}}}/{shards}\" -- {WORKSPACE_TEST_GATE}"
    );
    for job in CHECK_JOBS {
        let calls: Vec<&str> = step_calls(job_block(&ci, job))
            .filter(|call| call.contains(" test --locked --offline --workspace"))
            .collect();
        let expected: Vec<&str> = match job {
            "tests" => vec![rest.as_str()],
            "contracts" => vec![shard.as_str()],
            _ => vec![],
        };
        assert_eq!(
            calls, expected,
            "{job}: the workspace test gate runs only as its pinned partition"
        );
    }
    // Coverage runs a complete partition of the same gate, each share under
    // llvm-cov --no-report: rest plus contracts shards 1..=M of one M.
    let coverage_partitions = matrix_axis(coverage, "partition").unwrap();
    let coverage_shards = coverage_partitions.len().saturating_sub(1);
    assert!(
        coverage_shards >= 2,
        "a one-shard coverage split is not a split"
    );
    let mut partitions = vec!["rest".to_string()];
    partitions
        .extend((1..=coverage_shards).map(|shard| format!("contracts:{shard}/{coverage_shards}")));
    assert_eq!(
        coverage_partitions, partitions,
        "the coverage matrix must be exactly rest plus contracts:1..=M/M"
    );
    for (block, call) in [
        (
            coverage,
            format!(
                "{PARTITION_RUN}\"${{{{ matrix.partition }}}}\" -- cargo +\"$(cat .release-rust-version)\" llvm-cov --locked --offline --workspace --all-targets --no-report --no-fail-fast"
            ),
        ),
        (
            coverage,
            "python3 -I scripts/ci-test-partition.py coverage-pack --partition \"${{ matrix.partition }}\" --target-dir target/llvm-cov-target --output \"$RUNNER_TEMP/coverage\"".to_string(),
        ),
        (
            report,
            format!(
                "python3 -I scripts/ci-test-partition.py coverage-unpack --contracts-shards {coverage_shards} --target-dir target/llvm-cov-target \"$RUNNER_TEMP/coverage\""
            ),
        ),
        (
            report,
            "cargo +\"$(cat .release-rust-version)\" llvm-cov report --locked --offline --workspace --fail-under-lines \"$(cat .coverage-floor)\"".to_string(),
        ),
    ] {
        assert!(
            step_calls(block).any(|step| step == call),
            "the coverage gate lacks the step {call:?}"
        );
    }
    // Every coverage share is a separate artifact, and the report waits for
    // all of them and downloads exactly those.
    for (block, marker) in [
        (coverage, "name: coverage-shard-${{ strategy.job-index }}\n"),
        (coverage, "if-no-files-found: error\n"),
        (report, "pattern: coverage-shard-*\n"),
    ] {
        assert!(block.contains(marker), "the coverage gate lacks {marker:?}");
    }
    assert!(
        report.starts_with("    needs: coverage\n"),
        "coverage-report must wait for every coverage shard"
    );
    // Line tables only: full DWARF plus coverage pushes the self-inspecting
    // test executable past the scanner's object limit.
    for block in [coverage, report] {
        assert!(block.contains("      CARGO_PROFILE_TEST_DEBUG: line-tables-only\n"));
    }
    // The helper partitions the target the gate is split on.
    let helper = read("scripts/ci-test-partition.py");
    assert!(helper.contains("\nSHARDED_TARGET = \"artifact_contracts\"\n"));
}

/// Every `actions/cache` step (including its `restore`/`save` halves) of a
/// block, as (step id or "", paths, key, whether it has restore-keys).
fn cache_steps(block: &str) -> Vec<(String, Vec<String>, String, bool)> {
    let lines: Vec<&str> = block.lines().collect();
    let mut steps = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let key = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if !key.starts_with("uses: actions/cache") {
            continue;
        }
        // The step starts at the nearest `- ` line at or above this one.
        let start = (0..=at)
            .rev()
            .find(|i| lines[*i].trim_start().starts_with("- "))
            .expect("a step item");
        let indent = lines[start].len() - lines[start].trim_start().len();
        let end = (start + 1..lines.len())
            .find(|i| {
                let l = lines[*i];
                let t = l.trim_start();
                !t.is_empty() && l.len() - t.len() <= indent
            })
            .unwrap_or(lines.len());
        let step = &lines[start..end];
        let field = |name: &str| {
            step.iter()
                .map(|l| l.trim_start().trim_start_matches("- "))
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
        };
        let id = field("id:").unwrap_or_default().to_string();
        let key = field("key:").unwrap_or_default().to_string();
        let mut paths = Vec::new();
        if let Some(at) = step
            .iter()
            .position(|l| l.trim_start().starts_with("path:"))
        {
            let value = step[at].trim_start()["path:".len()..].trim();
            if value == "|" {
                let deeper = step[at].len() - step[at].trim_start().len();
                paths.extend(
                    step[at + 1..]
                        .iter()
                        .take_while(|l| l.len() - l.trim_start().len() > deeper)
                        .map(|l| l.trim().to_string()),
                );
            } else {
                paths.push(value.to_string());
            }
        }
        let restore_keys = step
            .iter()
            .any(|l| l.trim_start().starts_with("restore-keys:"));
        steps.push((id, paths, key, restore_keys));
    }
    steps
}

/// Caches cut setup time; they must never stand in for a step the offline
/// and source-custody gates rely on. The registry, the Git checkouts and
/// `third-party/` (the reconstructed trees and their archives) are never
/// cached, so a broken fetch or reconstruction still fails before the
/// `--offline` gates and `prepare-dependencies.py --check` run; the coverage
/// build is never cached, so no stale instrumented executable or profile can
/// reach the merged report; test and lane work directories under `target/`
/// are never cached, so no residue carries over between runs. Tool binaries
/// are keyed by the same variable their install step reads, so a version bump
/// cannot be served an older binary, and every key is exact (no
/// `restore-keys` fallback to some other state).
#[test]
fn hosted_caches_hold_only_tool_binaries_and_build_products() {
    let ci = read(".github/workflows/ci.yml");
    let tools = [
        ("bpf-linker", "CI_TOOL_BPF_LINKER"),
        ("cargo-llvm-cov", "CI_TOOL_LLVM_COV"),
        ("cargo-audit", "CI_TOOL_AUDIT"),
        ("cargo-deny", "CI_TOOL_DENY"),
    ];
    let build_products = [
        "target/debug/.fingerprint",
        "target/debug/build",
        "target/debug/deps",
        "target/debug/incremental",
    ];
    let all = cache_steps(&ci);
    assert!(
        !all.is_empty(),
        "the hosted pipeline caches its tool binaries"
    );
    for (id, paths, key, restore_keys) in &all {
        assert!(
            !restore_keys,
            "cache {key}: exact keys only, no restore-keys"
        );
        assert!(
            !key.contains("github.ref") && !key.contains("github.sha"),
            "cache {key}: keys bind inputs, not refs or commits"
        );
        assert!(
            key.contains("${{ steps.keys.outputs.image }}"),
            "cache {key}: every key binds the runner image"
        );
        if paths.as_slice() == build_products {
            continue;
        }
        let [path] = paths.as_slice() else {
            panic!("cache {key}: a tool cache holds exactly one binary, got {paths:?}");
        };
        let (tool, variable) = tools
            .iter()
            .find(|(tool, _)| *path == format!("~/.cargo/bin/{tool}"))
            .unwrap_or_else(|| {
                panic!("cache path {path:?} is neither a pinned tool binary nor a build product")
            });
        assert_eq!(
            id.as_str(),
            *tool,
            "a tool cache step is named after its tool"
        );
        assert!(
            key.starts_with(&format!("{tool}-${{{{ env.{variable} }}}}-"))
                && key.ends_with("-rust-${{ hashFiles('.release-rust-version') }}"),
            "cache {key}: keyed by tool, its version variable, image and building compiler"
        );
    }
    // Each install is skipped only on an exact hit of its own cache, and
    // reads the same version variable as that cache's key.
    for (tool, variable) in tools {
        assert!(
            ci.contains("\nenv:\n") && ci.contains(&format!("\n  {variable}: ")),
            "{variable} is declared once at workflow level"
        );
        for job in CARGO_JOBS {
            let block = job_block(&ci, job);
            if !block.contains(&format!("~/.cargo/bin/{tool}\n")) {
                continue;
            }
            assert!(
                block.contains(&format!(
                    "      - if: steps.{tool}.outputs.cache-hit != 'true'\n        run: cargo +\"$(cat .release-rust-version)\" install {tool} --version \"${variable}\" --locked\n"
                )),
                "{job}: the {tool} install must run on a cache miss, at the cached version"
            );
        }
    }
    // Build products only where cargo's own fingerprints decide freshness:
    // the ordinary debug build of lint, tests and the contracts shards, each
    // under its own role key. Never the coverage build or the scripts lanes.
    for job in CARGO_JOBS {
        let targets: Vec<String> = cache_steps(job_block(&ci, job))
            .into_iter()
            .filter(|(_, paths, _, _)| paths.iter().any(|path| path.starts_with("target")))
            .map(|(_, _, key, _)| key)
            .collect();
        match job {
            "lint" | "tests" | "contracts" => assert_eq!(
                targets,
                [format!(
                    "target-{job}-${{{{ steps.keys.outputs.image }}}}-cc-${{{{ steps.keys.outputs.cc }}}}-${{{{ hashFiles('.release-rust-version', 'crates/ebpf/rust-toolchain.toml', 'Cargo.lock', 'crates/ebpf/Cargo.lock') }}}}"
                )],
                "{job}: one build-product cache, keyed by role, image, C toolchain, Rust toolchains and lockfiles"
            ),
            _ => assert!(
                targets.is_empty(),
                "{job} must not cache a build: {targets:?}"
            ),
        }
        // Restored only after the sources are reconstructed and fetched.
        if !targets.is_empty() {
            require_before(
                job_block(&ci, job),
                "run: cargo +nightly-2026-05-20 fetch --locked --manifest-path crates/ebpf/Cargo.toml",
                "            target/debug/.fingerprint\n",
                &format!("{job}: build-product cache after the explicit fetch"),
            )
            .unwrap();
        }
    }
}

/// One full ordinary check matrix per commit; manual delivery opts out.
/// Every check and coverage job waits on
/// the dedupe job and runs only when it says so (coverage-report follows the
/// coverage shards). Dedupe reads the manual selection or the Actions API,
/// and the workflow keeps its per-ref group that sequences a moved branch's
/// runs instead of cancelling them.
#[test]
fn hosted_pipeline_runs_one_full_matrix_per_commit() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("\nconcurrency:\n  group: ci-${{ github.ref }}\n  cancel-in-progress: false\n"),
        "a branch that moves must sequence its runs instead of cancelling them"
    );
    let gate = "    needs: dedupe\n    if: needs.dedupe.outputs.run == 'true'\n";
    for job in CARGO_JOBS {
        let block = job_block(&ci, job);
        if job == "coverage-report" {
            assert!(block.starts_with("    needs: coverage\n"));
        } else if job == "contracts" {
            assert!(block.starts_with(&format!(
                "    name: contracts-${{{{ matrix.shard }}}}\n{gate}"
            )));
        } else if job == "bpf-noninterference" {
            assert_hosted_bpf_noninterference(&ci).unwrap();
        } else {
            assert!(
                block.starts_with(gate),
                "{job} must run only when dedupe says so"
            );
        }
    }
    let dedupe = job_block(&ci, "dedupe");
    assert_eq!(
        block_under(dedupe, "    permissions:")
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect::<Vec<_>>(),
        ["actions: read"],
        "dedupe holds exactly actions: read"
    );
    for marker in [
        // Only push runs deduplicate; pull requests and manual checks run.
        "if [ \"$GITHUB_EVENT_NAME\" != push ]; then",
        // Only earlier push or dispatch runs of this workflow on this commit.
        "/runs?head_sha=$GITHUB_SHA&per_page=100",
        "select(.id < $GITHUB_RUN_ID and (.event == \\\"push\\\" or .event == \\\"workflow_dispatch\\\"))",
        // A covering run ran the matrix itself.
        "select((.name == \"lint\" or .name == \"coverage-report\" or .name == \"bpf-noninterference\") and .conclusion == \"success\")",
        "unique_by(.name) | length",
        "if [ \"$ran\" = 3 ]; then",
        // An unfinished earlier run is waited for, never trusted.
        "sleep 60",
    ] {
        assert!(dedupe.contains(marker), "dedupe lacks {marker:?}");
    }
    assert!(dedupe.contains("DELIVERY_TASK: ${{ inputs.delivery_task || 'checks' }}"));
    let delivery_only = concat!(
        "          if [ \"$GITHUB_EVENT_NAME\" = workflow_dispatch ]; then\n",
        "            case \"$DELIVERY_TASK\" in\n",
        "              checks) ;;\n",
        "              packages|docker|kubernetes)\n",
        "                decide false \"delivery task $DELIVERY_TASK selected; ordinary checks were not requested\" ;;\n",
        "              *) echo \"invalid delivery task: $DELIVERY_TASK\" >&2; exit 1 ;;\n",
        "            esac\n",
        "          fi\n",
    );
    assert!(
        dedupe.contains(delivery_only),
        "only the three explicit manual delivery choices may skip ordinary checks"
    );
    assert!(
        dedupe.find(delivery_only).unwrap()
            < dedupe
                .find("if [ \"$GITHUB_EVENT_NAME\" != push ]; then")
                .unwrap(),
        "manual delivery selection must precede the ordinary non-push path"
    );
    let covering = concat!(
        "                if [ \"$ran\" = 3 ]; then\n",
        "                  decide false \"commit $GITHUB_SHA already passed the full check matrix in $GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$id; this run skips it\"\n",
        "                fi\n",
    );
    assert!(
        dedupe.contains(covering),
        "the other skip must remain guarded by the successful ordinary-job proof"
    );
    assert_eq!(
        dedupe.matches("decide false ").count(),
        2,
        "only explicit manual delivery or a covering ordinary run skips the matrix"
    );
}

/// Bind the behavioral capture helpers to production mode-specific callbacks.
/// Completed-root retirement is covered by terminal behavioral tests; capture
/// facts and terminal publication retain their separate provenance checks.
fn assert_profile_collection_wiring(run: &str, projection: &str) -> Result<(), String> {
    let profile = contract_section(run, "fn capture_profile(", "fn write_json_report(")?;
    require_contract_marker(
        profile,
        "let mut collection = metrics::CaptureCollection::new(counter_inputs);",
        "profile collection owner",
    )?;
    let tick = contract_section(profile, "let tick = ", "let mut finish_context =")?;
    require_before(
        tick,
        "profile_tick_snapshot(tick_frame, snapshot_cache, || {",
        "collection.fresh(",
        "profile live collection under cache gate",
    )?;
    require_contract_marker(
        tick,
        "context.1, context.0.plan(), context.0.pinned(), profile,",
        "profile live collection uses actual Session and retained plan",
    )?;
    let terminal = profile
        .split_once("fn run_terminal(")
        .ok_or("missing profile terminal callback")?
        .1;
    require_contract_marker(
        terminal,
        "context\n            .6\n            .terminal(context.1, context.0.plan(), context.0.pinned(), profile)",
        "profile terminal collection owner",
    )?;

    let live = contract_section(
        projection,
        "pub(crate) fn fresh(",
        "pub(crate) fn terminal(",
    )?;
    require_contract_marker(
        live,
        "self.acquire(session, plan, pins, profile, false)",
        "live collection dispatch",
    )?;
    let terminal = contract_section(projection, "pub(crate) fn terminal(", "    fn acquire(")?;
    require_contract_marker(
        terminal,
        "self.acquire(session, plan, pins, profile, true)",
        "terminal collection dispatch",
    )?;
    let acquire = contract_section(projection, "    fn acquire(", "    fn fresh_with<B>(")?;
    require_contract_marker(
        acquire,
        "let binding = session.counter_reader_binding();",
        "actual Session reader binding",
    )?;
    require_before(
        acquire,
        "if terminal {",
        "self.terminal_with(",
        "terminal dispatch",
    )?;
    require_contract_marker(acquire, "self.fresh_with(", "live collection dispatch")?;
    if acquire
        .matches(
            "binding,\n                super::counter_reader::read_bound,\n                legacy,",
        )
        .count()
        != 2
    {
        return Err("live and terminal must pass the actual binding and shared reader".into());
    }
    let legacy = contract_section(
        acquire,
        "let legacy = ||",
        "        };\n        if terminal {",
    )?;
    let (terminal, live) = legacy
        .split_once("} else {")
        .ok_or("missing legacy live reads")?;
    require_before(
        terminal,
        "super::read_with_gaps(session, plan).map_err(LegacyReadFailure::slots)?",
        "super::kernel_evidence_with_gaps(session).map_err(LegacyReadFailure::kernel)?",
        "legacy terminal read order",
    )?;
    require_before(
        live,
        "super::kernel_evidence_with_gaps(session).map_err(LegacyReadFailure::kernel)?",
        "super::read_with_gaps(session, plan).map_err(LegacyReadFailure::slots)?",
        "legacy live read order",
    )?;
    let fresh = contract_section(
        projection,
        "    fn fresh_with<B>(",
        "    fn terminal_with<B>(",
    )?;
    let ordinary = contract_section(
        fresh,
        "            Ok(None) => {",
        "            binding => {",
    )?;
    for marker in [
        "if self.counter.is_some()",
        "legacy()?",
        "if !profile {\n                    kernel.ring_loss = 0;",
    ] {
        require_contract_marker(
            ordinary,
            marker,
            "ordinary collection preserves legacy mode",
        )?;
    }
    if fresh.matches("legacy()?").count() != 1 {
        return Err("only an absent actual binding may invoke the legacy reader".into());
    }
    for marker in [
        "Ok(Some(binding)) => acquire(binding, plan, pins, limits, reserve)",
        "Err(ReadStage::BankQuarantined)",
        "Err(_) => Err(ReadStage::BankRouting)",
    ] {
        require_contract_marker(fresh, marker, "present counter binding stays closed")?;
    }
    let terminal = contract_section(
        projection,
        "    fn terminal_with<B>(",
        "/// One collector per capture.",
    )?;
    require_contract_marker(
        terminal,
        "self.fresh_with(",
        "terminal acquires a fresh observation",
    )?;
    if terminal.contains('?') {
        return Err(
            "terminal must return the fresh observation directly instead of propagating it".into(),
        );
    }
    if terminal.contains("require_terminal") {
        return Err("terminal must publish stale, not reject it via require_terminal".into());
    }
    let from_counter = contract_section(
        projection,
        "    fn from_counter(snapshot: CounterSnapshot)",
        "    pub(crate) fn reports(",
    )?;
    require_contract_marker(
        from_counter,
        "!snapshot.has_data()",
        "terminal fails only without an acquired snapshot",
    )?;
    require_contract_marker(
        from_counter,
        "counter collection unavailable",
        "unavailable terminal without data",
    )
}

#[test]
fn both_capture_loops_wire_behavioral_helpers_and_terminal_publication() {
    // Ordering inside the helpers is exercised by capture_loop_tests, including
    // compiled mutation controls. This guard binds their real production callers
    // and the mode-specific publication callbacks that those tests do not invoke.
    let run = read("src/run.rs");
    let projection = read("src/metrics/counter_projection.rs");
    assert_profile_collection_wiring(&run, &projection).unwrap();
    for (original, replacement, role) in [
        (
            "collection.fresh(",
            "bare_collection(",
            "profile live collection under cache gate",
        ),
        (
            ".terminal(context.1, context.0.plan(), context.0.pinned(), profile)",
            ".fresh(context.1, context.0.plan(), context.0.pinned(), profile)",
            "profile terminal collection owner",
        ),
    ] {
        let mutant = run.replacen(original, replacement, 1);
        assert_ne!(mutant, run, "{role} mutation changes production source");
        let error = assert_profile_collection_wiring(&mutant, &projection).unwrap_err();
        assert!(error.contains(role), "{role}: {error}");
    }
    for (original, replacement, reason) in [
        (
            "            Ok(None) => {",
            "            Ok(_) => {",
            "Ok(None)",
        ),
        (
            "            plan, pins, profile, binding, acquire, legacy, generation, kernel,\n        )",
            "            plan, pins, profile, binding, acquire, legacy, generation, kernel,\n        )?",
            "terminal must return the fresh observation directly",
        ),
        (
            "kernel.ring_loss = 0;",
            "kernel.ring_loss = 1;",
            "ordinary collection preserves legacy mode",
        ),
        (
            "Err(_) => Err(ReadStage::BankRouting)",
            "Err(_) => legacy()",
            "present counter binding stays closed",
        ),
    ] {
        let mutant = projection.replacen(original, replacement, 1);
        assert_ne!(
            mutant, projection,
            "{reason} mutation changes production source"
        );
        let error = assert_profile_collection_wiring(&run, &mutant).unwrap_err();
        assert!(error.contains(reason), "{reason}: {error}");
    }
    let profile = between(&run, "fn capture_profile(", "fn write_json_report(");
    let trace = between(&run, "fn capture_trace(", "\n/// Prints (and, if given,");
    for (name, source, consumer, drain, snapshot) in [
        (
            "profile",
            profile,
            "tracer: None,",
            "drain_events(",
            "collection.fresh(",
        ),
        (
            "trace",
            trace,
            "tracer: Some(&mut tracer),",
            "drain_trace_events(",
            "report_trace_loss(",
        ),
    ] {
        let tick = between(source, "let tick = ", "let mut finish_context =");
        for marker in [
            "capture_tick_with(",
            "drain_discovery_tick(",
            "Ok((plan_changed, paused, context.0.plan()))",
            "capture_end(",
            consumer,
            drain,
            snapshot,
            ".check_unchanged()",
        ] {
            assert!(
                tick.contains(marker),
                "{name} live callback missing {marker}"
            );
        }
        assert_eq!(tick.matches("capture_tick_with(").count(), 1);
        require_before(
            tick,
            drain,
            snapshot,
            &format!("{name} live drain before snapshot"),
        )
        .unwrap();
        require_before(
            tick,
            snapshot,
            ".check_unchanged()",
            &format!("{name} live snapshot before retained check"),
        )
        .unwrap();
        let terminal = source.split_once("drain_capture_terminal_with(").unwrap().1;
        assert!(
            terminal.contains(drain),
            "{name} terminal event consumer missing"
        );
        assert!(terminal.contains("context.0.capture_facts()"));
        assert!(terminal.contains("context.0.settle_terminal_drain();"));
    }
    // Metrics must not consume EVENTS; both live and terminal profile paths gate it.
    // The live and terminal call shapes are identical since the readiness
    // drain, so each region is checked separately: one gated consumer in
    // the live tick, one in the terminal drain.
    let (profile_tick, profile_after_loop) = profile
        .split_once("let mut finish_context =")
        .expect("profile live/terminal boundary");
    for (region, source) in [("live", profile_tick), ("terminal", profile_after_loop)] {
        assert_eq!(
            source
                .matches(
                    "if profile {\n                        *consumers.malformed_records += drain_events(",
                )
                .count(),
            1,
            "profile {region} gated EVENTS consumer"
        );
    }
    assert!(profile.contains("if profile {\n                        (\n                            drain_original_root_events("));
    let profile_terminal = profile
        .split_once("drain_capture_terminal_with(")
        .unwrap()
        .1;
    for (first, second) in [
        (
            ".terminal(context.1, context.0.plan(), context.0.pinned(), profile)",
            "let reports = snapshot.reports();",
        ),
        (
            "let reports = snapshot.reports();",
            "let kernel_evidence = snapshot.kernel_evidence();",
        ),
        (
            "let kernel_evidence = snapshot.kernel_evidence();",
            "context.0.pinned().check_unchanged()",
        ),
        (
            "context.0.pinned().check_unchanged()",
            "context.0.settle_terminal_drain();",
        ),
        (
            "context.0.settle_terminal_drain();",
            "let mut ev = evidence_for(",
        ),
        // SG-T7B: the stop-gate outcome is applied, then the terminal
        // verdict sealed from it, before anything is rendered.
        (
            "let mut ev = evidence_for(",
            "ev.apply_stop_quiescence(consumers.stop_quiescence);",
        ),
        (
            "ev.apply_stop_quiescence(consumers.stop_quiescence);",
            "ev.settle_terminal(profile);",
        ),
        (
            "ev.settle_terminal(profile);",
            "let mut frame = render::live_snapshot_scoped(",
        ),
        (
            "let mut frame = render::live_snapshot_scoped(",
            "write_stdout(",
        ),
    ] {
        require_before(
            profile_terminal,
            first,
            second,
            "profile terminal publication",
        )
        .unwrap();
    }
    let trace_terminal = trace.split_once("drain_capture_terminal_with(").unwrap().1;
    let checks: Vec<_> = trace_terminal
        .match_indices("context.0.pinned().check_unchanged()")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        checks.len(),
        2,
        "trace retains both terminal provider checks"
    );
    let loss = trace_terminal.find("report_trace_loss(").unwrap();
    // The terminal reads seal through `seal_terminal_or_last_good` (a failed
    // read publishes unknown counts with a named gap), so the pins name the
    // read calls themselves rather than a `?`-propagating binding.
    let reports = trace_terminal
        .find("metrics::read(context.1, context.0.plan())")
        .unwrap();
    let settle = trace_terminal
        .find("context.0.settle_terminal_drain();")
        .unwrap();
    let late_kernel = trace_terminal
        .find("metrics::kernel_evidence(context.1)")
        .unwrap();
    assert!(trace_terminal.find("drain_trace_events(").unwrap() < checks[0]);
    assert!(checks[0] < loss && loss < reports && reports < checks[1]);
    assert!(checks[1] < settle && settle < late_kernel);
    require_before(
        trace_terminal,
        "evidence.apply_stop_quiescence(consumers.stop_quiescence);",
        "evidence.settle_terminal(true);",
        "trace terminal seal from the stop-gate outcome",
    )
    .unwrap();
    require_before(
        trace_terminal,
        "evidence.settle_terminal(true);",
        "emit_trace_line(",
        "trace truncation output honesty",
    )
    .unwrap();
    require_before(
        trace_terminal,
        "evidence.settle_terminal(true);",
        "emit_trace_terminal(",
        "trace terminal output honesty",
    )
    .unwrap();
}

/// CI viability (8.1 review, Important 1): after Task 8 Step 2 the extended
/// checker contract that `scripts/verify-attach-e2e.sh` runs over *real*
/// artifacts must be satisfiable by the real renderer's output.
///
/// This proves it without privileges and without a container: the document
/// below is produced by the production renderer — `render::json` over a real
/// `render::Evidence` and real `metrics::SlotReport` rows — and is then handed
/// to the checker's own extended functions, imported from the script itself
/// rather than reimplemented here. Positive control first: the real output is
/// accepted, and only then is a mutation shown to be rejected, so an accepting
/// run cannot be a broken driver.
#[test]
fn the_real_renderer_output_satisfies_the_extended_checker_contract() {
    use p11scope::plan::{ModuleId, SurfaceSummary, TableSummary};
    use p11scope::render::{
        DiscoveredModule, DiscoveryEvidence, Evidence, InterfaceSelection, ObjectSummary,
    };

    let object = ObjectSummary {
        dev: (8, 1),
        ino: 4242,
        sha256: Some("11".repeat(32)),
        path: "/opt/p11.so".into(),
        build_id: Some("aabb".into()),
        identity_source: "mountinfo",
        note: None,
        sources: vec!["scan"],
    };
    let module = DiscoveredModule {
        id: ModuleId(0),
        admission_class: None,
        dev: object.dev,
        ino: object.ino,
        sha256: object.sha256.clone(),
        path: object.path.clone(),
        build_id: object.build_id.clone(),
        layer: None,
        objects: vec![object],
        sources: vec!["scan"],
        corroborated: false,
        corroboration: vec!["single_source"],
        tables: vec![TableSummary {
            version: (2, 40),
            entries: 68,
            source: "scan",
            file_offset: None,
            linkage: "heuristic",
            exports_agreeing: Some(0),
        }],
        watch: None,
        attached_at_ns: None,
        unobserved_windows: None,
        coverage_retired_folded: None,
        first_attached_at_ns: None,
        first_attach_points: None,
        first_loaded_by: None,
        interfaces: 0,
        skipped: vec![],
    };
    let mut evidence = Evidence {
        table_entries: 68,
        slots: 68,
        // U-14: this fixture models `verify-attach-e2e.sh`'s `observed-scan`
        // lane (`sources: ["scan"]` above, no manifest) — a scan-only exit
        // capture, where active_slots reads 0. The same script's manifest-
        // backed `observed` lane ends 68/68 instead: a manifest-attested
        // object stays pinned and active after its process view exits, so
        // 0 is not the reading for every real artifact, only this lane's.
        // Exercised below by `checker.exact_active_to_empty`.
        active_slots: 0,
        attached_probes: 136,
        attach_failures: vec![],
        aliased: vec![],
        skipped: vec![],
        discovery_retry_classes: BTreeMap::new(),
        semantic_unverified_slots: 0,
        in_flight_at_end: 0,
        surfaces: vec![SurfaceSummary {
            source: "legacy_function_list".into(),
            walk: "full".into(),
            acquisition: "ok".into(),
            functions: 68,
        }],
        vendor_interfaces: 0,
        interface_list: "absent".into(),
        event_loss: 0,
        coverage_retired_slots: 0,
        start_insert_failures: 0,
        unmatched_returns: 0,
        rv_update_failures: 0,
        cgroup_scope_failures: 0,
        abi_refusals: 0,
        semantic_capture_failures: 0,
        unregistered_mechanisms: 0,
        unpublished_mechanisms: 0,
        template_tail_failures: 0,
        process_tracking_fallbacks: 0,
        process_tracking_failures: 0,
        process_tracking_evictions: 0,
        state_reconciliations: 0,
        session_cancel_ambiguities: 0,
        session_cancel_unknown_flags: 0,
        operation_state_imports: 0,
        auth_state_ambiguities: 0,
        async_target_failures: 0,
        async_orphans: 0,
        async_duplicates: 0,
        async_evictions: 0,
        fork_state_ambiguities: 0,
        semantic_key_budget: 262_144,
        semantic_state_drops: 0,
        mechanism_id_overflow: 0,
        unregistered_standard_layout_mechanisms: 0,
        standard_layout_slots: 0,
        standard_layout_evidence: Vec::new(),
        semantic_history_drops: 0,
        pending_at_end: 0,
        malformed_records: 0,
        orphan_ops: 0,
        unmatched_closes: 0,
        shape_decode_failures: 0,
        shape_decode_total_failures: 0,
        templates_truncated: false,
        provider_changed: false,
        // A capture that lived through live loader discovery: exactly the
        // shape a real `verify-attach-e2e.sh` lane now produces.
        attach_gap_ms: Some(7),
        pause: "none",
        pause_attempts: 0,
        pause_confirmed: 0,
        pause_partial: 0,
        pause_unavailable: 0,
        pause_engine_incomplete_retirements: 0,
        pause_refused: None,
        snapshot_failure: None,
        child_still_running: None,
        run_tree_handed_back: None,
        ring_accounting: p11scope::render::RingAccountingEvidence::unknown(),
        discovery_ring_loss: 0,
        discovery_state_failures: 0,
        discovery_read_failures: 0,
        discovery_truncated: 0,
        task_uprobe_link_losses: 0,
        kernel_control: Default::default(),
        loader_discovery: p11scope::render::LoaderDiscovery {
            strategies: p11scope::render::LoaderStrategies {
                debug_state_every_hit: 1,
                ..Default::default()
            },
            dlopen_timing: p11scope::render::LoaderTiming {
                unproven: 1,
                ..Default::default()
            },
            initial_set_timing: Default::default(),
            initial_set_capture: Default::default(),
            hits: 4,
            benign_hits: 0,
            state_read_failures: 0,
        },
        interface_selection: InterfaceSelection::default(),
        attach_mechanisms: vec!["per-offset"],
        attach_backend: Default::default(),
        object_capture: p11scope::render::ObjectCaptureEvidence::for_build(false),
        pid_descendant_gaps: 0,
        pid_descendant_gaps_admitted: 0,
        member_stop_attached: 0,
        member_stop_unattached: 0,
        multi_rebuild_gaps: 0,
        learned_staged_files: 0,
        learned_event_loss: 0,
        learned_cap_skipped: 0,
        gap_exe_hints: None,
        target_exec_hints: None,
        instance_reload_not_excluded: None,
        unprotected_live_windows: 1,
        module_unresolved_slots: 0,
        discovery: DiscoveryEvidence {
            modules: vec![module],
            ..DiscoveryEvidence::default()
        },
        scheduling: p11scope::render::SchedulingEvidence {
            terminal_drain_bound: 65536,
            ..Default::default()
        },
        stop_quiescence: Default::default(),
        drain_proven: false,
        verdict_detail: p11scope::render::VERDICT_CONCRETE_GAP,
        gap_classes: p11scope::render::GapClasses::default(),
        stdout_data_sink: false,
        trace_truncated: false,
        uretprobe_override: None,
        handoff_child_pid: None,
        pid_namespace: p11scope::pidns::PidNamespaceEvidence::of(
            &p11scope::pidns::PidNumbering::agreeing(),
        ),
        container_only_view: false,
        p11scope_env: vec![],
        completeness: "UNKNOWN",
    };
    evidence.verdict();
    assert_eq!(evidence.completeness, "PARTIAL");

    let mut owned = p11scope::metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Sign".into()],
        aliased: false,
        semantic_authorized: true,
        module: Some(ModuleId(0)),
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls: 3,
        errors: 0,
        in_flight: 0,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: Default::default(),
    };
    let mut unresolved = owned.clone();
    unresolved.names = vec!["C_Encrypt".into()];
    unresolved.module = None;
    unresolved.module_unresolved = true;
    let mut ambiguous = owned.clone();
    ambiguous.names = vec!["C_Digest".into()];
    ambiguous.module = None;
    ambiguous.module_ambiguous = true;
    owned.calls = 1;

    let document = p11scope::render::json(
        &[owned, unresolved, ambiguous],
        &evidence,
        &p11scope::render::CaptureMeta {
            started: "1970-01-01T00:00:00Z",
            ended: "1970-01-01T00:00:01Z",
            kernel: "6.8.0",
            policy: p11scope::attach::CapturePolicy::AggregateOnly,
            scope: "pid",
            caller: None,
            ring_bytes: p11scope_ebpf_common::RING_BYTES,
            drain_interval_ms: 1000,
        },
    );

    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checker-viability");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rendered.json");
    fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();

    // The driver imports the checker by path and runs exactly the extended
    // contract `exact_common`/`exact_capture_modules` now reach.
    let driver = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
document = json.load(open(sys.argv[1]))
checker.exact_live_discovery_evidence(document["evidence"])
checker.exact_module_ownership(document)
checker.exact_active_to_empty(document)
checker.exact_capture_modules(document)
checker.exact_scheduling_evidence(document["evidence"])
print("accepted")
"#;
    let accepted = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&path)
        .output()
        .expect("running python3");
    assert!(
        accepted.status.success(),
        "the real renderer output is not checker-viable:\n{}\n{}",
        String::from_utf8_lossy(&accepted.stdout),
        String::from_utf8_lossy(&accepted.stderr)
    );

    // Positive control passed; now the same driver must reject a mutation.
    let mut broken = document.clone();
    broken["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("loader_discovery");
    let broken_path = dir.join("mutated.json");
    fs::write(&broken_path, serde_json::to_vec_pretty(&broken).unwrap()).unwrap();
    let rejected = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&broken_path)
        .output()
        .expect("running python3");
    assert!(
        !rejected.status.success(),
        "the checker accepted a document with no loader_discovery"
    );

    // Same for the scheduling evidence: a document whose loss splits are
    // missing is not checker-viable either.
    let mut unscheduled = document.clone();
    unscheduled["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("scheduling");
    let unscheduled_path = dir.join("unscheduled.json");
    fs::write(
        &unscheduled_path,
        serde_json::to_vec_pretty(&unscheduled).unwrap(),
    )
    .unwrap();
    let unscheduled_rejected = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&unscheduled_path)
        .output()
        .expect("running python3");
    assert!(
        !unscheduled_rejected.status.success(),
        "the checker accepted a document with no scheduling evidence"
    );

    // The unowned row is accepted because it states its reason, not because the
    // checker stopped looking: the same row with no reason must be rejected.
    let mut reasonless = document.clone();
    reasonless["functions"][1]
        .as_object_mut()
        .unwrap()
        .insert("module_unresolved".into(), serde_json::Value::Bool(false));
    let reasonless_path = dir.join("reasonless.json");
    fs::write(
        &reasonless_path,
        serde_json::to_vec_pretty(&reasonless).unwrap(),
    )
    .unwrap();
    let rejected = std::process::Command::new("python3")
        .args(["-c", driver])
        .arg(&reasonless_path)
        .output()
        .expect("running python3");
    assert!(
        !rejected.status.success(),
        "the checker accepted an unattributed slot with no stated reason"
    );
}

/// The downsized producer renders `evidence.slot_sizing`, and the
/// capture checker admits it: a real rendered sizing object (wide: the
/// true host-scaled `size_detailed_slots` output; other builds: the same
/// shape the render twin pins) rides the checker's clean-metrics lane,
/// as does the 512 floor with its over-budget estimate, while a
/// malformed object and an untrimmed ceiling are refused.
#[test]
fn downsized_renderer_output_satisfies_the_slot_sizing_consumer() {
    #[cfg(feature = "wide-detailed-2112")]
    let sizing = p11scope::capacity::size_detailed_slots(256, 2 * 1024 * 1024 * 1024);
    #[cfg(not(feature = "wide-detailed-2112"))]
    let sizing = p11scope::capacity::SlotSizing {
        requested_slots: 2_112,
        effective_slots: 662,
        possible_cpus: 256,
        mem_total_bytes: 2 * 1024 * 1024 * 1024,
        budget_bytes: 64 * 1024 * 1024,
        stats_bytes: 67_072_000,
    };
    assert!(sizing.downsized());
    let rendered = serde_json::to_value(sizing).expect("sizing serializes");
    assert_eq!(rendered["requested_slots"], 2_112);
    assert_eq!(rendered["effective_slots"], 662);
    assert_eq!(rendered["possible_cpus"], 256);
    assert_eq!(rendered["budget_bytes"], 64 * 1024 * 1024);
    assert_eq!(rendered["stats_bytes"], 67_072_000);
    #[cfg(feature = "wide-detailed-2112")]
    let floor = p11scope::capacity::size_detailed_slots(4_096, 1024 * 1024 * 1024);
    #[cfg(not(feature = "wide-detailed-2112"))]
    let floor = p11scope::capacity::SlotSizing {
        requested_slots: 2_112,
        effective_slots: 512,
        possible_cpus: 4_096,
        mem_total_bytes: 1024 * 1024 * 1024,
        budget_bytes: 64 * 1024 * 1024,
        stats_bytes: 889_323_520,
    };
    assert!(floor.downsized());
    let rendered_floor = serde_json::to_value(floor).expect("floor sizing serializes");
    assert_eq!(rendered_floor["effective_slots"], 512);
    assert_eq!(rendered_floor["stats_bytes"], 889_323_520);

    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checker-slot-sizing");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sizing.json");
    fs::write(&path, serde_json::to_vec(&rendered).unwrap()).unwrap();
    let floor_path = dir.join("floor.json");
    fs::write(&floor_path, serde_json::to_vec(&rendered_floor).unwrap()).unwrap();

    // The driver builds the checker's own clean-metrics fixture, injects
    // the Rust-rendered sizing object (or a mutation of it), and runs the
    // real consumer lane.
    let driver = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
sizing = json.load(open(sys.argv[1]))
floor = json.load(open(sys.argv[2]))
mode = sys.argv[3]
evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
document = checker.document_fixture(
    evidence, schema=checker.METRICS_SCHEMA, mode="metrics", privacy="aggregate-only")
document["functions"] = checker.function_items(
    [(["C_GetFunctionList"], 1), (["C_Initialize"], 1)])
if mode == "sized":
    document["evidence"]["slot_sizing"] = sizing
elif mode == "floor":
    document["evidence"]["slot_sizing"] = floor
elif mode == "broken-keys":
    broken = dict(sizing)
    del broken["stats_bytes"]
    document["evidence"]["slot_sizing"] = broken
elif mode == "broken-fit":
    broken = dict(sizing)
    broken["effective_slots"] = broken["requested_slots"]
    document["evidence"]["slot_sizing"] = broken
elif mode != "absent":
    raise AssertionError(f"unknown driver mode: {mode}")
checker.validate_clean_metrics(document, {"C_Initialize": 1})
print("accepted")
"#;
    for mode in ["sized", "floor", "absent"] {
        let accepted = std::process::Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(&floor_path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            accepted.status.success(),
            "the checker refused a real rendered {mode} document:\n{}\n{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        assert!(
            String::from_utf8_lossy(&accepted.stdout).contains("accepted"),
            "the {mode} driver run printed no acceptance marker",
        );
    }
    for mode in ["broken-keys", "broken-fit"] {
        let refused = std::process::Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(&floor_path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            !refused.status.success(),
            "the checker accepted a {mode} slot_sizing object",
        );
    }
}

/// The retry-breakdown producer renders `evidence.discovery_retry_classes`,
/// and the capture checker admits it: a real aggregated map — classified by
/// the production noise classifier, serialized in the production shape —
/// rides the checker's metrics and profile lanes through
/// `exact_evidence_keys`, while malformed objects (an unknown label, a zero
/// count, present-but-empty, null) are refused.
#[test]
fn rendered_retry_breakdown_satisfies_the_discovery_retry_consumer() {
    use p11scope::discovery::noise::DiscoveryNoiseAggregator;
    let mut noise = DiscoveryNoiseAggregator::default();
    noise.note_skip(
        "capture discovery",
        "memory scan refused: initial mapping validation unavailable: empty or truncated /proc maps snapshot",
    );
    noise.note_skip(
        "process view",
        "the process generation could not be retained: gone",
    );
    noise.note_skip(
        "process view",
        "the process generation could not be scanned: gone",
    );
    noise.note_skip(
        "live discovery generation",
        "candidate generation exited before mutation; canonical identity, plan, and links were unchanged",
    );
    noise.note_skip(
        "capture discovery",
        "open failed: No such file or directory (os error 2)",
    );
    noise.note_skip(
        "process view",
        "accepted process generation changed during attach preparation",
    );
    noise.note_skip(
        "capture discovery",
        "a discovery pass ended without a stated cause",
    );
    let rendered: BTreeMap<String, u64> = noise
        .counts_by_label()
        .into_iter()
        .map(|(label, count)| (label.to_string(), count))
        .collect();
    assert_eq!(rendered.get("maps-snapshot"), Some(&1));
    assert_eq!(rendered.get("process-view"), Some(&2));
    assert_eq!(rendered.get("process-ended"), Some(&1));
    assert_eq!(rendered.get("object-missing"), Some(&1));
    assert_eq!(rendered.get("stale-view"), Some(&1));
    assert_eq!(rendered.get("other"), Some(&1));
    assert_eq!(
        rendered.len(),
        6,
        "only nonzero classes appear: {rendered:?}"
    );
    let rendered = serde_json::to_value(&rendered).expect("breakdown serializes");

    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("checker-retry-breakdown");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("breakdown.json");
    fs::write(&path, serde_json::to_vec(&rendered).unwrap()).unwrap();

    // The driver builds the checker's own fixtures, injects the
    // Rust-rendered breakdown (or a mutation of it), and runs the real
    // consumer lane in both document lanes.
    let driver = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
rendered = json.load(open(sys.argv[1]))
mode = sys.argv[2]
def metrics_document():
    evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
    evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
    return checker.document_fixture(
        evidence, schema=checker.METRICS_SCHEMA, mode="metrics", privacy="aggregate-only")
def profile_document():
    evidence = checker.evidence_fixture(checker.LEGACY_SURFACES)
    evidence.update(table_entries=68, slots=68, active_slots=68, attached_probes=136)
    return checker.document_fixture(evidence)
breakdown = dict(rendered)
if mode == "broken-label":
    breakdown["bogus-label"] = 1
elif mode == "broken-zero":
    breakdown["other"] = 0
elif mode == "broken-empty":
    breakdown = {}
elif mode == "broken-null":
    breakdown = None
elif mode != "sized" and mode != "absent":
    raise AssertionError(f"unknown driver mode: {mode}")
for lane in ("metrics", "profile"):
    document = metrics_document() if lane == "metrics" else profile_document()
    if mode != "absent":
        document["evidence"]["discovery_retry_classes"] = breakdown
    if lane == "metrics":
        checker.exact_metrics_schema(document)
    else:
        checker.exact_profile_v3_selection(document)
print("accepted")
"#;
    for mode in ["sized", "absent"] {
        let accepted = Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            accepted.status.success(),
            "the checker refused a real rendered {mode} document:\n{}\n{}",
            String::from_utf8_lossy(&accepted.stdout),
            String::from_utf8_lossy(&accepted.stderr)
        );
        assert!(
            String::from_utf8_lossy(&accepted.stdout).contains("accepted"),
            "the {mode} driver run printed no acceptance marker",
        );
    }
    for mode in ["broken-label", "broken-zero", "broken-empty", "broken-null"] {
        let refused = Command::new("python3")
            .args(["-c", driver])
            .arg(&path)
            .arg(mode)
            .output()
            .expect("running python3");
        assert!(
            !refused.status.success(),
            "the checker accepted a {mode} discovery_retry_classes object",
        );
    }
}

/// The six retry labels are one finite vocabulary shared by the Rust
/// classifier, the v3 schema enum and the checker: every
/// `DiscoveryNoiseClass` variant must equal both consumers exactly, so a
/// new label cannot land in one and miss the others. The match below is
/// exhaustive on purpose — adding a variant breaks it at compile time —
/// while the set comparison catches a missing or extra arm at run time.
#[test]
fn retry_labels_match_the_schema_enum_and_checker_exhaustively() {
    use p11scope::discovery::noise::DiscoveryNoiseClass;
    // Exhaustive: a new variant fails this match at compile time.
    fn expected_label(class: DiscoveryNoiseClass) -> &'static str {
        match class {
            DiscoveryNoiseClass::ProcessEnded => "process-ended",
            DiscoveryNoiseClass::MapsSnapshot => "maps-snapshot",
            DiscoveryNoiseClass::ObjectMissing => "object-missing",
            DiscoveryNoiseClass::ProcessView => "process-view",
            DiscoveryNoiseClass::StaleView => "stale-view",
            DiscoveryNoiseClass::Other => "other",
        }
    }
    let all = [
        DiscoveryNoiseClass::ProcessEnded,
        DiscoveryNoiseClass::MapsSnapshot,
        DiscoveryNoiseClass::ObjectMissing,
        DiscoveryNoiseClass::ProcessView,
        DiscoveryNoiseClass::StaleView,
        DiscoveryNoiseClass::Other,
    ];
    let rust_labels: BTreeSet<&str> = all
        .iter()
        .map(|class| {
            assert_eq!(
                class.label(),
                expected_label(*class),
                "the Rust label drifted from the pinned vocabulary"
            );
            class.label()
        })
        .collect();
    assert_eq!(
        rust_labels.len(),
        6,
        "the Rust vocabulary lost a label: {rust_labels:?}"
    );

    let schema: serde_json::Value =
        serde_json::from_str(&read("docs/schema/observed-profile-v3.schema.json"))
            .expect("the v3 schema parses");
    let schema_labels: BTreeSet<&str> =
        schema["properties"]["evidence"]["properties"]["discovery_retry_classes"]["propertyNames"]
            ["enum"]
            .as_array()
            .expect("the schema carries a retry-label enum")
            .iter()
            .map(|label| label.as_str().expect("every enum entry is a string"))
            .collect();
    assert_eq!(
        rust_labels, schema_labels,
        "Rust labels drifted from the v3 schema enum"
    );

    let driver = r#"
import importlib.util, json
spec = importlib.util.spec_from_file_location("checker", "scripts/check-capture-evidence.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
print(json.dumps(sorted(checker.DISCOVERY_RETRY_CLASSES)))
"#;
    let listed = Command::new("python3")
        .args(["-c", driver])
        .output()
        .expect("running python3");
    assert!(
        listed.status.success(),
        "the checker label listing failed:\n{}\n{}",
        String::from_utf8_lossy(&listed.stdout),
        String::from_utf8_lossy(&listed.stderr)
    );
    let checker_labels: BTreeSet<String> =
        serde_json::from_str(&String::from_utf8_lossy(&listed.stdout))
            .expect("the checker label listing parses");
    let checker_labels: BTreeSet<&str> = checker_labels.iter().map(String::as_str).collect();
    assert_eq!(
        rust_labels, checker_labels,
        "Rust labels drifted from the checker vocabulary"
    );
}

/// Task 8 Step 2, "Freeze the consumer map explicitly": metrics and function
/// attribution use capture aggregate owners; semantic attachment decisions use
/// active topology; final evidence/discovery and module labels use sanitized
/// capture facts; coordinator fields use only its own finite aggregate.
#[test]
fn the_capture_loop_consumer_map_is_frozen() {
    let run = read("src/run.rs");
    let evidence = between(
        &run,
        "fn evidence_for(",
        "\n/// `SystemTime` \u{2192} an RFC3339",
    );

    // Final evidence and discovery: sanitized capture facts, never the live
    // plan's own counts. `active_slots` is the deliberate exception to
    // "history": it is a current-state count (U-14), but the one place
    // allowed to read it — `AttachPlan::active_slot_count`, via
    // `Engine::capture_facts` — is `capture_facts()` itself; `evidence_for`
    // below must still only ever consume the already-read
    // `facts.active_slots()` value, exactly like every other field here.
    for marker in [
        "facts: render::CaptureFacts,",
        "table_entries: facts.table_entries()",
        "slots: facts.slots()",
        "active_slots: facts.active_slots()",
        "attach_gap_ms: facts.attach_gap_ms()",
        "loader_discovery: facts.loader_discovery()",
        "discovery: facts.discovery().clone()",
        "facts.discovery_losses()",
    ] {
        assert!(evidence.contains(marker), "consumer map lost {marker:?}");
    }
    // `plan.is_active`/`active_slot_count` are forbidden here for the
    // same reason as the other two live-plan reads: none of them may be
    // re-derived a second time from the active topology inside this
    // render-lane function, current-state or not.
    for forbidden in [
        "plan.entries_seen",
        "plan.slots.len()",
        "plan.is_active",
        "active_slot_count",
    ] {
        assert!(
            !evidence.contains(forbidden),
            "published history was taken from active topology: {forbidden}"
        );
    }

    // Metrics and function attribution: the capture aggregate owners the
    // `SlotReport` rows already carry.
    assert!(
        evidence.contains(".filter(|report| report.module_unresolved)"),
        "ownership must come from the aggregate owner rows"
    );

    // Coordinator fields: only its own finite aggregate, never its identity.
    for marker in [
        "pause: crate::discovery::pause::PauseCounters,",
        "pause_attempts: pause.attempts",
        "pause_confirmed: pause.confirmed",
        "pause_partial: pause.partial",
        "pause_unavailable: pause.unavailable",
        "pause_engine_incomplete_retirements,",
        "pause_refused: pause_refusal.map(PauseRefusal::name),",
    ] {
        assert!(evidence.contains(marker), "consumer map lost {marker:?}");
    }
    for forbidden in ["child.pid()", "coordinator.generation()", "child.pin()"] {
        assert!(
            !evidence.contains(forbidden),
            "a loader/pause identity reached a render type: {forbidden}"
        );
    }

    // Each real caller must supply the owned coordinator projection; the
    // projection's argument type alone would also accept fabricated defaults.
    for (mode, body, expected_calls) in [
        (
            "profile",
            between(&run, "fn capture_profile(", "fn write_json_report("),
            2,
        ),
        (
            "trace",
            between(&run, "fn capture_trace(", "\n/// Prints (and, if given,"),
            1,
        ),
    ] {
        let calls: Vec<_> = body.split("evidence_for(").skip(1).collect();
        assert_eq!(calls.len(), expected_calls, "{mode} evidence callers");
        for call in calls {
            let args = call
                .split_once("capture_tracking_degraded,")
                .expect("bounded evidence arguments")
                .0;
            assert!(
                args.contains(
                    ".map_or_else(Default::default, |owned| owned.coordinator.counters())"
                ),
                "{mode} coordinator counter source"
            );
            assert!(
                args.contains("owned.coordinator.engine_incomplete_retirements()"),
                "{mode} coordinator retirement source"
            );
            assert!(
                args.contains("owned.coordinator.refusal()"),
                "{mode} coordinator refusal source"
            );
            // Live frames read the owned disposition directly; the sealed
            // terminal evidence withholds it while settlement is unknown.
            let compact: String = args.split_whitespace().collect();
            assert!(
                compact.contains(".as_deref().map(|owned|owned.still_running)")
                    || compact.contains(
                        ".as_deref().and_then(|owned|{ifowned.settlement_unknown{None}else{Some(owned.still_running)}})"
                    ),
                "{mode} owned disposition source"
            );
        }
    }

    // Module labels: capture-lifetime facts only. The old active-topology
    // label is gone, and every heading goes through the one policy.
    assert!(
        !run.contains("fn module_label("),
        "the active-topology heading must not survive"
    );
    // Three headings exist at all: the profile loop's live frame, its
    // terminal frame and the owned-handoff profile seal's frame. The trace
    // loop prints no heading, and its terminal evidence line is rendered
    // from the same `Evidence` the JSON uses.
    assert_eq!(
        run.matches(".heading()").count(),
        3,
        "every live and terminal heading must come from capture facts"
    );
    let handoff_seal = between(&run, "fn seal_owned_handoff_profile(", "\nfn ");
    assert!(
        handoff_seal.contains("let facts = context.engine.capture_facts();")
            && handoff_seal.matches(".heading()").count() == 1,
        "the handoff seal's one heading comes from capture facts"
    );

    // Semantic attachment decisions still read the active topology.
    for marker in [
        "semantics::State::for_capture(engine.plan(), policy, domain.clone())",
        "consumers.state.sync_plan(plan);",
        "trace::Tracer::new(engine.plan())",
        "tracer.sync_plan(plan);",
    ] {
        assert!(
            run.contains(marker),
            "semantic attachment must keep active topology: {marker:?}"
        );
    }
}

#[test]
fn live_discovery_evidence_validator_rejects_every_frozen_claim_mutation() {
    let stdout = run_ok(
        "python3",
        &["scripts/check-live-discovery-evidence.py", "--self-test"],
    );
    for marker in [
        "frozen manifest binding: OK",
        "exported/hidden provider byte identities differ: OK",
        "execution manifest mutations rejected: OK",
        "campaign row mutations rejected: OK",
        "preflight PASS-list mutations rejected: OK",
    ] {
        assert!(
            stdout.contains(marker),
            "evidence validator self-test misses {marker}"
        );
    }

    // The production lifecycle oracle is not the isolated A/B spike's.
    let validator = read("scripts/check-live-discovery-evidence.py");
    assert!(
        validator.contains("AB_FOUR_MAP_ORACLE = (\"COUNTERS\", \"DISCOVERY\", \"DISCOVERY_STATE\", \"PAUSE_PIDS\")"),
        "the A/B four-map oracle must stay named and rejected by the production validator"
    );
    for claim in [
        "the A/B spike's four-map oracle is not the production lifecycle oracle",
        "lifecycle did not cover the complete production map inventory",
    ] {
        assert!(
            validator.contains(claim),
            "missing lifecycle claim: {claim}"
        );
    }
}

#[test]
fn live_discovery_gates_freeze_the_exact_command_inputs_and_fixture_flags() {
    let preflight = read("scripts/verify-live-discovery-preflight.sh");
    // The plan's frozen inputs, defined in exactly one place and never guessed.
    for input in [
        "printf 'BPF_OBJECT=%s/frozen/p11scope-ebpf\\n'",
        "printf 'BPF_INVENTORY=%s/frozen/bpf-inventory.json\\n'",
        "printf 'CAMPAIGN_ROOT=%s/campaign\\n'",
        "printf 'EXECUTION_MANIFEST=%s/execution-manifest.json\\n'",
    ] {
        assert!(preflight.contains(input), "frozen input missing: {input}");
    }
    assert!(
        preflight.contains("mode is $rfi_mode, want 700"),
        "the private root must be required to be mode 0700"
    );

    let stdout = run_ok(
        "bash",
        &["scripts/verify-live-discovery-preflight.sh", "--self-test"],
    );
    assert!(
        stdout.contains("live discovery preflight input mutations rejected: OK"),
        "preflight self-test misses its mutation lane: {stdout}"
    );

    // Frozen fixture build flags, verbatim.
    let validator = read("scripts/check-live-discovery-evidence.py");
    for flags in [
        "CFLAGS = \"-std=c11 -O2 -Wall -Wextra -Werror -fPIC\"",
        "SHARED_LDFLAGS = \"-shared -Wl,-z,defs\"",
        "DRIVER_LDFLAGS = \"-ldl -pthread\"",
    ] {
        assert!(
            validator.contains(flags),
            "frozen fixture flags differ: {flags}"
        );
    }
}

#[test]
fn live_discovery_provider_macro_covers_all_104_table_slots() {
    let provider = read("tests/fixtures/live-discovery-provider.c");
    let macro_body = between(
        &provider,
        "#define PROVIDER_FUNCTIONS(X) \\",
        "\n\nstatic P11ScopeTable",
    );
    let names = macro_body
        .split("X(")
        .skip(1)
        .map(|entry| entry.split(')').next().expect("macro entry name"))
        .collect::<Vec<_>>();
    assert_eq!(
        names.len(),
        104,
        "provider function macro slot count changed"
    );
    assert_eq!(names[3], "P11ScopeSlot3");
    assert_eq!(names[103], "P11ScopeSlot103");
}

#[test]
fn live_discovery_fixtures_have_two_byte_identities_and_three_surfaces() {
    let provider = read("tests/fixtures/live-discovery-provider.c");
    let driver = read("tests/fixtures/live-discovery-driver.c");
    let validator = read("scripts/check-live-discovery-evidence.py");
    let first_include = provider
        .find("#include")
        .expect("provider includes system headers");
    assert!(
        provider[..first_include].contains("#define _GNU_SOURCE"),
        "provider must define _GNU_SOURCE before its first include"
    );
    assert!(
        provider.contains("#if P11SCOPE_EXPORT_TABLES")
            && provider.contains("#define TABLE_FN static"),
        "one provider source must compile into exported and hidden table identities"
    );
    assert!(
        provider.contains("P11SCOPE_FIXTURE_INTERFACES")
            && provider.contains("P11SCOPE_FIXTURE_MAX_INTERFACES 17")
            && provider.contains("CK_INTERFACE interfaces[P11SCOPE_FIXTURE_MAX_INTERFACES]"),
        "provider must bind the exact four-value interface-count knob with a fixed bound"
    );
    assert!(
        driver.contains("P11SCOPE_FIXTURE_INTERFACES")
            && driver.contains("P11SCOPE_FIXTURE_MAX_INTERFACES 17")
            && driver.contains("CK_INTERFACE interfaces[P11SCOPE_FIXTURE_MAX_INTERFACES]"),
        "driver must validate interface counts with a fixed bound"
    );
    assert!(
        validator.contains("    \"P11SCOPE_FIXTURE_INTERFACES\","),
        "the interface-count knob must be manifest-declared"
    );
    for value in ["0", "1", "16", "17"] {
        let accepted = format!("strcmp(value, \"{value}\") == 0");
        assert_eq!(
            provider.matches(&accepted).count(),
            1,
            "provider accepted-count vocabulary changed for {value}"
        );
        assert_eq!(
            driver.matches(&accepted).count(),
            1,
            "driver accepted-count vocabulary changed for {value}"
        );
    }
    for source in [&provider, &driver] {
        assert!(
            !source.contains("strcmp(value, \"2\")"),
            "unsupported interface count entered the fixture vocabulary"
        );
    }
    for surface in ["C_GetFunctionList", "C_GetInterfaceList", "C_GetInterface"] {
        assert!(
            provider.contains(&format!("{surface}(")),
            "the provider must implement {surface}"
        );
        assert!(
            driver.contains(surface),
            "both drivers must exercise {surface}"
        );
    }
    // Per-surface constructor and application markers, never inferred timing.
    assert!(
        provider.contains("return provider_application_phase ? \"app\" : \"ctor\";"),
        "constructor and application markers must be distinguished by phase, not timing"
    );
    assert!(
        provider.contains("static CK_INTERFACE provider_interface;")
            && provider.contains("provider_interface.pFunctionList = published_table();"),
        "C_GetInterface storage must not look like a discovered interface before the call"
    );
    // One driver source, both load kinds, and the frozen lane modes.
    assert!(
        driver.contains("#if defined(P11SCOPE_DRIVER_NEEDED)"),
        "one driver source must serve DT_NEEDED and dlopen load kinds"
    );

    let directory = tempfile::tempdir().expect("temporary fixture build directory");
    let provider_output = directory.path().join("provider-exported.so");
    let driver_output = directory.path().join("driver-dlopen");
    let provider_build = Command::new("gcc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC"])
        .arg("-DP11SCOPE_EXPORT_TABLES=1")
        .args(["-shared", "-Wl,-z,defs", "-o"])
        .arg(&provider_output)
        .arg("tests/fixtures/live-discovery-provider.c")
        .output()
        .expect("compile exported live-discovery provider");
    assert!(
        provider_build.status.success(),
        "provider build failed: {}",
        String::from_utf8_lossy(&provider_build.stderr)
    );
    let driver_build = Command::new("gcc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC"])
        .args(["-o"])
        .arg(&driver_output)
        .arg("tests/fixtures/live-discovery-driver.c")
        .args(["-ldl", "-pthread"])
        .output()
        .expect("compile live-discovery dlopen driver");
    assert!(
        driver_build.status.success(),
        "driver build failed: {}",
        String::from_utf8_lossy(&driver_build.stderr)
    );
    let provider_path = provider_output.to_str().expect("provider path is UTF-8");
    for requested in ["0", "1", "16", "17"] {
        let output = Command::new(&driver_output)
            .args(["dlopen", provider_path])
            .env("P11SCOPE_FIXTURE_INTERFACES", requested)
            .output()
            .expect("execute interface-count fixture row");
        assert!(
            output.status.success(),
            "interface count {requested} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    for mode in [
        "needed",
        "dlopen",
        "pause-partial",
        "exec-fail",
        "zero-modules",
    ] {
        assert!(driver.contains(mode), "driver lane mode missing: {mode}");
    }
}

#[test]
fn live_discovery_post_gate_reads_after_done_marker() {
    let driver = read("tests/fixtures/live-discovery-driver.c");
    let done = driver
        .find("emit(\"P11SCOPE_FIXTURE driver done\\n\");")
        .expect("driver must emit its existing done marker");
    let post_gate = driver
        .find("const char *post_gate = getenv(\"P11SCOPE_FIXTURE_POST_GATE\");")
        .expect("driver must expose the optional post-call gate");
    let post_read = post_gate
        + driver[post_gate..]
            .find("read(STDIN_FILENO, &byte, 1)")
            .expect("post-call gate must read exactly one byte");
    assert!(
        done < post_read,
        "post-call gate must read only after the successful-call done marker"
    );
}

#[test]
fn lane13_cleanup_never_removes_unowned_collision_paths() {
    // Break caught: an early collision used to flow into the EXIT trap, which
    // unlinked the caller's kubeconfig although this run never created it.
    let gate = read("scripts/matrix/verify-knative.sh");
    let cleanup = between(&gate, "cleanup() {", "\n. scripts/cleanup-traps.sh");
    let directory = tempfile::tempdir().expect("temporary lane-13 collision directory");
    let script = directory.path().join("cleanup.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -u
. scripts/lib.sh
WORK={work}/work
KUBECONFIG=$WORK/kubeconfig
mkdir "$WORK"
: > "$KUBECONFIG"
PF_PID= PF_STARTTIME= PF_PGID= PF_SID= PF_GROUP_SNAPSHOT= PF_SESSION_EMPTY=1
LANE13_BODY_PID= LANE13_BODY_STARTTIME= LANE13_BODY_PGID= LANE13_BODY_SID=
LANE13_BODY_SIGNAL= LANE13_BODY_SIGNAL_STATUS=0
SPID= SUPERVISOR_PID= SUPERVISOR_STARTTIME=
ROOT_LAUNCH_PID= ROOT_PROCESS_PID= ROOT_PROCESS_STARTTIME=
CLUSTER_CREATED= IMAGE_CREATED= KUBECONFIG_CREATED=
IMAGE_ID= CLUSTER_NODE= CLUSTER_NODE_ID=
cleanup() {{{cleanup}
false
cleanup
"#,
            work = directory.path().display(),
            cleanup = cleanup,
        ),
    )
    .expect("write collision-cleanup script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise collision cleanup");
    assert_eq!(
        output.status.code(),
        Some(1),
        "cleanup output: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        directory.path().join("work/kubeconfig").exists(),
        "cleanup removed a pre-existing kubeconfig: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_preflight_and_release_reject_tool_error_redirect_and_cap_before_apply() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let preflight = between(&gate, "lane13_preflight() {", "\nlane13_image_facts() {");
    let require_curl = between(
        &gate,
        "lane13_require_curl() {",
        "\nlane13_record_inputs() {",
    );
    let fetch = between(&gate, "lane13_fetch_release() {", "\nlane13_sha256() {");
    let sha256 = between(&gate, "lane13_sha256() {", "\nterminate_port_forward() {");
    let directory = tempfile::tempdir().expect("temporary lane-13 negative fixture");
    let script = directory.path().join("negative.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={work}/work
KUBECONFIG=$WORK/kubeconfig
IMAGE=kind.local/test:unique
CLUSTER=test-unique
KNATIVE_VERSION=knative-v1.23.0
EVIDENCE={work}/evidence
FACTS=$EVIDENCE/facts.log
mkdir -p "$EVIDENCE"
: > "$FACTS"
docker() {{ case "$1 ${{2-}}" in 'image inspect') return 1;; 'image ls') return 9;; *) return 9;; esac; }}
kind() {{ case "$1 ${{2-}}" in 'get clusters') return 0;; *) return 9;; esac; }}
lane13_fact() {{ printf '%s\n' "$1" >> "$FACTS"; }}
lane13_preflight() {{{preflight}
set +e
lane13_preflight
preflight_status=$?
set -e
[ "$preflight_status" -ne 0 ]
[ ! -e "$WORK/kubeconfig" ]
mkdir -p "$WORK/releases"
curl() {{
  if [ "$1" = --version ]; then printf 'curl 8.4.0\n'; return; fi
  out=; while [ "$#" -gt 0 ]; do case "$1" in --output) out=$2; shift 2;; --write-out) shift 2;; *) shift;; esac; done
  case ${{CURL_MODE-redirect}} in
    redirect) printf release > "$out"; printf 'https://release-assets.githubusercontent.com:444/asset\n2\n' ;;
    cap) truncate -s 16777217 "$out"; printf 'https://release-assets.githubusercontent.com/asset\n0\n' ;;
    unsorted|sorted|duplicate|malformed|empty|nofinal|blank|control|nonascii|failure) /bin/cp -- "$D2_RELEASE_FIXTURES/${{out##*/}}" "$out"; printf 'https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml\n0\n' ;;
  esac
}}
kubectl() {{
  : > {work}/kubectl.called
  case $CURL_MODE in
    unsorted) printf 'service/z\nservice/a\n' ;;
    sorted) printf 'service/a\nservice/z\n' ;;
    duplicate) printf 'service/a\nservice/a\n' ;;
    malformed) printf 'service/a\nservice/Bad\n' ;;
    empty) return 0 ;;
    nofinal) printf 'service/a' ;;
    blank) printf 'service/a\n\n' ;;
    control) printf 'service/a\nservice/b\001\n' ;;
    nonascii) printf 'service/a\nservice/\303\251\n' ;;
    failure) return 1 ;;
    *) exit 99 ;;
  esac
}}
timeout() {{ while [ "$#" -gt 0 ]; do case "$1" in --signal=*|--kill-after=*) shift;; --signal|--kill-after) shift 2;; *s) shift; break;; *) break;; esac; done; "$@"; }}
lane13_require_curl() {{{require_curl}
lane13_fetch_release() {{{fetch}
lane13_sha256() {{{sha256}
for curl_version in 8.4 8.4.0.1 8.x.0; do
    if lane13_require_curl "$curl_version"; then exit 91; fi
done
lane13_require_curl 8.4.0
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ ! -e {work}/kubectl.called ]
rm -f "$WORK/releases/serving-crds.yaml"
CURL_MODE=cap
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ ! -e {work}/kubectl.called ]
rm -f "$WORK/releases/serving-crds.yaml"
CURL_MODE=unsorted
FACTS=$EVIDENCE/unsorted.facts
: > "$FACTS"
rm -f {work}/kubectl.called
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
[ -e {work}/kubectl.called ]
unsorted_projection=$(grep '^release_apply_serving-crds.yaml=' "$FACTS")
[ "$unsorted_projection" = "release_apply_serving-crds.yaml=service/a
release_apply_serving-crds.yaml=service/z" ]
[ "$(grep -Ec '^release_pre_sha256=.+$' "$FACTS")" -eq 1 ]
[ "$(grep -Ec '^release_post_sha256=.+$' "$FACTS")" -eq 1 ]
[ "$(sed -n 's/^release_pre_sha256=//p' "$FACTS")" = "$(sed -n 's/^release_post_sha256=//p' "$FACTS")" ]
[ "$(grep -Fxc 'release_apply_success_serving-crds.yaml=1' "$FACTS")" -eq 1 ]
[ ! -e "$WORK/releases/serving-crds.yaml" ] && [ ! -L "$WORK/releases/serving-crds.yaml" ]

CURL_MODE=sorted
FACTS=$EVIDENCE/sorted.facts
: > "$FACTS"
rm -f {work}/kubectl.called
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
[ -e {work}/kubectl.called ]
cmp "$EVIDENCE/unsorted.facts" "$FACTS"

CURL_MODE=duplicate
FACTS=$EVIDENCE/duplicate.facts
: > "$FACTS"
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ -e {work}/kubectl.called ]
[ -e "$WORK/releases/serving-crds.yaml" ]
! grep -Fq 'release_apply_serving-crds.yaml=' "$FACTS"
! grep -Fq 'release_apply_success_serving-crds.yaml=' "$FACTS"
rm -f "$WORK/releases/serving-crds.yaml"

CURL_MODE=malformed
FACTS=$EVIDENCE/malformed.facts
: > "$FACTS"
rm -f {work}/kubectl.called
set +e
lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
release_status=$?
set -e
[ "$release_status" -ne 0 ]
[ -e {work}/kubectl.called ]
[ -e "$WORK/releases/serving-crds.yaml" ]
! grep -Fq 'release_apply_serving-crds.yaml=' "$FACTS"
! grep -Fq 'release_apply_success_serving-crds.yaml=' "$FACTS"
rm -f "$WORK/releases/serving-crds.yaml"
for invalid_mode in empty nofinal blank control nonascii failure; do
    CURL_MODE=$invalid_mode
    FACTS=$EVIDENCE/$invalid_mode.facts
    : > "$FACTS"
    rm -f {work}/kubectl.called
    set +e
    lane13_fetch_release https://github.com/knative/serving/releases/download/knative-v1.23.0/serving-crds.yaml serving-crds.yaml
    release_status=$?
    set -e
    [ "$release_status" -ne 0 ]
    [ -e {work}/kubectl.called ]
    [ -e "$WORK/releases/serving-crds.yaml" ]
    ! grep -Fq 'release_apply_serving-crds.yaml=' "$FACTS"
    ! grep -Fq 'release_apply_success_serving-crds.yaml=' "$FACTS"
    rm -f "$WORK/releases/serving-crds.yaml"
done
"#,
            work = directory.path().display(),
            preflight = preflight,
            require_curl = require_curl,
            fetch = fetch,
            sha256 = sha256,
        ),
    )
    .expect("write lane-13 negative script");
    let output = Command::new("sh")
        .arg(&script)
        .env(
            "D2_RELEASE_FIXTURES",
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/lane13-evidence/releases"),
        )
        .output()
        .expect("exercise lane-13 negative controls");
    assert!(
        output.status.success(),
        "lane-13 negative controls failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_generated_bpf_requires_real_elf_and_rejects_text() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let generated = between(
        &gate,
        "lane13_record_generated_bpf()",
        "\nlane13_record_pod_identity() {",
    );
    let directory = tempfile::tempdir().expect("temporary generated-BPF directory");
    let bpf = directory
        .path()
        .join("product/release/build/p11scope-1/out/p11scope-ebpf");
    fs::create_dir_all(bpf.parent().unwrap()).expect("create generated-BPF directory");
    fs::write(&bpf, p11scope::EBPF_OBJECT).expect("write real embedded eBPF object");
    let source = directory.path().join("ebpf-source");
    fs::write(&source, p11scope::EBPF_OBJECT).expect("write eBPF source copy");
    let facts = directory.path().join("facts.log");
    let script = directory.path().join("generated-bpf.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={root}
PRODUCT=$WORK/product
FACTS=$WORK/facts.log
BPF=$PRODUCT/release/build/p11scope-1/out/p11scope-ebpf
SOURCE={source}
failure=0
lane13_fact() {{ printf '%s\n' "$1" >> "$FACTS"; }}
lane13_sha256() {{ /usr/bin/sha256sum "$1" | awk '{{ print $1 }}'; }}
lane13_record_generated_bpf(){generated}
if lane13_record_generated_bpf; then real_status=0; else real_status=$?; fi
printf 'real_status=%s\n' "$real_status"
[ "$real_status" -eq 0 ] || failure=1
[ "$real_status" -ne 0 ] || [ "$(wc -l < "$FACTS")" -eq 8 ] || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx "generated_bpf_path=$BPF" "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx "generated_bpf_size=$(stat -Lc %s "$BPF")" "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx "generated_bpf_sha256=$(/usr/bin/sha256sum "$BPF" | awk '{{ print $1 }}')" "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_build_id=absent "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_class=ELF64 "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_data=LSB "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_type=ET_REL "$FACTS" || failure=1
[ "$real_status" -ne 0 ] || grep -Fqx generated_bpf_elf_machine=EM_BPF "$FACTS" || failure=1
: > "$FACTS"
printf 'arbitrary text\n' > "$BPF"
if lane13_record_generated_bpf; then text_status=0; else text_status=$?; fi
printf 'text_status=%s\n' "$text_status"
[ "$text_status" -ne 0 ] || failure=1
[ ! -s "$FACTS" ] || failure=1
/bin/cp "$SOURCE" "$BPF"
readelf() {{ [ "$1" = -n ] && return 42; /usr/bin/readelf "$@"; }}
: > "$FACTS"
if lane13_record_generated_bpf; then readelf_status=0; else readelf_status=$?; fi
printf 'readelf_status=%s\n' "$readelf_status"
[ "$readelf_status" -ne 0 ] || failure=1
[ ! -s "$FACTS" ] || failure=1
exit "$failure"
"#,
            root = directory.path().display(),
            source = source.display(),
            generated = generated,
        ),
    )
    .expect("write generated-BPF contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise generated-BPF contract");
    assert!(
        output.status.success(),
        "generated-BPF contract failed: stdout={} stderr={} facts={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(&facts).unwrap_or_else(|error| error.to_string())
    );
}

#[test]
fn lane13_generated_bpf_rejects_path_swap_at_final_identity() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let generated = between(
        &gate,
        "lane13_record_generated_bpf()",
        "\nlane13_record_pod_identity() {",
    );
    let directory = tempfile::tempdir().expect("temporary generated-BPF ABA directory");
    let bpf = directory
        .path()
        .join("product/release/build/p11scope-1/out/p11scope-ebpf");
    fs::create_dir_all(bpf.parent().unwrap()).expect("create generated-BPF ABA directory");
    fs::write(&bpf, p11scope::EBPF_OBJECT).expect("write original embedded eBPF object");
    let replacement = directory.path().join("replacement-ebpf");
    fs::write(&replacement, p11scope::EBPF_OBJECT).expect("write replacement eBPF object");
    let facts = directory.path().join("facts.log");
    let script = directory.path().join("generated-bpf-aba.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={root}
PRODUCT=$WORK/product
FACTS=$WORK/facts.log
BPF={bpf}
REPLACEMENT={replacement}
failure=0
STAT_CALLS=$WORK/stat-fd-calls
printf '0\n' > "$STAT_CALLS"
lane13_fact() {{ printf '%s\n' "$1" >> "$FACTS"; }}
lane13_sha256() {{ /usr/bin/sha256sum "$1" | awk '{{ print $1 }}'; }}
readelf() {{ [ "$1" = -n ] && printf '    Build ID: deadbeef\n' || /usr/bin/readelf "$@"; }}
stat() {{
    lane13_stat_target=
    for lane13_stat_arg do lane13_stat_target=$lane13_stat_arg; done
    if [ "$lane13_stat_target" = /proc/self/fd/9 ]; then
        lane13_stat_fd_calls=$(cat "$STAT_CALLS")
        lane13_stat_fd_calls=$((lane13_stat_fd_calls + 1))
        printf '%s\n' "$lane13_stat_fd_calls" > "$STAT_CALLS"
        if [ "$lane13_stat_fd_calls" -eq 3 ]; then
            /bin/mv -- "$BPF" "$BPF.aba-original"
            /bin/mv -- "$REPLACEMENT" "$BPF"
        fi
    fi
    exec /usr/bin/stat "$@"
}}
lane13_record_generated_bpf(){generated}
if lane13_record_generated_bpf; then
    aba_status=0
else
    aba_status=$?
fi
printf 'aba_status=%s\n' "$aba_status"
lane13_stat_fd_calls=$(cat "$STAT_CALLS")
printf 'pinned_fd_stat_calls=%s\n' "$lane13_stat_fd_calls"
[ "$aba_status" -ne 0 ] || failure=1
[ ! -s "$FACTS" ] || failure=1
[ "$lane13_stat_fd_calls" -eq 3 ] || failure=1
[ -f "$BPF.aba-original" ] || failure=1
[ -f "$BPF.aba-original" ] && /bin/mv -- "$BPF.aba-original" "$BPF"
exit "$failure"
"#,
            root = directory.path().display(),
            bpf = bpf.display(),
            replacement = replacement.display(),
            generated = generated,
        ),
    )
    .expect("write generated-BPF ABA contract script");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise generated-BPF ABA contract");
    assert!(
        output.status.success(),
        "generated-BPF ABA contract failed: stdout={} stderr={} facts={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        fs::read_to_string(&facts).unwrap_or_else(|error| error.to_string())
    );
}

#[test]
fn lane13_failed_queries_remove_their_private_projections() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let image_state = between(
        &gate,
        "lane13_image_state() {",
        "\n\nlane13_image_facts() {",
    );
    let container_absent = between(
        &gate,
        "lane13_container_absent() {",
        "\n\nlane13_delete_owned_cluster() {",
    );
    let directory = tempfile::tempdir().expect("temporary projection directory");
    let script = directory.path().join("projection.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
EVIDENCE={evidence}
docker() {{ return 1; }}
lane13_image_state() {{{image_state}
lane13_container_absent() {{{container_absent}
lane13_image_state example.invalid/test:token || :
[ ! -e "$EVIDENCE/.lane13-image-projection" ]
lane13_container_absent node identifier || :
[ ! -e "$EVIDENCE/.lane13-container-projection" ]
"#,
            evidence = directory.path().display(),
            image_state = image_state,
            container_absent = container_absent,
        ),
    )
    .expect("write projection cleanup regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise failed projection cleanup");
    assert!(
        output.status.success(),
        "failed query retained scratch state: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn lane13_diagnostics_refuse_a_replaced_work_directory() {
    let gate = read("scripts/matrix/verify-knative.sh");
    let preserve = between(
        &gate,
        "lane13_preserve_diagnostics() {",
        "\nterminate_port_forward() {",
    );
    let directory = tempfile::tempdir().expect("temporary diagnostic directory");
    let script = directory.path().join("diagnostics.sh");
    fs::write(
        &script,
        format!(
            r#"#!/bin/sh
set -eu
WORK={root}/work
EVIDENCE={root}/evidence
BODY_STATUS=1
mkdir "$WORK" "$EVIDENCE"
WORK_CREATED=1
WORK_DEV_INO=$(stat -Lc '%d:%i' "$WORK")
mv "$WORK" "$WORK-old"
mkdir "$WORK"
: > "$WORK/profile.log"
reclaim_root_output() {{ : > {root}/reclaimed; }}
lane13_preserve_diagnostics() {{{preserve}
set +e
lane13_preserve_diagnostics
status=$?
set -e
[ "$status" -ne 0 ]
[ ! -e {root}/reclaimed ]
[ ! -e "$EVIDENCE/profile.log" ]
"#,
            root = directory.path().display(),
            preserve = preserve,
        ),
    )
    .expect("write diagnostic identity regression");
    let output = Command::new("sh")
        .arg(&script)
        .output()
        .expect("exercise diagnostic work identity");
    assert!(
        output.status.success(),
        "diagnostics consumed a replaced work directory: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn unbounded_gate_match_accepts_a_live_only_capability_fixture() {
    let deceptive = [
        "for gate in scripts/verify-inspect-doctor.sh; do",
        "    \"$gate\" --self-test",
        "done",
        "echo \"=== scripts/verify-capability-tier.sh ===\"",
        "scripts/verify-capability-tier.sh",
    ]
    .join("\n");
    assert!(deceptive.contains("scripts/verify-capability-tier.sh"));
    let self_test_loop = between(&deceptive, "for gate in ", "done");
    assert!(!self_test_loop.contains("scripts/verify-capability-tier.sh"));
}

#[test]
fn previous_gate_contract_accepts_live_loop_and_ci_substring_mutations() {
    let duplicate_live = [
        "for gate in scripts/verify-inspect-doctor.sh scripts/verify-capability-tier.sh; do",
        "    \"$gate\"",
        "done",
        "echo \"=== scripts/verify-capability-tier.sh ===\"",
        "scripts/verify-capability-tier.sh",
        "echo \"=== gates: ALL OK ===\"",
    ]
    .join("\n");
    let old_live_section = between(
        &duplicate_live,
        "    \"$gate\"\ndone\n",
        "echo \"=== gates: ALL OK ===\"",
    );
    assert_eq!(
        duplicate_live
            .lines()
            .filter(|line| *line == "scripts/verify-capability-tier.sh")
            .count(),
        1
    );
    assert_eq!(
        old_live_section
            .lines()
            .filter(|line| *line == "scripts/verify-capability-tier.sh")
            .count(),
        1
    );
    let live_loop = between(&duplicate_live, "for gate in ", "done");
    assert!(live_loop.contains("scripts/verify-capability-tier.sh"));

    let deceptive_ci = [
        "      # - run: scripts/verify-capability-tier.sh --self-test",
        "      - run: scripts/verify-capability-tier.sh --self-test-extra",
    ]
    .join("\n");
    let marker = "      - run: scripts/verify-capability-tier.sh --self-test";
    assert!(deceptive_ci.contains(marker));
    assert_eq!(
        deceptive_ci
            .lines()
            .map(str::trim)
            .filter(|line| *line == "- run: scripts/verify-capability-tier.sh --self-test")
            .count(),
        0
    );
}

#[test]
fn every_gate_script_self_tests_its_own_validator() {
    let gates = read("scripts/gates.sh");
    let ci = read(".github/workflows/ci.yml");
    let self_test_loop = between(
        &gates,
        "echo \"=== gate validator self-tests ===\"\nfor gate in ",
        "done\npython3 -I scripts/check-live-discovery-evidence.py --self-test",
    );
    let live_gate_loop = between(
        &gates,
        "# if the CLI cannot even read a target, nothing below is worth waiting for.\nfor gate in ",
        "done\n",
    );
    // The checks job, not a byte-frozen window: the end marker used to be one
    // specific self-test step, so reordering steps inside the block panicked in
    // `between()` on an innocent edit. The set itself is proved two-way by
    // `hosted_pipeline_runs_every_unprivileged_self_test`; this test only needs
    // presence, and "exactly one" still holds job-wide.
    let ci_self_test_block = checks_job(&ci);
    for script in [
        "scripts/verify-inspect-doctor.sh",
        "scripts/verify-attach-e2e.sh",
        "scripts/verify-induced-gaps.sh",
        "scripts/verify-discover-containers.sh",
        "scripts/verify-live-discovery-preflight.sh",
        "scripts/verify-capability-tier.sh",
    ] {
        assert!(
            read(script).contains("--self-test"),
            "{script} has no nonprivileged validator self-test"
        );
        assert!(
            self_test_loop.contains(script),
            "{script} is not wired into scripts/gates.sh"
        );
        let expected_ci_line = format!("- run: {script} --self-test");
        assert!(
            ci_self_test_block
                .lines()
                .map(str::trim)
                .any(|line| line == expected_ci_line),
            "{script} --self-test is not wired into CI's unprivileged block"
        );
    }
    assert!(
        self_test_loop.contains("scripts/verify-capability-tier.sh; do")
            && self_test_loop.contains("\"$gate\" --self-test"),
        "the capability validator is not in the bounded gates.sh self-test loop"
    );
    assert!(
        !live_gate_loop.contains("scripts/verify-capability-tier.sh"),
        "the capability validator must not be added to the existing live gate loop"
    );
    let live_section = between(
        &gates,
        "    \"$gate\"\ndone\n",
        "echo \"=== gates: ALL OK ===\"",
    );
    let live_call = "scripts/verify-capability-tier.sh";
    assert_eq!(
        gates.lines().filter(|line| *line == live_call).count(),
        1,
        "the capability validator must have exactly one standalone live call"
    );
    assert_eq!(
        live_section
            .lines()
            .filter(|line| *line == live_call)
            .count(),
        1,
        "the standalone live capability call must follow the live gate loop"
    );
    let ci_capability_self_test = "- run: scripts/verify-capability-tier.sh --self-test";
    assert_eq!(
        ci_self_test_block
            .lines()
            .map(str::trim)
            .filter(|line| *line == ci_capability_self_test)
            .count(),
        1,
        "CI must have exactly one active capability self-test"
    );
    assert!(
        ci_self_test_block.contains(ci_capability_self_test),
        "CI capability self-test must remain in the unprivileged validator block"
    );
    assert!(
        live_section.contains(
            "echo \"=== scripts/verify-capability-tier.sh ===\"\nscripts/verify-capability-tier.sh"
        ),
        "the live capability-tier validator is not labelled at the root gate boundary"
    );
    // The induced-gaps driver mirrors the capability-tier idiom: one labelled
    // standalone live call carrying its Task 4 receipt-contract argument (an
    // absent path under a fresh private mktemp -d root), never the generic loop.
    let induced_live_call = r#"scripts/verify-induced-gaps.sh "$(mktemp -d "${TMPDIR:-/tmp}/p11scope-gates-XXXXXX")/induced-gaps""#;
    assert_eq!(
        gates
            .lines()
            .filter(|line| *line == induced_live_call)
            .count(),
        1,
        "the induced-gaps driver must have exactly one standalone live call with its \
         mktemp-rooted absent-path argument"
    );
    assert_eq!(
        live_section
            .lines()
            .filter(|line| *line == induced_live_call)
            .count(),
        1,
        "the standalone live induced-gaps call must follow the live gate loop"
    );
    assert!(
        !live_gate_loop.contains("scripts/verify-induced-gaps.sh"),
        "the induced-gaps driver must not be added to the generic live gate loop"
    );
    assert!(
        live_section.contains(concat!(
            "echo \"=== scripts/verify-induced-gaps.sh ===\"\n",
            r#"scripts/verify-induced-gaps.sh "$(mktemp -d "#
        )),
        "the live induced-gaps driver is not labelled at the root gate boundary"
    );
    assert!(
        ci.contains("python3 -I scripts/check-live-discovery-evidence.py --self-test"),
        "the frozen evidence validator self-test is not wired into CI"
    );
    // The hosted SoftHSM live-discovery lane is Task 9 Step 2, not this step.
    assert!(
        !ci.contains("--run "),
        "no privileged live-discovery lane may be enabled before the review checkpoint"
    );
}

#[test]
fn lane13_evidence_finalizes_only_after_owned_cleanup() {
    let directory = tempfile::tempdir().expect("temporary lane-13 bridge directory");
    let ebpf_object = directory.path().join("p11scope-ebpf");
    fs::write(&ebpf_object, p11scope::EBPF_OBJECT).expect("write real embedded eBPF object");
    let output = Command::new("python3")
        .args([
            "-I",
            "tests/python/test_lane13_evidence.py",
            "--ebpf-object",
        ])
        .arg(&ebpf_object)
        .args(["Lane13EvidenceTests", "Lane13InputLedgerTests"])
        .output()
        .expect("run native lane-13 evidence cases");
    assert!(
        output.status.success(),
        "native lane-13 cases failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn tracked_ignore_rules_cover_agent_state_and_root_binaries() {
    // Agent state and root build outputs must be ignored by rules that travel
    // with the repository. `.git/info/exclude` is local-only: a fresh clone, or
    // a reviewer's checkout, would not inherit it, so a rule living only there
    // is not a control at all.
    for path in [
        ".claude/worktrees/x",
        ".superpowers/x",
        "p11scope",
        "p11scope-discover",
    ] {
        let output = Command::new("git")
            .args(["check-ignore", "-v", path])
            .output()
            .expect("run git check-ignore");
        assert!(output.status.success(), "{path} is not ignored by any rule");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let source = stdout.split(':').next().unwrap_or_default();
        assert_eq!(
            source, ".gitignore",
            "{path} is ignored by {source}, which does not travel with the \
             repository: {stdout:?}"
        );
    }

    let tracked = Command::new("git")
        .args(["ls-files", ".claude/", ".superpowers/"])
        .output()
        .expect("run git ls-files");
    assert!(
        tracked.stdout.is_empty(),
        "agent state is tracked: {:?}",
        String::from_utf8_lossy(&tracked.stdout)
    );
}

#[test]
fn every_view_retirement_settles_its_leader_exit_assessment_first() {
    // A pending leader-exit assessment can only be answered from the retiring
    // view's own pidfd, and `settle_terminal_drain` counts every assessment
    // still pending at capture end as a lost uprobe link. So a retirement that
    // drops the view without settling turns an ordinary target exit into a
    // published capture gap that never happened. This reads every retirement
    // site rather than the two that were wrong, because the next one added is
    // the one that will forget.
    let source = read("src/discovery/engine.rs");
    // Not `split("#[cfg(test)]")`: the first one in this file guards a `use`
    // at line 49, which would leave 48 lines of "production" and pass on an
    // empty search. Split on the module declaration itself so both the inline
    // (`{`) and file-backed (`;` via `#[path]`) test-module forms work.
    let production = source
        .split_once("pub(crate) mod tests")
        .expect("engine.rs must have a test module")
        .0;
    let sites: Vec<usize> = ["self.views.retain(", "discovered.views.retain("]
        .iter()
        .flat_map(|form| production.match_indices(form).map(|(at, _)| at))
        .collect();
    assert!(
        sites.len() >= 4,
        "expected every process-view retirement to be found; got {}",
        sites.len()
    );
    for at in sites {
        let window = &production[at.saturating_sub(400)..at];
        assert!(
            window.contains("settle_leader_exits_at_removal"),
            "a process-view retirement at byte {at} drops the view without first \
             settling its pending leader-exit assessment"
        );
    }
}

/// The uretprobe hazard must never be decided by a version comparison.
///
/// Measured 2026-09-05: Ubuntu `6.11.0-17` is affected and `6.11.0-29` is not
/// — same upstream minor, one SRU apart — so any `uname` range is wrong in both
/// directions. That is the same defect `c1e1192` removed from `capability_tier`,
/// and the reason this module forks a child and runs the real mechanism instead.
/// Guarding the source keeps a later "quick fix" from reintroducing it.
#[test]
fn the_uretprobe_hazard_is_never_decided_by_a_kernel_version() {
    let source = read("src/uretprobe_hazard.rs");
    let production = source
        .split_once("#[cfg(test)]\nmod tests {")
        .expect("uretprobe_hazard.rs must have a test module")
        .0;
    // Code only. The module's own prose says it must not consult `uname`, and a
    // guard that cannot tell an explanation from an implementation would fire on
    // the sentence forbidding the thing it is forbidding.
    let code: String = production
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in ["uname", "KERNEL_FLOOR", "kernel_release", "utsname"] {
        assert!(
            !code.contains(banned),
            "src/uretprobe_hazard.rs must not consult {banned}: the affected set is not a \
             version range (6.11.0-17 affected, 6.11.0-29 clean)"
        );
    }
    // The positive half: it must actually run the mechanism.
    assert!(
        code.contains("libc::fork()") && code.contains("SECCOMP_SET_MODE_FILTER"),
        "the verdict must come from forking a child and arming a real seccomp filter"
    );
}

/// An affected kernel captures perfectly from every unconfined target, so the
/// hazard is a property of the kernel/target pairing, not a capability this
/// host lacks. Folding it into the tier would repeat `c1e1192` exactly.
#[test]
fn the_uretprobe_hazard_row_is_not_a_capability_tier_input() {
    let source = read("src/doctor.rs");
    let tier = source
        .split_once("fn capability_tier(")
        .expect("doctor.rs must define capability_tier")
        .1;
    let tier = tier.split_once("\nfn ").map_or(tier, |(body, _)| body);
    assert!(
        !tier.contains("uretprobe"),
        "capability_tier must not read the uretprobe row: an affected kernel is fully capable \
         against an unconfined target"
    );
    assert!(
        source.contains("\"uretprobe vs seccomp\""),
        "doctor must still report the row"
    );
}

/// Host eligibility is independent of the selected static backend and version.
#[test]
fn the_multi_host_row_gates_capability_tier_and_exit() {
    use p11scope::doctor::{Check, Status, render, verdict};
    let mut checks = [
        "BPF map create",
        "uprobe attach (self)",
        "host program preflight",
        "target readability",
        "lifecycle preflight",
        "scope preflight",
        "uprobe-multi attach (own libc)",
    ]
    .map(|name| Check {
        name: name.into(),
        status: Status::Ok("proven".into()),
    })
    .to_vec();
    checks.push(Check {
        name: "kernel release".into(),
        status: Status::Ok("5.14 with a working Multi backport".into()),
    });
    assert_eq!(verdict(&checks), 0);
    assert!(render(&checks).contains("capability tier: T4 current full"));
    for cause in ["unavailable", "permission or policy denied", "unproven"] {
        checks[6].status = Status::Fail(format!("uprobe-multi-required: {cause}"));
        assert_eq!(verdict(&checks), 1);
        let text = render(&checks);
        assert!(text.contains("capability tier: T0 offline"));
        assert!(text.contains("capture unavailable"));
    }
}

fn run_native_python_suite(script: &str, class: &str) {
    let _native_suite_guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let output = run_group("python3", &["-I", script, class]);
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "native suite {script}::{class}: {report}"
    );
    let count = report
        .lines()
        .find_map(|line| {
            line.strip_prefix("Ran ")?
                .split_whitespace()
                .next()?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    assert!(
        count > 0 && !report.contains("skipped="),
        "native suite {script}::{class} must run nonempty without skips: {report}"
    );
}

#[test]
fn prepared_release_drivers_bind_admission_and_finalization() {
    run_native_python_suite(
        "tests/python/test_prepared_release_drivers.py",
        "PreparedReleaseDriverTests",
    );
}

#[test]
fn prepared_four_callers_bind_admission_build_handoff_and_finalization() {
    run_native_python_suite(
        "tests/python/test_prepared_four_callers.py",
        "PreparedFourCallersTests",
    );
}

#[test]
fn product_build_preserves_explicit_build_context() {
    run_native_python_suite("tests/python/test_product_build.py", "ProductBuildTests");
}

#[test]
fn dual_build_callers_preserve_ordinary_and_prepared_contexts() {
    run_native_python_suite(
        "tests/python/test_dual_build_callers.py",
        "DualBuildCallerTests",
    );
}

#[test]
fn ordinary_build_callers_prepare_before_build_and_privilege() {
    run_native_python_suite(
        "tests/python/test_ordinary_build_callers.py",
        "OrdinaryBuildCallerTests",
    );
}

#[test]
fn offline_dependencies_bind_complete_sources_and_final_inputs() {
    run_native_python_suite(
        "tests/python/test_offline_dependencies.py",
        "OfflineDependenciesTests",
    );
}

#[test]
fn capability_driver_binds_prepared_dependencies_after_cleanup() {
    run_native_python_suite(
        "tests/python/test_capability_prepared_dependencies.py",
        "CapabilityPreparedDependenciesTests",
    );
}

#[test]
fn lane02_driver_binds_prepared_dependencies_after_cleanup() {
    run_native_python_suite(
        "tests/python/test_lane02_prepared_dependencies.py",
        "Lane02PreparedDependenciesTests",
    );
}

#[test]
fn export_source_contracts_hold() {
    run_native_python_suite("tests/python/test_export_source.py", "ExportSourceTests");
}

#[test]
fn build_offline_contracts_hold() {
    run_native_python_suite("tests/python/test_build_offline.py", "BuildOfflineTests");
}

/// Refactor-queue Task 4: the oracle extraction (Task 1) and renames (Task 3)
/// reshaped `scripts/`; these meta-tests pin the new shape so a later edit
/// cannot silently re-embed a giant oracle or break a sibling script.
///
/// Measured 2026-09-18 on `fix/refactor-queue` @ 37b26bb: 42 `<<'PY'`
/// heredocs across 11 shell files, largest 450 body lines
/// (`scripts/verify-provider-matrix.sh` self-test oracle), next 347
/// (`scripts/verify-discover-containers.sh`). Both are pre-existing oracles in
/// files outside Task 1's extraction list — the cap pins them, it does not
/// bless new ones. Cap = 450 + 20%, rounded: 540. The one retained
/// non-execution heredoc is the `target.py` fixture writer in
/// `scripts/verify-inspect-doctor.sh` (14 lines); `verify-receipt-lane16.sh`
/// is fully extracted (zero heredocs).
const SCRIPTS_TREE_HEREDOC_CAP: usize = 540;

/// Recursively collect `*.{extension}` files under `dir`. `fixtures/` and
/// `__pycache__/` subtrees are skipped so the walk stays aligned with the
/// admitted tree ([`script_dirs`] excludes `fixtures/`); callers iterate
/// [`script_dirs`] and dedupe, so overlaps between the roots are harmless
/// and a file nested under a future subdirectory is covered, never missed.
fn collect_scripts_files(
    dir: &std::path::Path,
    extension: &str,
    out: &mut Vec<std::path::PathBuf>,
) {
    for entry in fs::read_dir(dir).expect("walk scripts") {
        let path = entry.expect("script entry").path();
        if path.is_dir() {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if name == "fixtures" || name == "__pycache__" {
                continue;
            }
            collect_scripts_files(&path, extension, out);
        } else if path.extension().is_some_and(|found| found == extension) {
            out.push(path);
        }
    }
}

/// Stage every admitted `scripts/**/*.py` under `stage` for compilation. The
/// walk reuses [`script_dirs`], which fails on any new scripts subdirectory,
/// and recurses below each admitted directory, so coverage cannot silently
/// drift. `py_compile` writes `__pycache__` next to its inputs
/// (`PYTHONPYCACHEPREFIX` does not redirect it — verified), so the check
/// compiles copies, never the tree; the directory is folded into the copy
/// name so a failure still names its source
/// (`matrix__knative-server.py`).
fn stage_scripts_python(stage: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for dir in script_dirs() {
        collect_scripts_files(std::path::Path::new(&dir), "py", &mut found);
    }
    found.sort();
    found.dedup();
    let mut staged = Vec::new();
    for path in &found {
        let relative = path
            .strip_prefix("scripts")
            .expect("script under scripts/")
            .to_str()
            .expect("utf-8 script path")
            .replace('/', "__");
        let copy = stage.join(relative);
        fs::copy(path, &copy).expect("stage python file");
        staged.push(copy);
    }
    staged.sort();
    staged
}

fn assert_python_files_compile(files: &[std::path::PathBuf]) -> Result<(), String> {
    if files.is_empty() {
        return Err("no scripts/**/*.py found; the tree-shape walk is broken".into());
    }
    let output = Command::new("python3")
        .arg("-I")
        .arg("-m")
        .arg("py_compile")
        .args(files)
        .output()
        .map_err(|error| format!("running py_compile: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "py_compile failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

/// Body lengths of every `<<'PY'` heredoc in `source`: (1-based opener line,
/// body line count). The terminator is the next line whose trimmed text is
/// exactly `PY`; an unterminated opener is reported, never skipped — a
/// scanner that skipped it would let a truncated oracle pass.
fn py_heredoc_bodies(source: &str) -> Result<Vec<(usize, usize)>, String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut bodies = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        if lines[index].contains("<<'PY'") {
            let opener = index + 1;
            let mut end = index + 1;
            while end < lines.len() && lines[end].trim() != "PY" {
                end += 1;
            }
            if end >= lines.len() {
                return Err(format!(
                    "unterminated <<'PY' heredoc opened at line {opener}"
                ));
            }
            bodies.push((opener, end - index - 1));
            index = end + 1;
        } else {
            index += 1;
        }
    }
    Ok(bodies)
}

fn assert_heredocs_capped(path: &std::path::Path, cap: usize) -> Result<(), String> {
    let source =
        fs::read_to_string(path).map_err(|error| format!("reading {}: {error}", path.display()))?;
    let bodies =
        py_heredoc_bodies(&source).map_err(|error| format!("{}: {error}", path.display()))?;
    let violations: Vec<String> = bodies
        .iter()
        .filter(|(_, length)| *length > cap)
        .map(|(opener, length)| format!("line {opener}: {length} lines (cap {cap})"))
        .collect();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} has over-cap heredocs:\n{}",
            path.display(),
            violations.join("\n")
        ))
    }
}

#[test]
fn scripts_tree_shape_python_files_compile() {
    // Failing-first: a syntactically broken fixture must fail the check.
    let fixture = tempfile::tempdir().expect("create py_compile fixture");
    let broken = fixture.path().join("broken.py");
    fs::write(&broken, "def broken(:\n").expect("write broken fixture");
    let failure = assert_python_files_compile(std::slice::from_ref(&broken))
        .expect_err("a syntactically broken .py must fail py_compile");
    assert!(
        failure.contains("broken.py"),
        "the failure names its file: {failure}"
    );

    // Recursion proof: a nested file must be collected, never missed.
    let nested_dir = fixture.path().join("sub");
    fs::create_dir(&nested_dir).expect("create nested fixture dir");
    let nested = nested_dir.join("nested.py");
    fs::write(&nested, "VALUE = 1\n").expect("write nested fixture");
    let mut collected = Vec::new();
    collect_scripts_files(fixture.path(), "py", &mut collected);
    assert!(
        collected.contains(&nested),
        "the walk recurses into subdirectories"
    );

    // The real tree: every admitted scripts/**/*.py compiles.
    let stage = tempfile::tempdir().expect("stage scripts python");
    let files = stage_scripts_python(stage.path());
    assert_python_files_compile(&files).unwrap();
}

#[test]
fn scripts_tree_shape_heredocs_capped() {
    // Failing-first: an over-cap heredoc fixture must fail the check.
    let fixture = tempfile::tempdir().expect("create heredoc fixture");
    let over = fixture.path().join("over.sh");
    let mut body = String::from("python3 -I - <<'PY'\n");
    for line in 0..=SCRIPTS_TREE_HEREDOC_CAP {
        body.push_str(&format!("print({line})\n"));
    }
    body.push_str("PY\n");
    fs::write(&over, body).expect("write over-cap fixture");
    let failure = assert_heredocs_capped(&over, SCRIPTS_TREE_HEREDOC_CAP)
        .expect_err("an over-cap heredoc must fail the cap check");
    assert!(
        failure.contains(&(SCRIPTS_TREE_HEREDOC_CAP + 1).to_string()),
        "the failure names the body length: {failure}"
    );

    // An unterminated opener must fail loudly, not scan as clean.
    let truncated = fixture.path().join("truncated.sh");
    fs::write(&truncated, "python3 -I - <<'PY'\nprint(1)\n").expect("write truncated fixture");
    assert_heredocs_capped(&truncated, SCRIPTS_TREE_HEREDOC_CAP)
        .expect_err("an unterminated heredoc must fail the cap check");

    // Boundary: exactly the cap passes.
    let exact = fixture.path().join("exact.sh");
    let mut body = String::from("python3 -I - <<'PY'\n");
    for line in 0..SCRIPTS_TREE_HEREDOC_CAP {
        body.push_str(&format!("print({line})\n"));
    }
    body.push_str("PY\n");
    fs::write(&exact, body).expect("write boundary fixture");
    assert_heredocs_capped(&exact, SCRIPTS_TREE_HEREDOC_CAP).unwrap();

    // Recursion proof: a nested shell file must be collected, never missed.
    let nested_dir = fixture.path().join("sub");
    fs::create_dir(&nested_dir).expect("create nested fixture dir");
    let nested = nested_dir.join("nested.sh");
    fs::write(&nested, "true\n").expect("write nested fixture");
    let mut collected = Vec::new();
    collect_scripts_files(fixture.path(), "sh", &mut collected);
    assert!(
        collected.contains(&nested),
        "the walk recurses into subdirectories"
    );

    // The real tree: no shell heredoc exceeds the cap.
    let mut found = Vec::new();
    for dir in script_dirs() {
        collect_scripts_files(std::path::Path::new(&dir), "sh", &mut found);
    }
    found.sort();
    found.dedup();
    for path in &found {
        assert_heredocs_capped(path, SCRIPTS_TREE_HEREDOC_CAP).unwrap();
    }
}

#[test]
fn aggregate_policy_returns_before_both_events_reserves() {
    // Metrics mode maps to CapturePolicy::AggregateOnly (see the attach
    // policy-matrix tests), so the BPF side must submit zero EVENTS ring
    // events under FLAG_POLICY_AGGREGATE. This pin fails if a reserve is
    // added, if the return-path gate moves below its reserve, or if the
    // fork path stops honoring the policy.
    let ebpf = read("crates/ebpf/src/main.rs");
    assert_eq!(
        ebpf.matches("EVENTS.reserve::<EventRecord>(0)").count(),
        2,
        "a new EVENTS submit site must be gated for aggregate policy too"
    );

    let returned = between(
        &ebpf,
        "pub fn p11_return(ctx: RetProbeContext) -> u32 {",
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn p11_link_fork_allowed",
    );
    assert_eq!(
        returned.matches("EVENTS.reserve::<EventRecord>(0)").count(),
        1,
        "the return path must hold exactly one EVENTS reserve"
    );
    let gate = returned
        .find("if cfg!(feature = \"counter-broad\") || flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("return path must gate aggregate policy");
    let reserve = returned
        .find("EVENTS.reserve::<EventRecord>(0)")
        .expect("return path must hold its EVENTS reserve");
    assert!(
        gate < reserve,
        "aggregate gate must precede the return-path EVENTS reserve"
    );
    // H7 slice D: each return implementation gates aggregate policy
    // before any submit. ordinary_return retires its START row before
    // its early return (no side row exists there); each object_return
    // copy retires through its own checked removal inside the gate,
    // since dispatch guarantees an object call there. The exact-text
    // pins keep failing on any added submit site.
    let ordinary = between(&ebpf, "fn ordinary_return(", "fn object_return_ordinary(");
    let ordinary_retire = ordinary
        .find("if owned_start_remove(&key, true).is_err()")
        .expect("ordinary return must retire before its aggregate gate");
    let ordinary_gate = ordinary
        .find("if cfg!(feature = \"counter-broad\") || flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("ordinary return must gate aggregate policy");
    let ordinary_reserve = ordinary
        .find("EVENTS.reserve::<EventRecord>(0)")
        .expect("ordinary return must hold its EVENTS reserve");
    assert!(
        ordinary_retire < ordinary_gate && ordinary_gate < ordinary_reserve,
        "ordinary aggregate gate must retire, then return before any submit"
    );
    assert!(
        ordinary.contains("if cfg!(feature = \"counter-broad\") || flags & FLAG_POLICY_AGGREGATE != 0 {\n        return 0;\n    }"),
        "ordinary aggregate gate must return before any submit"
    );
    let object_ordinary = between(
        &ebpf,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    );
    let object_ordinary_gate = object_ordinary
        .find("if flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("ordinary object return must gate aggregate policy");
    let object_ordinary_reserve = object_ordinary
        .find("EVENTS.reserve::<ObjectEventRecord>(0)")
        .expect("ordinary object return must hold its EVENTS reserve");
    assert!(
        object_ordinary_gate < object_ordinary_reserve,
        "ordinary object aggregate gate must return before any submit"
    );
    assert!(
        object_ordinary.contains("if flags & FLAG_POLICY_AGGREGATE != 0 {\n        if owned_start_remove(&key, true).is_err() {\n            unsafe { p11_object_fault() };\n            bump_evidence(EVIDENCE_UNMATCHED_RETURNS);\n        }\n        return 0;\n    }"),
        "ordinary object aggregate gate must retire, then return before any submit"
    );
    let object = between(
        &ebpf,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    let object_gate = object
        .find("if flags & FLAG_POLICY_AGGREGATE != 0")
        .expect("object return must gate aggregate policy");
    let object_reserve = object
        .find("EVENTS.reserve::<Record>(0)")
        .expect("object return must hold its EVENTS reserve");
    assert!(
        object_gate < object_reserve,
        "object aggregate gate must return before any submit"
    );
    assert!(
        object.contains("if flags & FLAG_POLICY_AGGREGATE != 0 {\n            if start_remove_for::<JOURNAL>(&key, true, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST)\n                .is_err()\n            {\n                unsafe { p11_object_fault() };\n                bump_evidence(EVIDENCE_UNMATCHED_RETURNS);\n            }\n            if Record::LENGTH {\n                length_return_abandon(&key);\n            }\n            return 0;\n        }"),
        "object aggregate gate must retire, then return before any submit"
    );
    // The journal ordinary_return aggregate gate deletes the stash
    // row too (journal sessions never run aggregate today; the
    // branch stays consistent for the day one does).
    let journal = read("crates/ebpf/src/journal_roots.rs");
    let journal_ordinary = between(
        &journal,
        "pub(crate) fn ordinary_return<Record: ReturnPayload>(",
        "let mut image = ImageIdentity::default();",
    );
    assert!(
        journal_ordinary.contains(
            "if Record::LENGTH {\n                length_return_abandon(&key);\n            }\n            return 0;"
        ),
        "journal aggregate gate must delete the stash row before returning"
    );

    let allowed = between(
        &ebpf,
        "pub extern \"C\" fn p11_link_fork_allowed() -> u32 {",
        "pub unsafe extern \"C\" fn p11_link_emit_fork",
    );
    assert!(
        allowed.contains("scope.flags & FLAG_POLICY_AGGREGATE == 0"),
        "fork capture must stay disabled under aggregate policy"
    );

    let native = read("crates/ebpf/native/image_identity_fork.c");
    assert_eq!(
        native.matches("p11_link_emit_fork(").count(),
        2,
        "one fork-emit declaration plus one call site, no more"
    );
    let check = native
        .find("if (!p11_link_fork_allowed())")
        .expect("native fork path must consult the allow gate");
    let emit = native
        .find("p11_link_emit_fork(child_tgid, clone_flags, &parent_identity, &child_identity)")
        .expect("native fork path must hold the fork emit call");
    assert!(
        check < emit,
        "native fork path must check the allow gate before emitting"
    );
}

// ---- License meta-test (relicense Task 4) ----
//
// In-scope: every tracked *.rs/*.py/*.sh/*.md (Task 2) plus every tracked
// non-fixture *.c/*.h (Task 4 folded scope). Each in-scope file must carry
// its exact SPDX header line:
//
// - Rust: `//! SPDX-License-Identifier: GPL-3.0-or-later` first line, except
//   `crates/ebpf/src/main.rs` which carries `GPL-2.0-only` and
//   `crates/ebpf-common/src/` which carries `GPL-2.0-or-later` (it is compiled
//   into both the GPL-2.0-only BPF object and the GPL-3.0-or-later observer).
// - Python/Shell: `# SPDX-License-Identifier: GPL-3.0-or-later` after the
//   shebang, else first line.
// - Markdown: `<!-- SPDX-License-Identifier: GPL-3.0-or-later -->` first line.
// - C/C header: `/* SPDX-License-Identifier: ... */` first line,
//   `GPL-2.0-only` under `crates/ebpf/native/` (matches the crates/ebpf
//   manifest), the native task-storage dump, and the identity-core canary;
//   `GPL-3.0-or-later` elsewhere.
//
// Documented exemptions (each pinned below so it cannot silently rot):
// `include!`d Rust files carry the `//` form with their include site
// pinned (E0753 rejects `//!` across `include!`), and generated
// third-party source trees remain untracked. Internal plans and agent
// guides live outside the public repository and need no source-tree
// license exemptions. The test-input C fixtures used to be exempt while
// headerless; they now carry the app-domain header like any other `.c`
// source (2026-09-27 license decision) and are checked in scope below.

// Rust files joined through `include!` cannot carry the `//!`
// inner-doc header: rustc E0753 rejects it across the macro
// boundary (the comment cannot annotate the enclosing module).
// Each listed file must carry the `//` form on line 1 instead,
// and each entry pins its exact `include!` site, checked below,
// so the exemption cannot silently rot or spread.
const LICENSE_RUST_INCLUDE_FILES: &[(&str, &str, &str)] = &[
    // (exempt file, include-site file, exact `include!` snippet).
    (
        "src/inventory/joint_cells_tests.rs",
        "src/inventory/mod.rs",
        "include!(\"joint_cells_tests.rs\")",
    ),
];

// Pre-relicense markers. Spelled via concat! so this very file (which the
// scan below reads) never contains them contiguously.
const LICENSE_REMOVED_TEXTS: &[&str] = &[concat!("LICENSE-", "MIT"), concat!("LICENSE-", "APACHE")];
const LICENSE_LEGACY_MARKERS: &[&str] = &[
    concat!("LICENSE-", "MIT"),
    concat!("LICENSE-", "APACHE"),
    concat!("MIT OR ", "Apache"),
];

const LICENSE_MANIFESTS: &[(&str, &str)] = &[
    ("Cargo.toml", "GPL-3.0-or-later"),
    ("crates/bpf-multi/Cargo.toml", "GPL-3.0-or-later"),
    ("crates/discover/Cargo.toml", "GPL-3.0-or-later"),
    ("crates/ebpf-common/Cargo.toml", "GPL-2.0-or-later"),
    ("crates/ebpf/Cargo.toml", "GPL-2.0-only"),
    ("crates/manifest/Cargo.toml", "GPL-3.0-or-later"),
];

fn license_expected_header(path: &str) -> Option<&'static str> {
    if path.ends_with(".c") || path.ends_with(".h") {
        if path.starts_with("crates/ebpf/native/")
            || path == "scripts/native/dump-task-storage.bpf.c"
            || path == "scripts/native/image-identity-core-canary.c"
        {
            return Some("/* SPDX-License-Identifier: GPL-2.0-only */");
        }
        return Some("/* SPDX-License-Identifier: GPL-3.0-or-later */");
    }
    if path.ends_with(".rs") {
        if LICENSE_RUST_INCLUDE_FILES
            .iter()
            .any(|(file, _, _)| *file == path)
        {
            return Some("// SPDX-License-Identifier: GPL-3.0-or-later");
        }
        if path.starts_with("crates/ebpf/src/") {
            return Some("//! SPDX-License-Identifier: GPL-2.0-only");
        }
        if path.starts_with("crates/ebpf-common/src/") {
            return Some("//! SPDX-License-Identifier: GPL-2.0-or-later");
        }
        return Some("//! SPDX-License-Identifier: GPL-3.0-or-later");
    }
    if path.ends_with(".py") || path.ends_with(".sh") {
        return Some("# SPDX-License-Identifier: GPL-3.0-or-later");
    }
    if path.ends_with(".md") {
        return Some("<!-- SPDX-License-Identifier: GPL-3.0-or-later -->");
    }
    None
}

// The header violation for one file, or None when it carries its expected
// header (or is out of scope / exempt). Bytes-based: placement is decided
// on the first line (second after a shebang), tolerating the repo's two
// BOM-prefixed .md files and stray carriage returns, exactly as the
// Task 2 insertion script left them.
fn license_header_error(path: &str, content: &[u8]) -> Option<String> {
    let expected = license_expected_header(path)?;
    let mut lines = content.split(|byte| *byte == b'\n');
    let mut first = lines.next().unwrap_or(b"");
    if first.starts_with(b"\xef\xbb\xbf") {
        first = &first[3..];
    }
    let mut line_no = 1;
    if (path.ends_with(".py") || path.ends_with(".sh")) && first.starts_with(b"#!") {
        first = lines.next().unwrap_or(b"");
        line_no = 2;
    }
    if first.last() == Some(&b'\r') {
        first = &first[..first.len() - 1];
    }
    if first == expected.as_bytes() {
        return None;
    }
    Some(format!("line {line_no} must be exactly `{expected}`"))
}

// Applies `license_header_error` to every `path` under `root`, skipping
// symlinks (pinned separately on the tree; fixtures have none).
fn license_check_files(root: &std::path::Path, paths: &[String]) -> Vec<String> {
    let mut violations = Vec::new();
    for path in paths {
        let full = root.join(path);
        if full
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            continue;
        }
        match fs::read(&full) {
            Ok(content) => {
                if let Some(reason) = license_header_error(path, &content) {
                    violations.push(format!("{path}: {reason}"));
                }
            }
            Err(error) => violations.push(format!("{path}: unreadable: {error}")),
        }
    }
    violations
}

fn license_tracked_files() -> Vec<String> {
    let output = Command::new("git")
        .args(["ls-files", "-z"])
        .output()
        .expect("git ls-files must run from the package root");
    assert!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| String::from_utf8(chunk.to_vec()).expect("tracked paths must be UTF-8"))
        .collect()
}

/// Exact reviewed upstream filenames and license expressions in dependency
/// tooling, original-source provenance and its negative/positive fixtures.
/// Each exception binds both path and trimmed line hash; project license
/// declarations and arbitrary comments retain the strict relicense gate.
const LICENSE_PROVENANCE_LINES: &[(&str, &str)] = &[
    (
        "third-party/licenses/sources.json",
        "6643927c9df1bef7e37248a21efacb2bbea9ec476bf566385d266400da6b7f4a",
    ),
    (
        "third-party/licenses/sources.json",
        "f0615a70ccddb8eab2eeb03ca434e01860cc7f00a58e5a990853bf7dfd09603d",
    ),
    (
        "third-party/licenses/sources.json",
        "5549f664c0083f32a4562eb23b4425c58390a8047f9df8f055fc5fc29d8a56c1",
    ),
    (
        "third-party/licenses/sources.json",
        "52ed463f126cececb0381a634a866fa91b60d8ad1dd55c6b88dfce9eeddc76fc",
    ),
    (
        "third-party/licenses/sources.json",
        "47f8029f7632cf7b5b1c9fa862943d39dfbe586dffc0eb26012543e7be2f8b4c",
    ),
    (
        "third-party/licenses/sources.json",
        "ed3a09c0c05d47e3ff039cbc2ae8d2f2d3dff3b45d2c72ce8ccced335f560d02",
    ),
    (
        "third-party/licenses/sources.json",
        "b11f723fdf76510492fbebaee9a7fd68b73b78472419698a6e713588a8f9f216",
    ),
    (
        "third-party/licenses/sources.json",
        "a76bbf46011b98c8c786a13211f279a32db63981c059c9b6b4749ba0dd61e743",
    ),
    (
        "scripts/release-notices.py",
        "2b4a85765e6184bdeb7f929bbeb5ef226fbf499bf8f3f78fc1684ba19f1a30b7",
    ),
    (
        "tests/python/test_release_notices.py",
        "dde9af2701f62bfb0add0ffd1719b6ad4885eb2e3da69807ed38442fa687421f",
    ),
    (
        "tests/python/test_release_notices.py",
        "c2c299cf5a89c77220c4c06f1637a5fd709998add0052c75e35e48dff9cf9cb6",
    ),
    (
        "tests/python/test_release_notices.py",
        "f47e5297de8214f62352c3cba799f273ae1e9715abf088b868c865f1f2eb52f8",
    ),
    (
        "scripts/offline-dependencies.py",
        "f30fee0bf6b494d477f15672bcade1c817f83d7c203b91bc2a86b4ed0ce87476",
    ),
    (
        "scripts/offline-dependencies.py",
        "99bcb536a9d5ab98abe5d059b3635ffd4a779e7bff77c26657b48b2d9689c20c",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "e799b98f78039b23f8de996d2825bacca796071a6029596c71b4c4f061d62145",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "f8631cec6e9ee694665faea2c9a79039d1f01efafc1408bc79c47189485414bb",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "26582f2c5e3fc9e667744ab6f5de8fad086e46fefde91e7d507dbd2b6d6ec168",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "b34c40bdbcc7b946b272be45cad182655c271e6c3dbed080242c35bd941123d2",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "8fb78cd63cd752215f0a5edf3a3a8cb46b09432301e17183aae22e254eb9bbaf",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d09efcaccf9bb61e9725c22a99e31f562c87e66cce4d3b7683a1c197a82cf705",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d816903bcd5f58add26676417614c064ba09f82ab44efc993b53fbf25a802ba2",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d1e8c556908966d787400bdedf8de0e974b742be0b0fc0f65f2af07fca73801c",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "ef028fd1fb095b6d9380d0d409a952228886e4cf29d40bf7b852c4cb7d917912",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "14d7dc1947ccf1250c6bc5d11f0df09ed3a1ee43f59444bc76e2a4364048dedd",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "d31bca7c7d65526fa98f95bedbaf371a1b0e1fe49611c1730ba218dada2f76eb",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "c5dfe15f3b79d887884126f2a1a6366a46c5b017793fb50643bbfecf9e0c3c1f",
    ),
    // Tiny upstream source fixture and its exact tree assertion.
    (
        "tests/python/test_offline_dependencies.py",
        "dadb209b8189d054bf657e24679e167387a8fa09a4eaf7af8193f6550441838b",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "fc94905bd22b51afdc6bada2b30be615c0e8032756d1be4e6bc223054ad0fab7",
    ),
    (
        "tests/python/test_offline_dependencies.py",
        "0e5ac5e5afc9473dd51c98b4ac462fb239470e7402e8fbef03c0a47e95a8821d",
    ),
];

fn license_line_digest(line: &str) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(line.trim().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_upstream_provenance_filename(path: &str, text: &str, offset: usize, marker: &str) -> bool {
    let original_filenames = matches!(
        path,
        "scripts/offline-dependencies.py" | "tests/python/test_offline_dependencies.py"
    ) && (marker == LICENSE_LEGACY_MARKERS[0]
        || marker == LICENSE_LEGACY_MARKERS[1]);
    let release_provenance = matches!(
        path,
        "third-party/licenses/sources.json"
            | "scripts/release-notices.py"
            | "tests/python/test_release_notices.py"
    );
    if !original_filenames && !release_provenance {
        return false;
    }
    let line_start = text[..offset].rfind('\n').map_or(0, |index| index + 1);
    let line_end = text[offset..]
        .find('\n')
        .map_or(text.len(), |index| offset + index);
    let digest = license_line_digest(&text[line_start..line_end]);
    LICENSE_PROVENANCE_LINES
        .iter()
        .any(|(allowed_path, allowed)| *allowed_path == path && *allowed == digest)
}

fn license_legal_surface_errors(root: &std::path::Path, tracked: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    let is_tree = root.as_os_str() == ".";
    for (name, marker) in [
        ("LICENSE", "Version 3, 29 June 2007"),
        ("LICENSES/GPL-2.0-only.txt", "Version 2, June 1991"),
        ("LICENSES/GPL-2.0-or-later.txt", "Version 2, June 1991"),
    ] {
        match fs::read_to_string(root.join(name)) {
            Ok(text) if text.contains(marker) => {}
            Ok(_) => errors.push(format!("{name} lacks its canonical version marker")),
            Err(error) => errors.push(format!("{name} unreadable: {error}")),
        }
        if is_tree && !tracked.iter().any(|path| path == name) {
            errors.push(format!("{name} is not tracked"));
        }
    }
    for removed in LICENSE_REMOVED_TEXTS {
        if tracked.iter().any(|path| path == removed) {
            errors.push(format!("{removed} is still tracked"));
        }
        if root.join(removed).exists() {
            errors.push(format!("{removed} still exists on disk"));
        }
    }
    for (manifest, expected) in LICENSE_MANIFESTS {
        match fs::read_to_string(root.join(manifest)) {
            Ok(text) => {
                let licenses: Vec<&str> = text
                    .lines()
                    .filter_map(|line| {
                        let (key, value) = line.split_once('=')?;
                        (key.trim() == "license").then_some(value.trim())
                    })
                    .collect();
                let want = format!("\"{expected}\"");
                if licenses.as_slice() != [want.as_str()] {
                    errors.push(format!(
                        "{manifest} must declare exactly `license = \"{expected}\"`"
                    ));
                }
            }
            Err(error) => errors.push(format!("{manifest} unreadable: {error}")),
        }
    }
    for path in tracked {
        let full = root.join(path);
        if full
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            continue;
        }
        match fs::read(&full) {
            Ok(content) => {
                let text = String::from_utf8_lossy(&content);
                if LICENSE_LEGACY_MARKERS.iter().any(|marker| {
                    text.match_indices(marker).any(|(offset, _)| {
                        !is_upstream_provenance_filename(path, &text, offset, marker)
                    })
                }) {
                    errors.push(format!("{path} names a pre-relicense text"));
                }
            }
            Err(error) => errors.push(format!("{path} unreadable: {error}")),
        }
    }
    errors
}

#[test]
fn license_headers_cover_every_tracked_source_file() {
    let tracked = license_tracked_files();
    let violations = license_check_files(std::path::Path::new("."), &tracked);
    assert!(
        violations.is_empty(),
        "files missing their exact SPDX header:\n{}",
        violations.join("\n")
    );

    // No in-scope source file may evade its header through a symlink.
    let symlinks: Vec<&str> = tracked
        .iter()
        .filter(|path| {
            [".rs", ".py", ".sh", ".md", ".c", ".h"]
                .iter()
                .any(|ext| path.ends_with(ext))
                && std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
        })
        .map(String::as_str)
        .collect();
    assert!(
        symlinks.is_empty(),
        "in-scope source symlinks: {symlinks:?}"
    );

    // Every exempt `include!`d Rust file is still tracked (a stale
    // entry fails), still `//`-headed (a real module file moves back
    // in scope), and still really included from its named site (a
    // moved include drops the exemption).
    for (file, site, snippet) in LICENSE_RUST_INCLUDE_FILES {
        assert!(
            tracked.iter().any(|path| path == file),
            "exempt include file {file} is no longer tracked; drop its exemption"
        );
        let first = read(file).lines().next().unwrap_or("").to_string();
        assert_eq!(
            first, "// SPDX-License-Identifier: GPL-3.0-or-later",
            "exempt include file {file} must carry the `//` header on line 1"
        );
        assert!(
            read(site).contains(snippet),
            "exempt include file {file} is no longer included from {site}; drop its exemption"
        );
    }

    // Generated/internal directories stay empty of tracked files.
    for empty in ["preserved/", "third-party/src/"] {
        assert!(
            tracked.iter().all(|path| !path.starts_with(empty)),
            "{empty} gained tracked files; extend the in-scope definition"
        );
    }
}

#[test]
fn license_legal_surface_matches_policy() {
    let tracked = license_tracked_files();
    let errors = license_legal_surface_errors(std::path::Path::new("."), &tracked);
    assert!(
        errors.is_empty(),
        "legal-surface violations:\n{}",
        errors.join("\n")
    );
}

fn license_write_fixture(root: &std::path::Path, path: &str, content: &[u8]) {
    let full = root.join(path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create fixture parent");
    }
    fs::write(&full, content).expect("write fixture");
}

#[test]
fn license_header_checker_rejects_bad_fixtures() {
    let good_root = tempfile::TempDir::new().expect("tempdir");
    let good: &[(&str, &[u8])] = &[
        (
            "good.rs",
            b"//! SPDX-License-Identifier: GPL-3.0-or-later\nfn f() {}\n",
        ),
        (
            "crates/ebpf/src/main.rs",
            b"//! SPDX-License-Identifier: GPL-2.0-only\n#![no_std]\n",
        ),
        (
            "shebang.py",
            b"#!/usr/bin/env python3\n# SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        ("plain.py", b"# SPDX-License-Identifier: GPL-3.0-or-later\n"),
        (
            "script.sh",
            b"#!/bin/sh\n# SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        (
            "doc.md",
            b"<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\n",
        ),
        (
            "bom.md",
            b"\xef\xbb\xbf<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\n",
        ),
        (
            "crlf.md",
            b"<!-- SPDX-License-Identifier: GPL-3.0-or-later -->\r\n",
        ),
        (
            "crates/ebpf/native/fake.c",
            b"/* SPDX-License-Identifier: GPL-2.0-only */\n",
        ),
        (
            "scripts/native/fake.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\n",
        ),
        (
            "scripts/native/dump-task-storage.bpf.c",
            b"/* SPDX-License-Identifier: GPL-2.0-only */\n",
        ),
        ("notes.txt", b"no header needed out of scope\n"),
        // Test-input C fixtures are in scope since the 2026-09-27
        // license decision: they carry the app-domain header like any
        // other `.c` source (only out-of-scope paths go headerless).
        (
            "tests/fixtures/bpf-map-defs/mixed.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\nint probe(void *ctx) { return 0; }\n",
        ),
    ];
    let good_paths: Vec<String> = good
        .iter()
        .map(|(path, content)| {
            license_write_fixture(good_root.path(), path, content);
            path.to_string()
        })
        .collect();
    let accepted = license_check_files(good_root.path(), &good_paths);
    assert!(
        accepted.is_empty(),
        "good fixtures must be accepted:\n{}",
        accepted.join("\n")
    );

    let bad_root = tempfile::TempDir::new().expect("tempdir");
    let bad: &[(&str, &[u8])] = &[
        ("missing.rs", b"fn f() {}\n"),
        (
            "wrong-id.rs",
            b"//! SPDX-License-Identifier: GPL-2.0-only\n",
        ),
        (
            "crates/ebpf/src/main.rs",
            b"//! SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        (
            "late.py",
            b"#!/usr/bin/env python3\n# comment\n# SPDX-License-Identifier: GPL-3.0-or-later\n",
        ),
        ("no-header.py", b"#!/usr/bin/env python3\nprint(1)\n"),
        ("plain.sh", b"echo hi\n"),
        ("bad.md", b"# Title without a header\n"),
        (
            "crates/ebpf/native/fake.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\n",
        ),
        (
            "scripts/native/dump-task-storage.bpf.c",
            b"/* SPDX-License-Identifier: GPL-3.0-or-later */\n",
        ),
        (
            "spike/fake.c",
            b"/* SPDX-License-Identifier: GPL-2.0-only */\n",
        ),
        ("scripts/native/fake.c", b"#define X 1\n"),
        // A headerless test-input C fixture is rejected: the old
        // headerless exemption is gone (see the headed good entry).
        (
            "tests/fixtures/bpf-map-defs/mixed.c",
            b"int probe(void *ctx) { return 0; }\n",
        ),
    ];
    let bad_paths: Vec<String> = bad
        .iter()
        .map(|(path, content)| {
            license_write_fixture(bad_root.path(), path, content);
            path.to_string()
        })
        .collect();
    let reported = license_check_files(bad_root.path(), &bad_paths);
    assert_eq!(
        reported.len(),
        bad.len(),
        "every bad fixture must be reported exactly once: {reported:?}"
    );
    for (path, _) in bad {
        assert!(
            reported.iter().any(|line| line.starts_with(path)),
            "bad fixture {path} was not reported: {reported:?}"
        );
    }
}

#[test]
fn license_rust_include_exemption_is_exact_path() {
    // The `//`-header allowance for `include!`d Rust files covers
    // only the pinned exact paths: an unrelated Rust file with the
    // `//` form still fails, while the pinned include target
    // accepts it (rustc E0753 rejects `//!` across `include!`).
    let unlisted = license_header_error(
        "src/not_an_include_target.rs",
        b"// SPDX-License-Identifier: GPL-3.0-or-later\nfn f() {}\n",
    );
    assert!(
        unlisted.is_some(),
        "an unlisted Rust file must still require the `//!` header"
    );
    let pinned = license_header_error(
        "src/inventory/joint_cells_tests.rs",
        b"// SPDX-License-Identifier: GPL-3.0-or-later\nfn f() {}\n",
    );
    assert!(
        pinned.is_none(),
        "the pinned include target must accept the `//` header"
    );
}

#[test]
fn license_legal_surface_checker_rejects_bad_fixtures() {
    // A stub tree missing LICENSE, carrying a wrong manifest license, an
    // on-disk removed text, and a file naming a pre-relicense text.
    let root = tempfile::TempDir::new().expect("tempdir");
    license_write_fixture(
        root.path(),
        "LICENSES/GPL-2.0-only.txt",
        b"Version 2, June 1991\n",
    );
    license_write_fixture(root.path(), "Cargo.toml", b"[package]\nlicense = \"MIT\"\n");
    for (manifest, _) in LICENSE_MANIFESTS.iter().skip(1) {
        license_write_fixture(root.path(), manifest, b"[package]\n");
    }
    let removed = LICENSE_REMOVED_TEXTS[0].to_string();
    license_write_fixture(root.path(), &removed, b"old text\n");
    let marker = LICENSE_LEGACY_MARKERS[2].to_string();
    license_write_fixture(root.path(), "notes.md", marker.as_bytes());
    let tracked = vec![
        "LICENSES/GPL-2.0-only.txt".to_string(),
        "Cargo.toml".to_string(),
        removed.clone(),
        "notes.md".to_string(),
    ];
    let errors = license_legal_surface_errors(root.path(), &tracked);
    for want in [
        "LICENSE unreadable",
        "Cargo.toml must declare exactly",
        &format!("{removed} is still tracked"),
        &format!("{removed} still exists on disk"),
        "notes.md names a pre-relicense text",
        "crates/discover/Cargo.toml must declare exactly",
    ] {
        assert!(
            errors.iter().any(|line| line.contains(want)),
            "missing error {want:?}: {errors:?}"
        );
    }
}

#[test]
fn license_provenance_allowlist_names_only_existing_lines() {
    for (path, digest) in LICENSE_PROVENANCE_LINES {
        let text = fs::read_to_string(path).expect("allowlisted provenance file");
        assert!(
            text.lines()
                .any(|line| license_line_digest(line) == *digest),
            "{path}: allowlisted line {digest} no longer exists; remove it"
        );
    }
}

#[test]
fn license_legal_surface_accepts_only_quoted_upstream_provenance_names() {
    let root = tempfile::TempDir::new().expect("tempdir");
    license_write_fixture(root.path(), "LICENSE", b"Version 3, 29 June 2007\n");
    license_write_fixture(
        root.path(),
        "LICENSES/GPL-2.0-only.txt",
        b"Version 2, June 1991\n",
    );
    license_write_fixture(
        root.path(),
        "LICENSES/GPL-2.0-or-later.txt",
        b"Version 2, June 1991\n",
    );
    for (manifest, license) in LICENSE_MANIFESTS {
        license_write_fixture(
            root.path(),
            manifest,
            format!("[package]\nlicense = \"{license}\"\n").as_bytes(),
        );
    }
    let tool = "scripts/offline-dependencies.py";
    let test = "tests/python/test_offline_dependencies.py";
    let other = "scripts/other.py";
    let tracked = vec![tool.to_string(), test.to_string(), other.to_string()];
    let apache = LICENSE_LEGACY_MARKERS[1];
    let mit = LICENSE_LEGACY_MARKERS[0];
    license_write_fixture(
        root.path(),
        tool,
        format!("SHARED_LICENSES = (\"{apache}\", \"{mit}\")\n").as_bytes(),
    );
    license_write_fixture(
        root.path(),
        test,
        format!(
            "(self.shared / \"{apache}\").write_text(\"fixture Apache license\\n\", encoding=\"utf-8\")\n\
             (self.shared / \"{mit}\").write_text(\"fixture MIT license\\n\", encoding=\"utf-8\")\n"
        )
        .as_bytes(),
    );
    license_write_fixture(root.path(), other, b"# no legacy text\n");
    assert!(
        license_legal_surface_errors(root.path(), &tracked).is_empty(),
        "quoted upstream provenance filenames must be accepted in the two exact tools"
    );

    for (path, content) in [
        (tool, format!("# this project uses {mit}\n")),
        (tool, format!("PROJECT_LICENSE = \"{mit}\"\n")),
        (tool, format!("PROJECT_LICENSE = (\"{mit}\")\n")),
        (tool, format!("SHARED_LICENSES = (\"{mit}\",)\n")),
        (test, format!("license = \"{apache}\"\n")),
        (
            test,
            format!("# this project uses {}\n", LICENSE_LEGACY_MARKERS[2]),
        ),
        (other, format!("UPSTREAM = \"{apache}\"\n")),
    ] {
        license_write_fixture(root.path(), path, content.as_bytes());
        assert!(
            license_legal_surface_errors(root.path(), &tracked)
                .iter()
                .any(|error| error == &format!("{path} names a pre-relicense text")),
            "{path} must not gain a general legacy-license exemption"
        );
        license_write_fixture(root.path(), path, b"# no legacy text\n");
    }
}

// Upstream CycloneDX schemas (controller ruling 2026-11-09 09:45):
// byte-identical Apache-2.0 files that the project fixtures glob would
// otherwise attribute to us, so an `override` annotation reattributes
// exactly these paths to upstream. Their own `$comment` fields name the
// license but no holder; the upstream LICENSE appendix names
// "Copyright OWASP Foundation", and the ruling's holder text covers it.
const LICENSE_CYCLONEDX_SCHEMAS: &[&str] = &[
    "tests/fixtures/cbom/bom-1.6.schema.json",
    "tests/fixtures/cbom/jsf-0.82.schema.json",
    "tests/fixtures/cbom/spdx.schema.json",
];
const LICENSE_CYCLONEDX_COPYRIGHT: &str = "OWASP Foundation and the CycloneDX contributors";

struct LicenseReuseAnnotation {
    paths: Vec<String>,
    precedence: String,
    copyright: String,
    license: String,
}

// Minimal REUSE.toml reader: splits `[[annotations]]` blocks and pulls the
// path list plus the precedence/license/copyright fields. The file is
// machine-regular; anything unexpected fails the contract loudly.
fn license_reuse_annotations(text: &str) -> Vec<LicenseReuseAnnotation> {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    for line in text.lines() {
        if line.trim() == "[[annotations]]" {
            blocks.push(Vec::new());
        } else if let Some(block) = blocks.last_mut() {
            block.push(line);
        }
    }
    blocks
        .iter()
        .map(|block| {
            let mut paths = Vec::new();
            let mut in_paths = false;
            let mut precedence = String::new();
            let mut copyright = String::new();
            let mut license = String::new();
            for line in block {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("path") {
                    // Both TOML shapes occur: multi-line `path = [` lists
                    // (entries on the following lines) and single-line
                    // `path = ["..."]` lists (the committed `.log`
                    // annotation uses it), so entries on this line are
                    // parsed too instead of silently dropping the block.
                    let rest = rest.trim().trim_start_matches('=').trim();
                    assert!(rest.starts_with('['), "unexpected REUSE path line: {line}");
                    let rest = rest.strip_prefix('[').unwrap_or("").trim();
                    in_paths = true;
                    for chunk in rest.split(',') {
                        let chunk = chunk.trim();
                        let (chunk, closed) = match chunk.strip_suffix(']') {
                            Some(chunk) => (chunk.trim(), true),
                            None => (chunk, false),
                        };
                        if let Some(entry) = chunk
                            .strip_prefix('"')
                            .and_then(|entry| entry.strip_suffix('"'))
                            && !entry.is_empty()
                        {
                            paths.push(entry.to_string());
                        }
                        if closed {
                            in_paths = false;
                            break;
                        }
                    }
                    continue;
                }
                if in_paths {
                    if line.starts_with(']') {
                        in_paths = false;
                    } else if let Some(entry) = line.strip_prefix('"') {
                        if let Some(entry) = entry.strip_suffix("\",") {
                            paths.push(entry.to_string());
                        } else if let Some(entry) = entry.strip_suffix('"') {
                            paths.push(entry.to_string());
                        }
                    }
                    continue;
                }
                for (key, slot) in [
                    ("precedence", &mut precedence),
                    ("SPDX-FileCopyrightText", &mut copyright),
                    ("SPDX-License-Identifier", &mut license),
                ] {
                    if let Some(value) = line.strip_prefix(key) {
                        let value = value.trim().trim_start_matches('=').trim();
                        *slot = value.trim_matches('"').to_string();
                    }
                }
            }
            assert!(
                !paths.is_empty(),
                "REUSE annotation block parsed with no paths: {block:?}"
            );
            LicenseReuseAnnotation {
                paths,
                precedence,
                copyright,
                license,
            }
        })
        .collect()
}

#[test]
fn license_reuse_annotations_parse_single_line_paths() {
    // The committed `.log` annotation uses the single-line `path = [...]`
    // TOML shape; the reader must parse its entries instead of silently
    // swallowing the block (precedence/license/copyright included).
    let text = "[[annotations]]\n\
        path = [\"tests/fixtures/**/*.log\"]\n\
        precedence = \"aggregate\"\n\
        SPDX-FileCopyrightText = \"2026 Denis Mingulov <denis@mingulov.com>\"\n\
        SPDX-License-Identifier = \"GPL-3.0-or-later\"\n";
    let annotations = license_reuse_annotations(text);
    assert_eq!(annotations.len(), 1, "one annotation block");
    assert_eq!(
        annotations[0].paths,
        vec!["tests/fixtures/**/*.log".to_string()],
        "single-line paths must be parsed"
    );
    assert_eq!(annotations[0].precedence, "aggregate");
    assert_eq!(
        annotations[0].license, "GPL-3.0-or-later",
        "single-line blocks must keep their license"
    );
}

fn license_reuse_segment_matches(pattern: &str, name: &str) -> bool {
    let mut chunks = pattern.split('*');
    let first = chunks.next().unwrap_or("");
    if !name.starts_with(first) {
        return false;
    }
    let mut rest = &name[first.len()..];
    let mut last = "";
    for chunk in chunks {
        last = chunk;
        if chunk.is_empty() {
            continue;
        }
        match rest.find(chunk) {
            Some(index) => rest = &rest[index + chunk.len()..],
            None => return false,
        }
    }
    last.is_empty() || name.ends_with(last)
}

// REUSE path-pattern matcher for the shapes this file uses: exact paths,
// `*` inside one segment, and `**` for any depth.
fn license_reuse_pattern_matches(pattern: &str, path: &str) -> bool {
    fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
        match pattern.split_first() {
            None => path.is_empty(),
            Some((head, rest)) if *head == "**" => {
                (0..=path.len()).any(|skip| segments_match(rest, &path[skip..]))
            }
            Some((head, rest)) => match path.split_first() {
                None => false,
                Some((first, tail)) => {
                    license_reuse_segment_matches(head, first) && segments_match(rest, tail)
                }
            },
        }
    }
    segments_match(
        &pattern.split('/').collect::<Vec<_>>(),
        &path.split('/').collect::<Vec<_>>(),
    )
}

#[test]
fn license_reuse_attributes_cyclonedx_schemas_to_upstream() {
    let text = fs::read_to_string("REUSE.toml").expect("REUSE.toml must be readable");
    let annotations = license_reuse_annotations(&text);
    assert!(
        !annotations.is_empty(),
        "REUSE.toml must carry [[annotations]] blocks"
    );
    for schema in LICENSE_CYCLONEDX_SCHEMAS {
        // The file must stay byte-identical upstream JSON (an object,
        // with no stamped SPDX line), ...
        let content = fs::read_to_string(schema).expect("schema fixture must be readable");
        assert!(
            content.starts_with('{'),
            "{schema} must start with '{{', not a stamped header"
        );
        assert!(
            !content.contains("SPDX-License-Identifier"),
            "{schema} must not carry a stamped SPDX header"
        );
        // ... and resolve through REUSE.toml to the upstream license.
        let matching: Vec<&LicenseReuseAnnotation> = annotations
            .iter()
            .filter(|annotation| {
                annotation
                    .paths
                    .iter()
                    .any(|pattern| license_reuse_pattern_matches(pattern, schema))
            })
            .collect();
        assert!(
            matching
                .iter()
                .any(|annotation| annotation.precedence == "aggregate"
                    && annotation.license == "GPL-3.0-or-later"),
            "{schema} must still match the project fixtures glob (the conflict the override resolves)"
        );
        let overrides: Vec<&&LicenseReuseAnnotation> = matching
            .iter()
            .filter(|annotation| annotation.precedence == "override")
            .collect();
        assert_eq!(
            overrides.len(),
            1,
            "{schema} must match exactly one override annotation"
        );
        assert_eq!(
            overrides[0].license, "Apache-2.0",
            "{schema} must resolve to Apache-2.0"
        );
        assert_eq!(
            overrides[0].copyright, LICENSE_CYCLONEDX_COPYRIGHT,
            "{schema} must resolve to the upstream holder"
        );
    }
    // REUSE resolves the license id against LICENSES/.
    let apache =
        fs::read_to_string("LICENSES/Apache-2.0.txt").expect("LICENSES/Apache-2.0.txt must exist");
    assert!(
        apache.contains("Version 2.0, January 2004"),
        "LICENSES/Apache-2.0.txt lacks its canonical version marker"
    );
    let tracked = license_tracked_files();
    assert!(
        tracked.iter().any(|path| path == "LICENSES/Apache-2.0.txt"),
        "LICENSES/Apache-2.0.txt must be tracked"
    );
}

const SEMANTIC_CAPTURE_TESTS: &str = "src/semantic_capture/tests.rs";
const SEMANTIC_VALIDATION_TEST_CHILD: &str =
    "src/semantic_capture/tests/custody_chain_tests/semantic_validation.rs";
const OWNER_ADMISSION_TEST_CHILD: &str =
    "src/semantic_capture/tests/custody_chain_tests/owner_admission.rs";
const SUCCESSOR_REPLAY_TEST_CHILD: &str =
    "src/semantic_capture/tests/custody_chain_tests/owner_admission/successor_replay.rs";
const NATIVE_PRODUCER_TEST_CHILD: &str = transport_boundaries::NATIVE_PRODUCER_TEST_CHILD;
const ROOT_PROOF_TEST_CHILD: &str = transport_boundaries::ROOT_PROOF_TEST_CHILD;

fn semantic_capture_private_test_child_references_are_canonical(path: &str, source: &str) -> bool {
    // The newly external root has a common basename. Resolve literal path
    // aliases from each source file instead of banning every `tests.rs`.
    let parent = std::path::Path::new(path)
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    // Inspect both sides of quotes so an unmatched quote in a comment cannot
    // hide a later literal inclusion from this conservative source sentinel.
    for reference in source.split('"') {
        if std::path::Path::new(reference).file_name() != Some(std::ffi::OsStr::new("tests.rs")) {
            continue;
        }
        let mut resolved = std::path::PathBuf::new();
        for component in parent.join(reference).components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => match resolved.components().next_back() {
                    Some(std::path::Component::Normal(_)) => {
                        resolved.pop();
                    }
                    Some(std::path::Component::RootDir) => {}
                    _ => resolved.push(".."),
                },
                _ => resolved.push(component.as_os_str()),
            }
        }
        if resolved == std::path::Path::new(SEMANTIC_CAPTURE_TESTS) {
            return false;
        }
    }
    // Strip only the approved source sites. Concrete filename references
    // elsewhere also catch differently named #[path] aliases and include!.
    let remainder = match path {
        "src/semantic_capture.rs" => {
            let remainder = source.replacen("\n#[cfg(test)]\nmod tests;\n", "", 1);
            if remainder.contains("mod tests;") || remainder.contains("tests.rs") {
                return false;
            }
            remainder
        }
        SEMANTIC_CAPTURE_TESTS => source.replacen("\n    mod semantic_validation;\n", "", 1),
        SEMANTIC_VALIDATION_TEST_CHILD => source.replacen(
            "\n#[path = \"owner_admission.rs\"]\nmod owner_admission;\n",
            "",
            1,
        ),
        OWNER_ADMISSION_TEST_CHILD => source.replacen(
            "\n#[path = \"owner_admission/successor_replay.rs\"]\nmod successor_replay;\n",
            "",
            1,
        ),
        _ => source.to_owned(),
    };
    ![
        "semantic_capture/tests.rs",
        "semantic_validation.rs",
        "owner_admission.rs",
        "successor_replay.rs",
        "mod semantic_validation;",
        "mod owner_admission;",
        "mod successor_replay;",
    ]
    .iter()
    .any(|reference| remainder.contains(reference))
}

fn semantic_capture_private_test_children_are_isolated(
    capture: &str,
    tests: &str,
    validation: &str,
    owner_admission_present: bool,
) -> bool {
    if !semantic_capture_private_test_child_references_are_canonical(
        "src/semantic_capture.rs",
        capture,
    ) || !semantic_capture_private_test_child_references_are_canonical(
        SEMANTIC_CAPTURE_TESTS,
        tests,
    ) || !semantic_capture_private_test_child_references_are_canonical(
        SEMANTIC_VALIDATION_TEST_CHILD,
        validation,
    ) {
        return false;
    }
    // The unique external module gate protects the whole tests.rs file.
    // Its canonical, rustfmt-indented custody boundary then proves ancestry;
    // an unrelated cfg(test) elsewhere cannot license a private-field reader.
    let Some((production, tail)) = capture.split_once("\n#[cfg(test)]\nmod tests;\n") else {
        return false;
    };
    // No path attribute may redirect this declaration to a different file.
    if !production.trim_end().ends_with('}') || !tail.trim().is_empty() {
        return false;
    }
    let Some((_, custody)) = tests.split_once("\nmod custody_chain_tests {\n") else {
        return false;
    };
    let Some((custody, _)) = custody.split_once("\n}") else {
        return false;
    };
    if !custody.contains("\n    mod semantic_validation;\n")
        || tests.matches("mod semantic_validation;").count() != 1
    {
        return false;
    }
    !owner_admission_present
        || (validation.contains("\n#[path = \"owner_admission.rs\"]\nmod owner_admission;\n")
            && validation.matches("mod owner_admission;").count() == 1)
}

fn successor_replay_test_child_is_isolated(
    capture: &str,
    tests: &str,
    validation: &str,
    owner: &str,
) -> bool {
    semantic_capture_private_test_children_are_isolated(capture, tests, validation, true)
        && semantic_capture_private_test_child_references_are_canonical(
            OWNER_ADMISSION_TEST_CHILD,
            owner,
        )
        && owner.contains(
            "\n#[path = \"owner_admission/successor_replay.rs\"]\nmod successor_replay;\n",
        )
        && owner.matches("mod successor_replay;").count() == 1
}

#[test]
fn successor_replay_record_consumer_requires_exact_test_ancestry() {
    let capture = read("src/semantic_capture.rs");
    let tests = read(SEMANTIC_CAPTURE_TESTS);
    let validation = read(SEMANTIC_VALIDATION_TEST_CHILD);
    let owner = read(OWNER_ADMISSION_TEST_CHILD);
    assert!(successor_replay_test_child_is_isolated(
        &capture,
        &tests,
        &validation,
        &owner,
    ));
    for (capture, validation, owner) in [
        (
            capture.replacen("#[cfg(test)]\nmod tests;", "mod tests;", 1),
            validation.clone(),
            owner.clone(),
        ),
        (
            capture.clone(),
            validation.replace("mod owner_admission;", ""),
            owner.clone(),
        ),
        (
            capture.clone(),
            validation.clone(),
            owner.replace("mod successor_replay;", ""),
        ),
        (
            capture.clone(),
            validation.clone(),
            owner.replace("owner_admission/successor_replay.rs", "other.rs"),
        ),
        (
            capture.clone(),
            validation.clone(),
            format!("{owner}\n#[path = \"owner_admission/successor_replay.rs\"]\nmod alias;\n"),
        ),
        (
            capture.clone(),
            validation.clone(),
            format!("{owner}\ninclude!(\"owner_admission/successor_replay.rs\");\n"),
        ),
    ] {
        assert!(
            !successor_replay_test_child_is_isolated(&capture, &tests, &validation, &owner),
            "an alternate inclusion must not license private-record consumption",
        );
    }
    for path in [
        "src/lib.rs",
        "src/render.rs",
        "src/semantic_capture/tests/custody_chain_tests/owner_admission/other.rs",
    ] {
        for reference in [
            "#[path = \"owner_admission/successor_replay.rs\"]\nmod alias;",
            "include!(\"successor_replay.rs\");",
            "mod successor_replay;",
        ] {
            assert!(
                !semantic_capture_private_test_child_references_are_canonical(path, reference),
                "{path} must refuse alternate replay inclusion {reference:?}",
            );
        }
    }
}

#[test]
fn semantic_capture_private_record_test_children_remain_test_only() {
    let capture = read("src/semantic_capture.rs");
    let tests = read(SEMANTIC_CAPTURE_TESTS);
    let validation = read(SEMANTIC_VALIDATION_TEST_CHILD);
    let owner_admission_present = std::path::Path::new(OWNER_ADMISSION_TEST_CHILD).is_file();
    assert!(
        semantic_capture_private_test_children_are_isolated(
            &capture,
            &tests,
            &validation,
            owner_admission_present,
        ),
        "private-record test children must inherit semantic_capture's cfg(test) gate"
    );

    let without_cfg = capture.replacen("#[cfg(test)]\nmod tests;", "mod tests;", 1);
    assert!(
        !semantic_capture_private_test_children_are_isolated(
            &without_cfg,
            &tests,
            &validation,
            owner_admission_present,
        ),
        "removing the actual test-module gate must revoke child exemptions"
    );
    for redirected in [
        capture.replace(
            "#[cfg(test)]\nmod tests;",
            "#[path = \"other.rs\"]\n#[cfg(test)]\nmod tests;",
        ),
        capture.replace("#[cfg(test)]\nmod tests;", "#[cfg(any())]\nmod tests;"),
        format!("{capture}\nmod tests;\n"),
    ] {
        assert!(
            !semantic_capture_private_test_children_are_isolated(
                &redirected,
                &tests,
                &validation,
                owner_admission_present,
            ),
            "only the actual, uniquely gated external test module licenses the fixture",
        );
    }
    let outside_custody = format!(
        "{}\nmod semantic_validation;\n",
        tests.replace("    mod semantic_validation;\n", ""),
    );
    assert!(
        !semantic_capture_private_test_children_are_isolated(
            &capture,
            &outside_custody,
            &validation,
            owner_admission_present,
        ),
        "the external test file must retain the child's exact custody ancestry",
    );
    let moved_child = format!(
        "{}\n#[path = \"semantic_capture/tests/custody_chain_tests/semantic_validation.rs\"]\nmod semantic_validation;\n",
        capture,
    );
    assert!(
        !semantic_capture_private_test_children_are_isolated(
            &moved_child,
            &tests.replace("    mod semantic_validation;\n", ""),
            &validation,
            owner_admission_present,
        ),
        "moving the child outside the cfg(test) module must revoke its exemption"
    );

    // Retaining the canonical cfg(test) chain cannot license a second
    // production inclusion of the same private-field fixture.
    for inclusion in [
        "#[path = \"semantic_capture/tests/custody_chain_tests/semantic_validation.rs\"]\nmod production_validation;",
        "include!(\"semantic_capture/tests/custody_chain_tests/semantic_validation.rs\");",
        "#[path = \"semantic_capture/tests/custody_chain_tests/owner_admission.rs\"]\nmod production_owner;",
        "include!(\"semantic_capture/tests/custody_chain_tests/owner_admission.rs\");",
        "#[path = \"semantic_capture/tests.rs\"]\nmod production_tests;",
        "include!(\"semantic_capture/tests.rs\");",
    ] {
        let alias = format!("{capture}\n{inclusion}\n");
        assert!(
            !semantic_capture_private_test_children_are_isolated(
                &alias,
                &tests,
                &validation,
                owner_admission_present,
            ),
            "an alternate production inclusion must revoke the child exemption: {inclusion}"
        );
    }

    for (path, reference) in [
        ("src/semantic_capture/other.rs", "tests.rs"),
        ("src/semantic_capture/other.rs", "./tests.rs"),
        ("src/semantic_capture/tests/other.rs", "../tests.rs"),
        (
            "src/semantic_capture/tests/custody_chain_tests/other.rs",
            "../../tests.rs",
        ),
        (
            "src/lib.rs",
            "semantic_capture/../semantic_capture/./tests.rs",
        ),
    ] {
        for inclusion in [
            format!("#[path = {reference:?}]\nmod alias;"),
            format!("include!({reference:?});"),
            format!("// unmatched quote: \"\n#[path = {reference:?}]\nmod alias;"),
        ] {
            assert!(
                !semantic_capture_private_test_child_references_are_canonical(path, &inclusion),
                "{path} must refuse another inclusion of the external root: {inclusion}",
            );
        }
    }
    for (path, reference) in [
        ("src/lib.rs", "tests.rs"),
        ("src/semantic_capture/other.rs", "other_tests.rs"),
        ("src/semantic_capture/tests/other.rs", "tests.rs"),
        ("src/lib.rs", "../../src/semantic_capture/./tests.rs"),
    ] {
        assert!(
            semantic_capture_private_test_child_references_are_canonical(
                path,
                &format!("#[path = {reference:?}]\nmod ordinary_tests;"),
            )
        );
    }

    for path in [
        "src/lib.rs",
        "src/render.rs",
        "src/semantic_capture.rs",
        SEMANTIC_CAPTURE_TESTS,
        SEMANTIC_VALIDATION_TEST_CHILD,
        OWNER_ADMISSION_TEST_CHILD,
        SUCCESSOR_REPLAY_TEST_CHILD,
    ] {
        for inclusion in [
            "#[path = \"semantic_validation.rs\"]\nmod alias_validation;",
            "#[path = \"owner_admission.rs\"]\nmod alias_owner;",
            "include!(\"../custody_chain_tests/semantic_validation.rs\");",
            "include!(\"../custody_chain_tests/owner_admission.rs\");",
            "mod semantic_validation;",
            "mod owner_admission;",
        ] {
            assert!(
                !semantic_capture_private_test_child_references_are_canonical(path, inclusion),
                "{path} must refuse alternate fixture reference {inclusion:?}"
            );
        }
    }

    // Calibrate the second exact child even before it is integrated. Its path
    // override is relative to semantic_validation.rs, not a new top-level module.
    let owner_parent =
        format!("{validation}\n#[path = \"owner_admission.rs\"]\nmod owner_admission;\n");
    let owner_parent = if owner_admission_present {
        validation.as_str()
    } else {
        owner_parent.as_str()
    };
    assert!(semantic_capture_private_test_children_are_isolated(
        &capture,
        &tests,
        owner_parent,
        true,
    ));
    for invalid_parent in [
        owner_parent.replace("mod owner_admission;", ""),
        owner_parent.replace("owner_admission.rs", "other.rs"),
        format!("{owner_parent}\n#[path = \"owner_admission.rs\"]\nmod alias_owner;\n"),
        format!("{owner_parent}\ninclude!(\"owner_admission.rs\");\n"),
    ] {
        assert!(
            !semantic_capture_private_test_children_are_isolated(
                &capture,
                &tests,
                &invalid_parent,
                true,
            ),
            "the owner-admission child must retain its exact parent inclusion"
        );
    }
}

/// Task 3 Stage A privacy contract: the private entry IP and the continuity
/// stamps are read from CALL records only by the instance router plumbing and
/// its tests, plus the journal's two exact internal corroboration guards.
/// Other reducer reads and any rendering/reporting use remain leak paths.
#[test]
fn instance_entry_ip_and_stamps_have_no_rendering_consumers() {
    assert!(
        transport_boundaries::native_producer_test_child_is_isolated(&read(
            "src/semantics_objects/journal.rs"
        )),
        "the exact native fixture requires its unique direct cfg(test) inclusion"
    );
    assert!(
        transport_boundaries::root_proof_test_child_is_isolated(&read(
            "src/semantics_objects/journal.rs"
        )),
        "the root proof fixture requires its unique direct test AND proof inclusion"
    );
    let allowed = [
        "src/attach/instance.rs",
        "src/attach/instance_tests.rs",
        "src/events.rs",
        "src/run/capture_loop_tests.rs",
        // H0's retained evidence adapter owns private CALL routing/continuity;
        // this grants no renderer or public projection a raw-field consumer.
        "src/semantic_capture.rs",
        SEMANTIC_CAPTURE_TESTS,
        // Exact fixtures under its cfg(test) ancestry, guarded below. This
        // grants no sibling directory or production consumer an exemption.
        SEMANTIC_VALIDATION_TEST_CHILD,
        OWNER_ADMISSION_TEST_CHILD,
        SUCCESSOR_REPLAY_TEST_CHILD,
        NATIVE_PRODUCER_TEST_CHILD,
        ROOT_PROOF_TEST_CHILD,
        // Test-only assertions that the public projection omits private fields.
        "src/s1_tests.rs",
    ];
    let refuses = |path: &str, source: &str| {
        !allowed.contains(&path) && transport_boundaries::uses_private_record_fields(path, source)
    };
    for path in [
        SEMANTIC_CAPTURE_TESTS,
        SEMANTIC_VALIDATION_TEST_CHILD,
        OWNER_ADMISSION_TEST_CHILD,
        SUCCESSOR_REPLAY_TEST_CHILD,
        NATIVE_PRODUCER_TEST_CHILD,
        ROOT_PROOF_TEST_CHILD,
    ] {
        assert!(
            !refuses(path, "record.entry_ip"),
            "the exact isolated test fixture must be accepted: {path}"
        );
    }
    for path in [
        "src/render.rs",
        "src/output.rs",
        "src/semantic_capture/tests/custody_chain_tests/render.rs",
        "src/semantic_capture/tests/custody_chain_tests/owner_admission_helpers.rs",
        "src/semantic_capture/tests/custody_chain_tests/owner_admission/other.rs",
        "src/semantic_capture/semantic_validation.rs",
        "src/semantic_capture/owner_admission.rs",
        "src/semantics_objects/journal/producer.rs",
        "src/semantics_objects/journal/native_producer_tests_helpers.rs",
        "src/semantics_objects/journal/native_producer_tests/other.rs",
        "src/semantics_objects/journal/root_proof_tests_helpers.rs",
        "src/semantics_objects/journal/root_proof_tests/other.rs",
    ] {
        for source in [
            "record.continuity",
            "let data = record.continuity;",
            "render(record.continuity)",
            "render(record.entry_ip)",
            "report.entry_stamp = record.entry_stamp;",
            "report.return_stamp = record.return_stamp;",
            "let records = poll_records(&mut reader);",
            "let record = decode_record(bytes);",
            "render(outcome.continuity_rounds, record.entry_ip)",
            "if engine.continuity_deferred { render(record.continuity); }",
        ] {
            assert!(refuses(path, source), "{path} must refuse {source:?}");
        }
        for source in [
            "let rounds = outcome.continuity_rounds;",
            "if engine.continuity_deferred {}",
            "let cuts = report.continuity_cuts;",
            "let events = poll_records_to_position();",
        ] {
            assert!(!refuses(path, source), "{path} must accept {source:?}");
        }
    }
    assert!(
        read("src/lib.rs").contains("#[cfg(test)]\nmod s1_tests;"),
        "the public projection privacy sentinel must remain test-only"
    );
    assert!(
        semantic_capture_private_test_children_are_isolated(
            &read("src/semantic_capture.rs"),
            &read(SEMANTIC_CAPTURE_TESTS),
            &read(SEMANTIC_VALIDATION_TEST_CHILD),
            std::path::Path::new(OWNER_ADMISSION_TEST_CHILD).is_file(),
        ),
        "the exact semantic fixture exemptions require their cfg(test) ancestry"
    );
    assert!(
        successor_replay_test_child_is_isolated(
            &read("src/semantic_capture.rs"),
            &read(SEMANTIC_CAPTURE_TESTS),
            &read(SEMANTIC_VALIDATION_TEST_CHILD),
            &read(OWNER_ADMISSION_TEST_CHILD),
        ),
        "the exact replay consumer requires its whole cfg(test) ancestry",
    );
    // `decode_record`/`poll_records` hand the whole record only to the
    // router; every other consumer gets the bare `Event` from `decode`.
    let events = read("src/events.rs");
    assert!(events.contains("decode_record(bytes).map(|record| record.event)"));
    assert!(
        events.contains("fn poll_records_to_position"),
        "the sanctioned same-consumer drain spelling must stay deliberate"
    );
    let mut stack = vec![std::path::PathBuf::from("src")];
    let mut users = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("walk src") {
            let path = entry.expect("src entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let source = fs::read_to_string(&path).expect("read source");
            assert!(
                semantic_capture_private_test_child_references_are_canonical(
                    &path.to_string_lossy(),
                    &source,
                ),
                "{} references a private semantic fixture outside its canonical test inclusion",
                path.display(),
            );
            assert!(
                transport_boundaries::native_producer_test_child_references_are_canonical(
                    &path.to_string_lossy(),
                    &source,
                ),
                "{} references the native fixture outside its canonical test inclusion",
                path.display(),
            );
            assert!(
                transport_boundaries::root_proof_test_child_references_are_canonical(
                    &path.to_string_lossy(),
                    &source,
                ),
                "{} references the root proof outside its canonical test/proof inclusion",
                path.display(),
            );
            if transport_boundaries::uses_private_record_fields(&path.to_string_lossy(), &source) {
                users.push(path.to_string_lossy().into_owned());
            }
        }
    }
    users.sort();
    for user in &users {
        assert!(
            allowed.contains(&user.as_str()),
            "{user} reads the private entry IP or continuity stamps"
        );
    }
    assert!(
        users
            .iter()
            .any(|user| user == "src/run/capture_loop_tests.rs"),
        "the rendering sentinel regression must stay in place"
    );
}

/// The native-suite gate must not misattribute a second failure after a
/// first: every holder takes the lock poison-tolerantly. The static half
/// pins the spelling; the live half really poisons the shared gate and
/// proves it still opens. The poison persists for the rest of the binary,
/// which is harmless — all four holders recover the same way.
#[test]
fn native_suite_gate_survives_a_poisoned_holder() {
    // Static half: no bare `lock().unwrap()` on the gate (the pre-fix
    // shape that turned the h6 native-suite timeout into a verifier
    // misattribution). Spelled dynamically so this pin cannot match
    // itself.
    let source = read("tests/artifact_contracts.rs");
    let bare = ["NATIVE_SUITE_GATE", ".lock().", "unwrap()"].concat();
    assert!(
        !source.contains(&bare),
        "a holder takes the native-suite gate with a bare unwrap"
    );
    // Live half: really poison the shared gate, then recover it the way
    // every holder does. Expected-panic noise from the poisoner thread.
    let poisoner = std::thread::spawn(|| {
        let _held = NATIVE_SUITE_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        panic!("poison the shared native-suite gate");
    });
    assert!(poisoner.join().is_err(), "the gate poisoner must panic");
    let _guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
}

#[test]
fn verifier_headroom_probe_unprivileged_controls_fail_closed() {
    // Like every other native suite: tolerate a poisoned gate so one
    // suite's failure cannot misattribute this probe's result.
    let _guard = NATIVE_SUITE_GATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let temporary = std::env::var_os("TMPDIR").unwrap_or_else(|| "/var/tmp/p11scope-ws-tmp".into());
    let directory = tempfile::tempdir_in(temporary).expect("owned verifier probe build directory");
    let output = directory.path().join("verifier-probe");
    let built = run_ok(
        "python3",
        &[
            "-I",
            "scripts/measure-verifier-headroom.py",
            "build",
            output.to_str().unwrap(),
        ],
    );
    assert!(built.contains("stats/BTF refusal controls and native syscall ABI PASS"));
    assert!(built.contains("actual shared-preload syscall forwarding PASS"));
    let probe = output.join("verifier-stats-probe.so");
    let checked = run_ok(
        "python3",
        &[
            "-I",
            "scripts/measure-verifier-headroom.py",
            "self-test",
            "--probe",
            probe.to_str().unwrap(),
        ],
    );
    for marker in [
        "default/diagnostic boundary positives, 46 refusal controls PASS",
        "empty observer: refused; owned child reaped",
        "failed observer: refused; owned child reaped",
        "timeout observer: refused; owned child reaped",
        "descendant-fd observer: refused; owned child reaped",
    ] {
        assert!(checked.contains(marker), "headroom checks omitted {marker}");
    }
}

/// The nearest enclosing function definition above `index`, for naming the
/// BPF emit site a pairing failure points at.
fn enclosing_bpf_fn(lines: &[&str], index: usize) -> String {
    for line in lines[..index].iter().rev() {
        let trimmed = line.trim_start();
        if trimmed.contains('(')
            && (trimmed.starts_with("fn ")
                || trimmed.starts_with("pub") && trimmed.contains(" fn "))
        {
            return trimmed.to_string();
        }
    }
    "top level".to_string()
}

#[test]
fn every_bpf_ring_emit_site_counts_its_produced_record() {
    // The ring cross-check claims PRODUCED covers every submit site: the one
    // discovery submit plus every EVENTS submit and every EVENTS.output
    // refused-base fallback. Each site below must pair its emission with a
    // bump of the matching PRODUCED cell, or userspace consumes records the
    // kernel never counted and the cross-check undercounts silently.
    let files = [
        "crates/ebpf/src/main.rs",
        "crates/ebpf/src/journal_roots.rs",
        // Keymeta Task 7 (spec §17.4): the INFO ring submit pairs
        // its emission with the PRODUCED_INFO bump like every other
        // submit site.
        "crates/ebpf/src/inventory_info.rs",
    ];
    let mut output_sites = Vec::new();
    let mut submit_sites = Vec::new();
    let mut events_bumps = Vec::new();
    let mut discovery_bumps = Vec::new();
    let mut info_bumps = Vec::new();
    let mut other_outputs = Vec::new();
    let mut other_submits = Vec::new();
    for file in files {
        let source = read(file);
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let number = index + 1;
            if line.contains(".output::<") {
                let site = enclosing_bpf_fn(&lines, index);
                if line.contains(".output::<EventRecord>") {
                    output_sites.push(format!("{file}:{number} ({site})"));
                    let window = lines[index..(index + 6).min(lines.len())].join("\n");
                    assert!(
                        window.contains("bump_produced(PRODUCED_EVENTS)"),
                        "{file}:{number} ({site}): EVENTS.output without a PRODUCED_EVENTS bump in the next 5 lines",
                    );
                } else {
                    other_outputs.push(format!("{file}:{number} ({site}): {line}"));
                }
            }
            if line.contains(".submit(") {
                let site = enclosing_bpf_fn(&lines, index);
                if line.contains(".submit(0)") {
                    submit_sites.push(format!("{file}:{number} ({site})"));
                    let next = lines.get(index + 1).copied().unwrap_or("");
                    assert!(
                        next.contains("bump_produced(PRODUCED_"),
                        "{file}:{number} ({site}): ring submit not followed by a PRODUCED bump: {next:?}",
                    );
                } else {
                    other_submits.push(format!("{file}:{number} ({site}): {line}"));
                }
            }
            if line.contains("bump_produced(PRODUCED_EVENTS)") {
                events_bumps.push(format!("{file}:{number}"));
            }
            if line.contains("bump_produced(PRODUCED_DISCOVERY)") {
                discovery_bumps.push(format!("{file}:{number}"));
                assert_eq!(
                    enclosing_bpf_fn(&lines, index),
                    "fn finish_discovery_record(",
                    "{file}:{number}: the PRODUCED_DISCOVERY bump belongs to the discovery submit",
                );
            }
            if line.contains("bump_produced(PRODUCED_INFO)") {
                info_bumps.push(format!("{file}:{number}"));
                assert_eq!(
                    enclosing_bpf_fn(&lines, index),
                    "fn emit_info_record(",
                    "{file}:{number}: the PRODUCED_INFO bump belongs to the INFO submit",
                );
            }
        }
    }
    assert!(
        other_outputs.is_empty() && other_submits.is_empty(),
        "uncovered emit form: outputs {other_outputs:?}, submits {other_submits:?}",
    );
    for entry in fs::read_dir("crates/ebpf/src").expect("list BPF sources") {
        let entry = entry.expect("read BPF source entry");
        let name = entry
            .file_name()
            .into_string()
            .expect("utf-8 BPF file name");
        if !name.ends_with(".rs") || files.iter().any(|file| file.ends_with(&name)) {
            continue;
        }
        let path = format!("crates/ebpf/src/{name}");
        let source = read(&path);
        assert!(
            !source.contains(".submit(") && !source.contains(".output::<"),
            "{path}: ring emit site outside the paired files",
        );
    }
    assert_eq!(
        output_sites.len(),
        3,
        "EVENTS.output sites must stay exactly the three refused-base fallbacks: {output_sites:?}",
    );
    assert_eq!(
        submit_sites.len(),
        7,
        "ring submits must stay exactly the discovery submit plus the five EVENTS submits plus the INFO submit: {submit_sites:?}",
    );
    assert_eq!(
        events_bumps.len(),
        8,
        "PRODUCED_EVENTS bumps must cover every EVENTS submit and fallback: {events_bumps:?}",
    );
    assert_eq!(
        discovery_bumps.len(),
        1,
        "PRODUCED_DISCOVERY bumps must stay exactly the discovery submit: {discovery_bumps:?}",
    );
    assert_eq!(
        info_bumps.len(),
        1,
        "PRODUCED_INFO bumps must stay exactly the INFO submit: {info_bumps:?}",
    );
}

/// The architecture-guard set runs in CI: `tests/architecture_guards.rs`
/// holds the allowlist-v1 sha pin, Cargo auto-discovers it (no `[[test]]`
/// disables it), and the hosted pipeline runs every non-sharded integration
/// target through the `rest` partition, which enumerates `--test` targets
/// from `cargo metadata` (so the guard joins `rest` with no workflow edit).
#[test]
fn architecture_guards_run_in_ci() {
    let guards = read("tests/architecture_guards.rs");
    assert!(
        guards.contains("fn allowlist_v1_sha256_pin"),
        "tests/architecture_guards.rs lost the allowlist-v1 sha pin test"
    );
    assert!(
        guards.contains("26940546a4962008778650f66550d93e62f6228decc166fe8fba845a70b0df6e"),
        "tests/architecture_guards.rs lost the pinned allowlist-v1 sha256"
    );
    assert!(
        guards.contains("docs/privacy/allowlist-v1.md"),
        "tests/architecture_guards.rs lost the allowlist-v1 path"
    );
    let manifest = read("Cargo.toml");
    for section in manifest.split("[[test]]").skip(1) {
        let block = section.split("\n[").next().unwrap_or(section);
        if block.contains("architecture_guards") {
            assert!(
                !block.contains("test = false"),
                "Cargo.toml disables the architecture_guards test target"
            );
        }
    }
    let helper = read("scripts/ci-test-partition.py");
    assert!(
        helper.contains("\nSHARDED_TARGET = \"artifact_contracts\"\n"),
        "the partition helper no longer shards only artifact_contracts"
    );
    assert!(
        helper.contains("selection += [\"--test\", name]"),
        "the rest partition no longer enumerates every --test target"
    );
    let ci = read(".github/workflows/ci.yml");
    let expected = format!("{PARTITION_RUN}rest -- {WORKSPACE_TEST_GATE} --no-fail-fast");
    assert!(
        step_calls(job_block(&ci, "tests")).any(|call| call == expected),
        "the tests job no longer runs the rest partition as `{expected}`"
    );
}

/// Keymeta Task 2 off-mode identity + routing contract (spec §8.5,
/// §8.6, §12.1): the FULL journal object carries the base pair plus
/// the length pair with the `EVIDENCE_START` stash (P0 carries the
/// base pair only); the base roots reference no length code, so
/// their linked instruction streams cannot move through
/// shared-helper growth; the length wrappers carry the insert-failure
/// bump and the stash delete; the P0 flavor omits the length
/// programs by feature gate. Builds that omit the journal object
/// carry no length surface; the positive runs in journal builds.
#[test]
fn keymeta_task2_length_capture_off_mode_identity_and_routing() {
    if p11scope::EBPF_JOURNAL_OBJECT.is_empty() {
        assert_ne!(
            env!("P11SCOPE_JOURNAL_ENABLED"),
            "1",
            "a journal-enabled build must embed the journal object"
        );
        return;
    }
    let p0 = cfg!(feature = "stub-object-attributes");
    let object =
        aya_obj::Object::parse(p11scope::EBPF_JOURNAL_OBJECT).expect("journal bytes parse");
    let programs: BTreeSet<&str> = object.programs.keys().map(String::as_str).collect();
    for root in ["p11_entry_journal", "p11_return_journal"] {
        assert!(
            programs.contains(root),
            "the journal object carries the base pair ({root} missing)"
        );
    }
    for root in ["p11_entry", "p11_return"] {
        assert!(
            !programs.contains(root),
            "no ordinary root leaks into the journal object ({root} present)"
        );
    }
    let length = ["p11_entry_journal_length", "p11_return_journal_length"];
    if p0 {
        for root in length {
            assert!(
                !programs.contains(root),
                "the P0 journal flavor omits the length programs ({root} present)"
            );
        }
    } else {
        for root in length {
            assert!(
                programs.contains(root),
                "the FULL journal object carries the length pair ({root} missing)"
            );
        }
    }
    let stash = object
        .maps
        .get("EVIDENCE_START")
        .expect("the journal object carries the EVIDENCE_START stash");
    assert_eq!(
        (
            stash.map_type(),
            stash.key_size(),
            stash.value_size(),
            stash.max_entries(),
            stash.map_flags()
        ),
        (1, 16, 32, 16_384, 0),
        "EVIDENCE_START shape is exact (Hash, 16, 32, 16384, 0)"
    );
    // The length evidence counters ride the shared EVIDENCE cells
    // (spec §8.2: new cells beside the existing accounting).
    let evidence = object
        .maps
        .get("EVIDENCE")
        .expect("the journal object carries EVIDENCE");
    assert_eq!(
        evidence.max_entries(),
        11,
        "EVIDENCE carries the two length cells"
    );
    // Base-region purity: no length reference (adapter or stash) may
    // appear before the length-programs marker, so base-program
    // instruction streams cannot gain length code through shared
    // growth. The length region carries the full discipline: both
    // adapters, the stash insert/remove, and both evidence bumps.
    let roots = read("crates/ebpf/src/journal_roots.rs");
    assert!(
        roots.contains("#[cfg(not(feature = \"stub-object-attributes\"))]"),
        "the length programs sit behind the P0 feature gate"
    );
    let marker = "// Length programs (v0.8.0 keymeta Task 2";
    let at = roots
        .find(marker)
        .unwrap_or_else(|| panic!("journal_roots.rs carries the length-programs marker"));
    let (base_region, length_region) = roots.split_at(at);
    for banned in ["adapter_length_", "EVIDENCE_START"] {
        assert!(
            !base_region.contains(banned),
            "the base region references no length code ({banned} leaked)"
        );
    }
    for required in [
        "p11_entry_journal_length",
        "p11_return_journal_length",
        "adapter_length_entry",
        "adapter_length_return",
        "EVIDENCE_START",
        "EVIDENCE_LENGTH_INSERT_FAILURES",
        "EVIDENCE_LENGTH_STASH_MISMATCHES",
    ] {
        assert!(
            length_region.contains(required),
            "the length region carries {required}"
        );
    }
    // The stash map is journal-gated in the loader object.
    let main = read("crates/ebpf/src/main.rs");
    let stash_line = main
        .lines()
        .position(|line| line.contains("static EVIDENCE_START"))
        .expect("main.rs defines the EVIDENCE_START map");
    assert!(
        main.lines()
            .skip(stash_line.saturating_sub(3))
            .take(3)
            .any(|line| line.contains("p11scope_journal_roots")),
        "EVIDENCE_START is journal-gated"
    );
    // The shared evidence vocabulary pins the grown cell count.
    assert!(
        read("crates/ebpf-common/src/lib.rs").contains("pub const EVIDENCE_CELLS: u32 = 11;"),
        "EVIDENCE_CELLS pins the two length cells"
    );
}

/// Task 7 dual-ABI read-list pin (spec §17.1 layer 3): the exact
/// per-(kind, layout) spans, payload lengths, struct ranges and
/// argument positions the BPF return reader and the userspace
/// decoder share. Expected values are transcribed from the spec,
/// not from the implementation consts; the shared adapter twins and
/// the LP64 bindgen oracle stay independent checks. The
/// compiled-path control drives the shared return adapter (the exact
/// body the BPF return calls) and asserts its observed reads equal
/// the pin — while a widened variant matches none of them, so the
/// pin catches a widened read.
#[test]
#[allow(clippy::type_complexity)]
fn task7_info_read_lists_pin_both_abis() {
    use p11scope_ebpf_common::LinuxLayout::{Ilp32, Lp64};
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_ILP32,
        INFO_LAYOUT_LP64, INFO_PAYLOAD_MAX, info_mechanism_arg, info_payload_len, info_pointer_arg,
        info_read_ranges, info_slot_arg, info_span_size,
    };
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    // (kind, layout, span, payload_len, ranges in struct order,
    // pointer arg, slot arg, mechanism arg)
    let cases: [(
        u8,
        LinuxLayout,
        u8,
        u16,
        u8,
        &[(u16, u16)],
        u8,
        Option<u8>,
        Option<u8>,
    ); 6] = [
        (
            INFO_KIND_PROVIDER,
            Lp64,
            INFO_LAYOUT_LP64,
            88,
            76,
            &[(0, 34), (40, 42)],
            0,
            None,
            None,
        ),
        (
            INFO_KIND_PROVIDER,
            Ilp32,
            INFO_LAYOUT_ILP32,
            76,
            72,
            &[(0, 34), (36, 38)],
            0,
            None,
            None,
        ),
        (
            INFO_KIND_TOKEN,
            Lp64,
            INFO_LAYOUT_LP64,
            208,
            76,
            &[(32, 48), (96, 8), (136, 16), (184, 4)],
            1,
            Some(0),
            None,
        ),
        (
            INFO_KIND_TOKEN,
            Ilp32,
            INFO_LAYOUT_ILP32,
            160,
            64,
            &[(32, 48), (96, 4), (116, 8), (140, 4)],
            1,
            Some(0),
            None,
        ),
        (
            INFO_KIND_MECHANISM,
            Lp64,
            INFO_LAYOUT_LP64,
            24,
            24,
            &[(0, 24)],
            2,
            Some(0),
            Some(1),
        ),
        (
            INFO_KIND_MECHANISM,
            Ilp32,
            INFO_LAYOUT_ILP32,
            12,
            12,
            &[(0, 12)],
            2,
            Some(0),
            Some(1),
        ),
    ];
    for (kind, layout, layout_code, span, payload_len, ranges, pointer, slot, mechanism) in cases {
        let label = format!("kind {kind} layout {layout_code}");
        assert_eq!(info_span_size(kind, layout), Some(span), "{label}: span");
        assert_eq!(
            info_payload_len(kind, layout),
            Some(payload_len),
            "{label}: payload len"
        );
        let list = info_read_ranges(kind, layout).expect("{label}: ranges exist");
        assert_eq!(list.count as usize, ranges.len(), "{label}: range count");
        assert_eq!(&list.ranges[..ranges.len()], ranges, "{label}: ranges");
        assert_eq!(
            info_pointer_arg(kind),
            Some(pointer),
            "{label}: pointer arg"
        );
        assert_eq!(info_slot_arg(kind), slot, "{label}: slot arg");
        assert_eq!(
            info_mechanism_arg(kind),
            mechanism,
            "{label}: mechanism arg"
        );
        // Compiled path: the shared return adapter reads exactly the
        // pinned ranges on CKR_OK.
        let base = 0x1000u64;
        let stash = InfoStart {
            info_ptr: base,
            slot: 3,
            mechanism: 5,
            kind,
            layout: layout_code,
            reserved: [0; 6],
        };
        let mut observed = Vec::new();
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let verdict = {
            let observed = &mut observed;
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                observed.push((address - base, out.len()));
                out.fill(0xAA);
                Ok(())
            });
            adapter_info_return(&stash, 0, layout, &mut payload, &mut reader)
        };
        assert_eq!(
            verdict,
            InfoReturnVerdict::Emit(payload_len),
            "{label}: emits"
        );
        let observed: Vec<(u64, usize)> = observed;
        let expected: Vec<(u64, usize)> = ranges
            .iter()
            .map(|(off, len)| (u64::from(*off), usize::from(*len)))
            .collect();
        assert_eq!(observed, expected, "{label}: adapter reads the pin");
        // Negative control: a widened variant (one byte past the end
        // of every range) matches none of the observed reads.
        for (off, len) in ranges {
            let widened = (u64::from(*off), usize::from(*len) + 1);
            assert!(
                !observed.contains(&widened),
                "{label}: widened read {widened:?} is not observed"
            );
        }
    }
    // Unknown kinds refuse on both ABIs.
    for kind in [0u8, 4, 9, 255] {
        for layout in [Lp64, Ilp32] {
            assert_eq!(info_span_size(kind, layout), None, "kind {kind}: no span");
            assert_eq!(
                info_payload_len(kind, layout),
                None,
                "kind {kind}: no payload"
            );
            assert_eq!(
                info_read_ranges(kind, layout),
                None,
                "kind {kind}: no ranges"
            );
        }
        assert_eq!(info_pointer_arg(kind), None, "kind {kind}: no pointer arg");
        assert_eq!(info_slot_arg(kind), None, "kind {kind}: no slot arg");
        assert_eq!(
            info_mechanism_arg(kind),
            None,
            "kind {kind}: no mechanism arg"
        );
    }
}

/// Task 7 read gate (spec §17.1 layer 3): the shared return adapter
/// — the exact body the BPF return calls — reads through a
/// faulting memory model, so a widened read faults instead of
/// merely missing the pin. Every (kind, layout) case emits over
/// its exact span; a window shrunk by one byte where reads reach
/// the span edge, a hole punched in any pinned range, and a NULL
/// pointer each resolve unavailable. Expected spans and ranges are
/// transcribed from the spec, not from the implementation consts.
#[test]
#[allow(clippy::type_complexity)]
fn task7_info_reads_fault_outside_their_spans() {
    use p11scope_ebpf_common::LinuxLayout::{Ilp32, Lp64};
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN, INFO_LAYOUT_ILP32,
        INFO_LAYOUT_LP64, INFO_PAYLOAD_MAX,
    };
    use p11scope_ebpf_common::object_flow::{InfoReturnVerdict, InfoStart, adapter_info_return};
    use p11scope_ebpf_common::{FnByteReader, LinuxLayout};
    // (kind, layout, layout code, span, ranges in struct order,
    // reads_reach_span_end)
    let cases: [(u8, LinuxLayout, u8, u64, &[(u16, u16)], bool); 6] = [
        (
            INFO_KIND_PROVIDER,
            Lp64,
            INFO_LAYOUT_LP64,
            88,
            &[(0, 34), (40, 42)],
            false,
        ),
        (
            INFO_KIND_PROVIDER,
            Ilp32,
            INFO_LAYOUT_ILP32,
            76,
            &[(0, 34), (36, 38)],
            false,
        ),
        (
            INFO_KIND_TOKEN,
            Lp64,
            INFO_LAYOUT_LP64,
            208,
            &[(32, 48), (96, 8), (136, 16), (184, 4)],
            false,
        ),
        (
            INFO_KIND_TOKEN,
            Ilp32,
            INFO_LAYOUT_ILP32,
            160,
            &[(32, 48), (96, 4), (116, 8), (140, 4)],
            false,
        ),
        (
            INFO_KIND_MECHANISM,
            Lp64,
            INFO_LAYOUT_LP64,
            24,
            &[(0, 24)],
            true,
        ),
        (
            INFO_KIND_MECHANISM,
            Ilp32,
            INFO_LAYOUT_ILP32,
            12,
            &[(0, 12)],
            true,
        ),
    ];
    for (kind, layout, layout_code, span, ranges, reaches_end) in cases {
        let label = format!("kind {kind} layout {layout_code}");
        let base = 0x5000u64;
        let stash = InfoStart {
            info_ptr: base,
            slot: 3,
            mechanism: 5,
            kind,
            layout: layout_code,
            reserved: [0; 6],
        };
        // Over the exact span: emits, and every read lands inside.
        let mut observed = Vec::new();
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let verdict = {
            let observed = &mut observed;
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).unwrap();
                assert!(
                    offset + out.len() as u64 <= span,
                    "{label}: read [{offset}, {}) escapes the {span}-byte span",
                    offset + out.len() as u64,
                );
                observed.push((offset, out.len()));
                out.fill(0xAA);
                Ok(())
            });
            adapter_info_return(&stash, 0, layout, &mut payload, &mut reader)
        };
        assert!(
            matches!(verdict, InfoReturnVerdict::Emit(_)),
            "{label}: emits over its span"
        );
        let expected: Vec<(u64, usize)> = ranges
            .iter()
            .map(|(off, len)| (u64::from(*off), usize::from(*len)))
            .collect();
        assert_eq!(observed, expected, "{label}: reads match the pin");
        // A window shrunk by one byte faults where reads reach the
        // span edge: the gate catches the edge read.
        if reaches_end {
            let mut payload = [0u8; INFO_PAYLOAD_MAX];
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).ok_or(())?;
                if offset + out.len() as u64 > span - 1 {
                    return Err(());
                }
                out.fill(0xAA);
                Ok(())
            });
            assert_eq!(
                adapter_info_return(&stash, 0, layout, &mut payload, &mut reader),
                InfoReturnVerdict::Unavailable,
                "{label}: one byte past the shrunk window faults"
            );
        }
        // A hole in any pinned range resolves unavailable: every
        // pinned byte is really read.
        for (hole_off, hole_len) in ranges {
            let hole_off = u64::from(*hole_off);
            let hole_end = hole_off + u64::from(*hole_len);
            let mut payload = [0u8; INFO_PAYLOAD_MAX];
            let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
                let offset = address.checked_sub(base).ok_or(())?;
                if offset < hole_end && hole_off < offset + out.len() as u64 {
                    return Err(());
                }
                out.fill(0xAA);
                Ok(())
            });
            assert_eq!(
                adapter_info_return(&stash, 0, layout, &mut payload, &mut reader),
                InfoReturnVerdict::Unavailable,
                "{label}: a hole in range {hole_off}+{hole_len} faults"
            );
        }
        // A NULL pointer joins to nothing through the same gate.
        let null = InfoStart {
            info_ptr: 0,
            ..stash
        };
        let mut payload = [0u8; INFO_PAYLOAD_MAX];
        let mut reader = FnByteReader(|address: u64, _layout: LinuxLayout, out: &mut [u8]| {
            let offset = address.checked_sub(base).ok_or(())?;
            if offset + out.len() as u64 > span {
                return Err(());
            }
            out.fill(0xAA);
            Ok(())
        });
        assert_eq!(
            adapter_info_return(&null, 0, layout, &mut payload, &mut reader),
            InfoReturnVerdict::Unavailable,
            "{label}: NULL reads nothing"
        );
    }
}
