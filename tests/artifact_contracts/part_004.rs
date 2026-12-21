
fn assert_abi_routing_identity_contract(
    wrapper_body: &str,
    attach: &str,
    example: &str,
) -> Result<(), String> {
    require_contract_marker(
        attach,
        "#[doc(hidden)]\npub fn prepare_qualification_identity(",
        "hidden qualification identity wrapper",
    )?;
    check_abi_wrapper(wrapper_body)?;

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
        // The apt-source helper sits on the package-install line that the
        // toolchain markers above already pin.
        let apt_helper_line = "- run: scripts/ci/apt-disable-ms-source.sh && sudo apt-get update && sudo apt-get install -y clang-18 gcc libseccomp-dev llvm python3";
        if names_script
            && line != apt_helper_line
            && line != r#"python3 -I scripts/check-bpf-noninterference.py \"#
        {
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
        let want = format!("cargo +\"$(cat .release-rust-version)\" {gate}");
        // A gate piped through tee still runs: the lint fmt step tees
        // its output for the diff/crash verdicts (fail-closed). Only
        // that exact hardened shape counts; anything else must stay
        // a bare one-liner.
        let piped = format!("{want} 2>&1 | tee ");
        let found = step_calls(lint).any(|call| call == want)
            || lint
                .lines()
                .map(str::trim)
                .any(|line| line.starts_with(&piped));
        if !found {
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
            format!(
                "scripts/ci/run-private.sh $RUNNER_TEMP/release-evidence/receipt/canary.summary \
                 -- env TMPDIR={evidence}\" scripts/build-release.sh {evidence}/receipt\""
            ),
            "FULL official receipt run",
        ),
        (
            format!(
                "scripts/ci/run-private.sh $RUNNER_TEMP/release-evidence/receipt-p0/canary.summary \
                 -- env TMPDIR={evidence}\" scripts/build-release.sh --capture-mode p0 \
                 {evidence}/receipt-p0\""
            ),
            "P0 official receipt run",
        ),
        (
            "run: scripts/ci/run-private.sh $RUNNER_TEMP/receipt-summary.summary \
             -- scripts/ci/release-receipt-summary-step.sh"
                .to_string(),
            "receipt summary step invocation",
        ),
        (
            "run: scripts/ci/run-private.sh $RUNNER_TEMP/assemble-release.summary \
             -- scripts/ci/assemble-release-step.sh"
                .to_string(),
            "assemble step invocation",
        ),
        (
            "name: release-preview-public-assets-p0\n".to_string(),
            "P0 public asset upload",
        ),
    ] {
        require_contract_marker(preview, &marker, contract)?;
    }
    // Packaging and the receipt summary live in boundary step scripts (the
    // job only invokes them through the private-dir wrapper): the FULL/P0
    // proof follows the code there, with the same markers.
    assert_assemble_step_packages_full_and_p0(&read("scripts/ci/assemble-release-step.sh"))?;
    assert_receipt_summary_step_covers_both_receipts(&read(
        "scripts/ci/release-receipt-summary-step.sh",
    ))?;
    Ok(())
}

/// The assemble step builds both public candidates from their receipts.
fn assert_assemble_step_packages_full_and_p0(step: &str) -> Result<(), String> {
    let evidence = "\"$RUNNER_TEMP/release-evidence";
    for (marker, contract) in [
        (
            format!(
                "python3 -I scripts/package-release.py \\\n  --receipt {evidence}/receipt\" \\"
            ),
            "FULL public candidate",
        ),
        (
            format!(
                "python3 -I scripts/package-release.py \\\n  --capture-mode p0 \\\n  --receipt {evidence}/receipt-p0\" \\"
            ),
            "P0 public candidate",
        ),
    ] {
        require_contract_marker(step, &marker, contract)?;
    }
    Ok(())
}

/// The summary step loops over both receipts, FULL and P0.
fn assert_receipt_summary_step_covers_both_receipts(step: &str) -> Result<(), String> {
    let evidence = "\"$RUNNER_TEMP/release-evidence";
    require_contract_marker(
        step,
        &format!("for receipt in {evidence}/receipt\" {evidence}/receipt-p0\"; do"),
        "receipt summary over both receipts",
    )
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

/// Parser-located attach bodies for the live-discovery contract,
/// plus the production attach text for the file-wide worker-absence
/// check. Mutants clone this and replace one field.
#[derive(Clone)]
struct LiveDiscoveryBodies {
    selected: String,
    backend: String,
    prep: String,
    start_inner: String,
    dynamic_loader: String,
    dynamic_export: String,
    static_targets: String,
    tail: String,
    pair: String,
    tail_pub: String,
    base: String,
    feature: String,
    freeze: String,
    defers: String,
    read_meta: String,
    compare_meta: String,
    policy_maps: String,
    prepare_inner: String,
    production: String,
}

impl LiveDiscoveryBodies {
    fn real() -> Self {
        let body = |item| split_sources::item_inner("src/attach.rs", item).to_owned();
        Self {
            selected: body("Session::start_with_selected"),
            backend: body("Session::start_on_backend"),
            prep: body("fn prepare_session_with"),
            start_inner: body("Session::start_inner"),
            dynamic_loader: body("Session::attach_dynamic_loader"),
            dynamic_export: body("Session::attach_dynamic_export"),
            static_targets: body("Session::attach_targets"),
            tail: body("fn publish_tail_calls_with"),
            pair: body("fn publish_pair_calls_with"),
            tail_pub: body("fn publish_and_freeze_tail_calls"),
            base: body("const BASE_POLICY_MAPS"),
            feature: body("const FEATURE_POLICY_MAPS"),
            freeze: body("fn freeze_published_maps"),
            defers: body("fn defers_freeze_until_loaded"),
            read_meta: body("fn read_map_metadata"),
            compare_meta: body("fn compare_map_metadata"),
            policy_maps: body("fn validate_policy_maps"),
            prepare_inner: body("Session::prepare_inner_unlinked_with_object"),
            production: split_sources::production("src/attach.rs").to_owned(),
        }
    }
}
