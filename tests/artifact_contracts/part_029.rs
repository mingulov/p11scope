/// The workflow's gates that a release depends on: the offline lint and test
/// gates (with the shipped musl and P0 configurations), the release preview's
/// FULL and P0 builds and packages, and dependency preparation before the
/// first project operation. Each removal below proves that the check can fail.
#[test]
fn hosted_pipeline_keeps_the_release_and_offline_gates() {
    let ci = read(".github/workflows/ci.yml");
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
    // packaging the job proves FULL only. The receipt run is still a job
    // step; packaging moved into the assemble step script, so its removal
    // is proved against the script's own assertion.
    let p0_receipt = "scripts/build-release.sh --capture-mode p0";
    let dropped = ci.replacen(p0_receipt, "", 1);
    assert!(
        assert_release_preview_builds_full_and_p0(&dropped).is_err(),
        "removing the preview {p0_receipt:?} step must fail"
    );
    let assemble = read("scripts/ci/assemble-release-step.sh");
    let p0_package = "python3 -I scripts/package-release.py \\\n  --capture-mode p0 \\";
    let dropped_package = assemble.replacen(p0_package, "", 1);
    assert!(
        assert_assemble_step_packages_full_and_p0(&dropped_package).is_err(),
        "removing the assemble {p0_package:?} step must fail"
    );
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
}
