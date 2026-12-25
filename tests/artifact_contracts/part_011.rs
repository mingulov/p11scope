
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
