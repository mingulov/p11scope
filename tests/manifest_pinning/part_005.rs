
#[test]
fn a_failed_hash_attempt_still_consumes_the_capture_budget() {
    use p11scope::discovery::scan::{ScanLimits, ScannedModule};

    let dir = tmpdir("failed-hash-budget");
    let valid = cc_so(&dir, "valid-budget", "int exported(void) { return 0; }");
    let invalid = dir.join("invalid-budget.so");
    let mut bytes = std::fs::read(&valid).unwrap();
    bytes[..4].copy_from_slice(b"NOPE");
    std::fs::write(&invalid, bytes).unwrap();
    let len = std::fs::metadata(&valid).unwrap().len();
    assert_eq!(len, std::fs::metadata(&invalid).unwrap().len());
    let module = |path: &Path| ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: ProcessViewId::for_test(0),
        mount_namespace: current_mount_namespace(),
        key: manifest_key(path),
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let limits = ScanLimits {
        per_object_bytes: len,
        total_bytes: len,
    };
    let mut budget = CaptureWorkBudget::new(limits);
    let (_, failed) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module(&invalid)],
        &mut budget,
    )
    .unwrap();
    assert_eq!(failed.len(), 1, "the invalid ELF must fail after its read");
    let (retry, skipped) = p11scope::discovery::identity::pin_scanned_objects(
        std::process::id(),
        &[module(&valid)],
        &mut budget,
    )
    .unwrap();
    assert_eq!(
        retry.pinned().count(),
        0,
        "a retry cannot regain spent bytes"
    );
    assert!(
        skipped
            .iter()
            .any(|skip| skip.reason.contains("capture attempted-I/O ceiling")),
        "the shared budget exhaustion must be explicit: {skipped:?}"
    );
}
