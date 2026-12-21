
#[test]
fn semantic_trace_v1_private_state_topology_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_topology.py");
    let output = Command::new("/usr/bin/python3")
        .args([
            "-I",
            test.to_str().expect("semantic topology test path is UTF-8"),
            "SemanticTraceTopologyTests.test_initial_copied_and_shared_state",
            "SemanticTraceTopologyTests.test_shared_mutations_follow_ownership_topology",
            "SemanticTraceTopologyTests.test_fork_and_dup2_semantics",
            "SemanticTraceTopologyTests.test_invalid_operations_are_atomic",
        ])
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run receipt semantic topology tests through /usr/bin/python3");
    assert!(
        output.status.success(),
        "BS2b semantic state topology contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn semantic_trace_v1_private_exec_event_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_exec.py");
    let output = Command::new("/usr/bin/python3")
        .args([
            "-I",
            test.to_str().expect("semantic exec test path is UTF-8"),
            "SemanticTraceExecTests.test_exec_replaces_private_state_and_preserves_identity",
            "SemanticTraceExecTests.test_post_exec_fd_and_vm_mutations_follow_new_ownership",
            "SemanticTraceExecTests.test_post_exec_fs_mutations_follow_existing_shared_ownership",
            "SemanticTraceExecTests.test_post_exec_closes_do_not_cross_fd_tables",
            "SemanticTraceExecTests.test_mapping_boundaries_are_accepted",
            "SemanticTraceExecTests.test_task_and_thread_group_rejections_are_atomic",
            "SemanticTraceExecTests.test_fd_table_rejections_are_atomic",
            "SemanticTraceExecTests.test_mapping_rejections_are_atomic",
        ])
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run receipt semantic exec tests through /usr/bin/python3");
    assert!(
        output.status.success(),
        "BS2b semantic exec-event contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn semantic_trace_v1_private_syscall_lifecycle_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_syscall.py");
    let output = Command::new("/usr/bin/python3")
        .args([
            "-I",
            test.to_str()
                .expect("semantic syscall lifecycle test path is UTF-8"),
            "SemanticTraceSyscallTests.test_invalid_begin_tid",
            "SemanticTraceSyscallTests.test_invalid_finish_tid",
            "SemanticTraceSyscallTests.test_operation_shape_name_category_and_arguments_validation",
            "SemanticTraceSyscallTests.test_u64_argument_boundaries",
            "SemanticTraceSyscallTests.test_duplicate_begin_is_atomic",
            "SemanticTraceSyscallTests.test_category_restart_preserves_pending_and_topology",
            "SemanticTraceSyscallTests.test_pure_completion_clears_only_matching_pending",
            "SemanticTraceSyscallTests.test_product_completion_is_refused",
            "SemanticTraceSyscallTests.test_invalid_orphan_and_duplicate_finish",
        ])
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run receipt semantic syscall lifecycle tests through /usr/bin/python3");
    assert!(
        output.status.success(),
        "BS2b semantic syscall lifecycle contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
#[test]
fn semantic_trace_v1_private_open_description_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_open_description.py");
    let selectors = [
        "SemanticTraceOpenDescriptionTests.test_open_alias_exec_close_identity",
        "SemanticTraceOpenDescriptionTests.test_local_pair_topology_and_io",
        "SemanticTraceOpenDescriptionTests.test_malformed_pair_descriptions",
        "SemanticTraceOpenDescriptionTests.test_pair_io_malformed_table",
        "SemanticTraceOpenDescriptionTests.test_offset_boundaries",
        "SemanticTraceOpenDescriptionTests.test_directory_io_rejection",
        "SemanticTraceOpenDescriptionTests.test_open_argument_validation",
        "SemanticTraceOpenDescriptionTests.test_pair_argument_validation",
        "SemanticTraceOpenDescriptionTests.test_malformed_tables_and_unrelated_entries",
        "SemanticTraceOpenDescriptionTests.test_io_tid_fd_validation",
        "SemanticTraceOpenDescriptionTests.test_io_direction_validation",
        "SemanticTraceOpenDescriptionTests.test_io_count_validation",
        "SemanticTraceOpenDescriptionTests.test_io_position_validation",
        "SemanticTraceOpenDescriptionTests.test_malformed_regular_description",
        "SemanticTraceOpenDescriptionTests.test_regular_access_mismatch",
        "SemanticTraceOpenDescriptionTests.test_legacy_opaque_io_rejection",
        "SemanticTraceOpenDescriptionTests.test_dup2_same_fd_and_close",
        "SemanticTraceOpenDescriptionTests.test_dup2_fd_validation",
        "SemanticTraceOpenDescriptionTests.test_dup2_tid_validation",
        "SemanticTraceOpenDescriptionTests.test_close_tid_fd_validation",
        "SemanticTraceOpenDescriptionTests.test_legacy_opaque_topology",
    ];
    let output = Command::new("/usr/bin/python3")
        .arg("-I")
        .arg(&test)
        .args(selectors)
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run receipt semantic open-description tests through /usr/bin/python3");
    assert!(
        output.status.success(),
        "BS2b semantic open-description contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Ran 21 tests"),
        "BS2b semantic open-description runner did not execute exactly 21 tests: {stderr}"
    );
    assert_eq!(
        output.stdout, b"open-description-families=21 rejections=207\n",
        "BS2b semantic open-description inventory did not complete"
    );
}

#[test]
fn semantic_trace_v1_private_dup2_outcome_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_dup2.py");
    let output = Command::new("/usr/bin/python3")
        .args([
            "-I",
            test.to_str()
                .expect("semantic dup2 outcome test path is UTF-8"),
            "SemanticTraceDup2Tests.test_success_failure_and_restart_outcomes",
            "SemanticTraceDup2Tests.test_operation_and_argument_validation",
            "SemanticTraceDup2Tests.test_result_errno_and_source_validation",
            "SemanticTraceDup2Tests.test_malformed_tables_and_invalid_tids",
            "SemanticTraceDup2Tests.test_orphan_and_duplicate_completion",
            "SemanticTraceDup2Tests.test_legacy_opaque_descriptions",
        ])
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run receipt semantic dup2 outcome tests through /usr/bin/python3");
    assert!(
        output.status.success(),
        "BS2b semantic dup2 outcome contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn semantic_trace_v1_private_dup_outcome_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_dup.py");
    let selectors = [
        "SemanticTraceDupTests.test_success_failure_and_restart_outcomes",
        "SemanticTraceDupTests.test_result_and_pending_validation",
        "SemanticTraceDupTests.test_argument_boundaries_and_validation",
        "SemanticTraceDupTests.test_malformed_tables_and_legacy_topology",
        "SemanticTraceDupTests.test_invalid_tids_and_completion_lifecycle",
        "SemanticTraceDupTests.test_private_slice_exports_no_runner",
    ];
    for selector in selectors {
        let output = Command::new("/usr/bin/python3")
            .args([
                "-I",
                test.to_str().expect("test path is UTF-8"),
                "-v",
                selector,
            ])
            .current_dir(repo)
            .env_clear()
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
            .expect("run BS2b semantic dup-outcome contract");
        assert!(
            output.status.success(),
            "BS2b semantic dup-outcome selector {selector} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn semantic_trace_v1_private_fd_table_mutator_admission_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_fd_table_mutator.py");
    let selectors = [
        "SemanticTraceFdTableMutatorTests.test_first_valid_admission",
        "SemanticTraceFdTableMutatorTests.test_retry_contention_and_copied_table",
        "SemanticTraceFdTableMutatorTests.test_invalid_admission_tids",
        "SemanticTraceFdTableMutatorTests.test_malformed_owner_collection_and_entry",
        "SemanticTraceFdTableMutatorTests.test_malformed_owner_tids",
        "SemanticTraceFdTableMutatorTests.test_malformed_owner_table_types",
        "SemanticTraceFdTableMutatorTests.test_malformed_unrelated_owner_tables",
        "SemanticTraceFdTableMutatorTests.test_duplicate_and_stale_owner_identities",
        "SemanticTraceFdTableMutatorTests.test_malformed_stored_dup_operations",
        "SemanticTraceFdTableMutatorTests.test_malformed_stored_dup2_operations",
        "SemanticTraceFdTableMutatorTests.test_malformed_unowned_pending_shape",
        "SemanticTraceFdTableMutatorTests.test_pending_endpoint_validation",
        "SemanticTraceFdTableMutatorTests.test_pending_raw_argument_validation",
        "SemanticTraceFdTableMutatorTests.test_canonical_endpoint_boundaries",
        "SemanticTraceFdTableMutatorTests.test_terminal_requires_owner",
        "SemanticTraceFdTableMutatorTests.test_malformed_terminal_and_stale_topology",
        "SemanticTraceFdTableMutatorTests.test_terminal_release_and_alias_admission",
        "SemanticTraceFdTableMutatorTests.test_restart_then_terminal_release",
        "SemanticTraceFdTableMutatorTests.test_distinct_owner_completion_isolation",
        "SemanticTraceFdTableMutatorTests.test_later_index_dup2_cleanup",
        "SemanticTraceFdTableMutatorTests.test_later_index_dup_cleanup",
        "SemanticTraceFdTableMutatorTests.test_private_slice_exports_no_runner",
    ];
    let output = Command::new("/usr/bin/python3")
        .arg("-I")
        .arg(&test)
        .args(selectors)
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run receipt FD-table-mutator tests through /usr/bin/python3");
    assert!(
        output.status.success(),
        "BS2b FD-table-mutator contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Ran 22 tests"),
        "FD-table-mutator runner did not execute exactly 22 tests: {stderr}"
    );
    assert_eq!(
        output.stdout, b"fd-mutator-families=22 rejections=265\n",
        "FD-table-mutator inventory did not complete"
    );
}

#[test]
fn semantic_trace_v1_private_close_outcome_contracts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let test = repo.join("tests/python/test_receipt_semantic_close.py");
    let output = Command::new("/usr/bin/python3")
        .args([
            "-I",
            test.to_str()
                .expect("semantic close outcome test path is UTF-8"),
            "SemanticTraceCloseTests.test_admission_contracts",
            "SemanticTraceCloseTests.test_stored_malformed_close_blocks_existing_handlers",
            "SemanticTraceCloseTests.test_terminal_outcomes_and_invalid_pairs",
            "SemanticTraceCloseTests.test_close_effects_preserve_aliases_mappings_and_restart",
            "SemanticTraceCloseTests.test_unrelated_owner_validation",
            "SemanticTraceCloseTests.test_later_owner_index_cleanup",
            "SemanticTraceCloseTests.test_private_slice_exports_no_runner",
        ])
        .current_dir(repo)
        .env_clear()
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run receipt semantic close outcome tests through /usr/bin/python3");
    assert!(
        output.status.success(),
        "BS2b semantic close outcome contract failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
