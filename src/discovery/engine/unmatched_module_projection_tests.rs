//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Unmatched module-hint projection twins.
use super::*;
use std::path::PathBuf;

#[test]
fn project_capture_facts_names_module_hints_that_matched_nothing() {
    let mut engine = Engine::empty();
    engine.inputs.module_hints = vec![PathBuf::from("/nonexistent/pkcs11.so")];
    engine.project_capture_facts();
    assert_eq!(
        engine.publish.discovery.unmatched_modules,
        vec!["/nonexistent/pkcs11.so".to_string()]
    );
}

#[test]
fn project_capture_facts_omits_unmatched_modules_without_hints() {
    let mut engine = Engine::empty();
    engine.project_capture_facts();
    assert!(
        engine.publish.discovery.unmatched_modules.is_empty(),
        "no hints, no disclosure"
    );
}
