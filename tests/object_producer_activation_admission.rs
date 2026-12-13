//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Admission-result checks for the H7 object slice, extracted from
//! `tests/object_producer_activation.rs` as its own binary: the result carries
//! the private validated tail with no public object projection.

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;

/// The admission-result check over parser-located bodies: the struct
/// carries the private tail and no impl block projects it publicly.
fn check_admission_result(struct_body: &str, impl_bodies: &[&str]) -> Result<(), String> {
    if !struct_body.contains("Option<ValidatedObjectCall>") {
        return Err("the admission result must carry the private tail".into());
    }
    for marker in [
        "pub fn objects",
        "pub fn object_ids",
        "pub fn birth",
        "pub fn destruction",
        "pub fn key_use",
        "object_ids",
        "key_use_labels",
    ] {
        if struct_body.contains(marker) {
            return Err(format!("the admission result must not project {marker}"));
        }
        for impl_body in impl_bodies {
            if impl_body.contains(marker) {
                return Err(format!("the admission result must not project {marker}"));
            }
        }
    }
    Ok(())
}

fn write_fixture_file(dir: &tempfile::TempDir, rel: &str, text: &str) {
    let path = dir.path().join(rel);
    std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dirs");
    std::fs::write(&path, text).expect("fixture writes");
}

/// Killing fixture: a public object projection sits in the impl
/// block while the struct carries the tail.
#[test]
fn admission_check_rejects_projection_in_impl() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "pub(crate) struct AdmittedInstanceCall {\n    tail: Option<ValidatedObjectCall>,\n}\n\nimpl AdmittedInstanceCall {\n    pub fn objects(&self) {}\n}\n\nenum InstanceScope {\n}\n",
    );
    let struct_body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "struct AdmittedInstanceCall");
    let impl_body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "impl AdmittedInstanceCall");
    assert!(check_admission_result(&struct_body, &[&impl_body]).is_err());
}

/// Killing fixture: the private tail sits in a later item while the
/// struct body is empty.
#[test]
fn admission_check_rejects_tail_outside_struct() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "pub(crate) struct AdmittedInstanceCall {\n}\n\nimpl AdmittedInstanceCall {\n}\n\nfn innocent_later_item() {\n    let _: Option<ValidatedObjectCall> = None;\n}\n\nenum InstanceScope {\n}\n",
    );
    let struct_body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "struct AdmittedInstanceCall");
    let impl_body =
        split_sources::item_inner_at(dir.path(), "src/fx.rs", "impl AdmittedInstanceCall");
    assert!(check_admission_result(&struct_body, &[&impl_body]).is_err());
}

/// H7 publishes no object arrays, IDs, birth/destruction or key-use
/// labels: the admission result carries the tail privately with no
/// public object projection.
#[test]
fn object_producer_public_surface_has_no_object_labels() {
    // Coverage: the adapter read covers split children, not just the residual root.
    let closure = split_sources::read("src/discovery/caller_registry/instance_input.rs");
    assert!(
        closure.contains("fn apply_instance"),
        "adapter read covers split children, not just the residual root"
    );
    // Existence: the admission result carries the tail.
    let struct_body = split_sources::item_inner(
        "src/discovery/caller_registry/instance_input.rs",
        "struct AdmittedInstanceCall",
    );
    // Absence: no public object projection on the result, in any impl
    // block of the type.
    let impls: Vec<String> =
        split_sources::items_in("src/discovery/caller_registry/instance_input.rs")
            .into_iter()
            .filter(|item| item.kind == "impl" && item.name == "AdmittedInstanceCall")
            .map(|item| item.body)
            .collect();
    assert!(!impls.is_empty(), "the admission result has impl blocks");
    let impl_refs: Vec<&str> = impls.iter().map(String::as_str).collect();
    check_admission_result(struct_body, &impl_refs).unwrap();
}
