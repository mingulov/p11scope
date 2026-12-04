//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Twin tests for `split_sources` (v0.7.3 wave 1, step 1.1a).
//!
//! One test per swapped target file and per cut form, asserting the helper
//! returns exactly what the old expression returned. The integrator deletes
//! this file in its own commit right before the first tests-out commit;
//! after a split the two sides differ by design.

use super::split_sources;

#[test]
fn twin_read_scan_via_include() {
    let old = include_str!("../discovery/scan.rs");
    let new = split_sources::read("src/discovery/scan.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_scan_via_fs() {
    let old = std::fs::read_to_string("src/discovery/scan.rs").expect("read scan.rs");
    let new = split_sources::read("src/discovery/scan.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_attach() {
    let old = std::fs::read_to_string("src/attach.rs").expect("read attach.rs");
    let new = split_sources::read("src/attach.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_engine() {
    let old = std::fs::read_to_string("src/discovery/engine.rs").expect("read engine.rs");
    let new = split_sources::read("src/discovery/engine.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_run() {
    let old = std::fs::read_to_string("src/run.rs").expect("read run.rs");
    let new = split_sources::read("src/run.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_semantic_capture() {
    let old =
        std::fs::read_to_string("src/semantic_capture.rs").expect("read semantic_capture.rs");
    let new = split_sources::read("src/semantic_capture.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_instance_input() {
    let old = std::fs::read_to_string("src/discovery/caller_registry/instance_input.rs")
        .expect("read instance_input.rs");
    let new = split_sources::read("src/discovery/caller_registry/instance_input.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_events() {
    let old = std::fs::read_to_string("src/events.rs").expect("read events.rs");
    let new = split_sources::read("src/events.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_coordinator_semantics() {
    let old = std::fs::read_to_string("src/discovery/inventory_coordinator/semantics.rs")
        .expect("read coordinator semantics.rs");
    let new = split_sources::read("src/discovery/inventory_coordinator/semantics.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_pause() {
    let old =
        std::fs::read_to_string("src/discovery/pause.rs").expect("read pause.rs");
    let new = split_sources::read("src/discovery/pause.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_doctor() {
    let old = std::fs::read_to_string("src/doctor.rs").expect("read doctor.rs");
    let new = split_sources::read("src/doctor.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_render() {
    let old = std::fs::read_to_string("src/render.rs").expect("read render.rs");
    let new = split_sources::read("src/render.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_read_output() {
    let old = std::fs::read_to_string("src/output.rs").expect("read output.rs");
    let new = split_sources::read("src/output.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_production_engine() {
    let source =
        std::fs::read_to_string("src/discovery/engine.rs").expect("read engine.rs");
    let old = source
        .split_once("pub(crate) mod tests")
        .expect("engine.rs must have a test module")
        .0;
    let new = split_sources::production("src/discovery/engine.rs");
    assert_eq!(new, old);
}

#[test]
fn twin_item_doctor_capability_tier() {
    let source = std::fs::read_to_string("src/doctor.rs").expect("read doctor.rs");
    let tier = source
        .split_once("fn capability_tier(")
        .expect("doctor.rs must define capability_tier")
        .1;
    let old = tier.split_once("\nfn ").map_or(tier, |(body, _)| body);
    let new = split_sources::item_body("src/doctor.rs", "fn capability_tier(");
    assert_eq!(new, old);
}
