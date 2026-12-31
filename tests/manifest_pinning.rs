//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
use p11scope::discovery::refresh_queue::RetirementProof;
use p11scope::discovery::scan::{CaptureWorkBudget, ScanLimits};
use p11scope::manifest_input::{MAX_MANIFEST_BYTES, read_manifest};
use p11scope::process::{MountNamespaceId, ProcessView, ProcessViewId};
use p11scope_manifest::identity::{IdentityKind, ObjectIdentity};
use p11scope_manifest::manifest::*;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use support::DieWithParent as _;
#[allow(dead_code)]
mod support;
include!("manifest_pinning/part_001.rs");

#[path = "../src/test_support/runtime_manifest.rs"]
mod runtime_manifest;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("manifest_pinning/part_002.rs");

/// The initial plan of manifests alone.
fn manifest_plan(
    manifests: &[Manifest],
    pins: &p11scope::discovery::identity::PinnedObjects,
) -> p11scope::plan::AttachPlan {
    p11scope::plan::build_from_sources_for_policy_scoped(
        &[],
        manifests,
        pins,
        p11scope::plan::AdmissionPolicy::detailed(),
        p11scope::plan::AdmissionScope::Named,
    )
}
include!("manifest_pinning/part_003.rs");
include!("manifest_pinning/part_004.rs");
include!("manifest_pinning/part_005.rs");
