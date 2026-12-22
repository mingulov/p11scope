//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! T-L2/T-L2c native seam: the real `crates/ebpf/native/loader_gate.c` is
//! compiled for host through `loader_gate_harness.c` with stub map storage
//! and driven through admit/lookup/retire/cutover scenarios, and the real
//! `image_identity.c` ticket-query extends are driven through
//! `tests/fixtures/image-identity/ticket_query_tests.c`. Kernel facts
//! (verifier, load, attach) are proven in later stages, not here.
//! Unprivileged and permanent.
/// Shared by path with the build script and other harnesses, which use the
/// helpers this file does not call; the allowance covers only that module.
#[path = "../build_support/clang_resolve.rs"]
#[allow(dead_code)]
mod clang_resolve;
#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
include!("loader_gate_standalone/part_001.rs");
include!("loader_gate_standalone/part_002.rs");
include!("loader_gate_standalone/part_003.rs");
