#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
# Known advisories against the locked dependencies of both Cargo roots. The
# answer changes when a database changes, not when the code does, so it is
# never reused: ci runs it for every commit and package-preview before it
# builds. Needs cargo-audit, cargo-deny and the reconstructed dependencies.
set -euo pipefail
toolchain=$(cat .release-rust-version)
cargo +"$toolchain" audit
cargo +"$toolchain" deny --locked check advisories
cargo +"$toolchain" deny --locked --manifest-path crates/ebpf/Cargo.toml --config deny-ebpf.toml check advisories
