//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Name the BPF target cfg for host builds so a native aarch64 host
//! compiles the same `bpf_target_arch` arms the BPF objects use (the
//! parent build passes the cfg explicitly only to the child BPF
//! cargo invocation). An x86-64 host keeps the base invocation: no
//! cfg is emitted, so the SysV arms are the default exactly as
//! before. The BPF target itself (`bpfel-unknown-none`) never emits:
//! its arch cfg arrives through the parent's encoded rustflags.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").ok().as_deref() == Some("aarch64") {
        println!("cargo:rustc-cfg=bpf_target_arch=\"aarch64\"");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
