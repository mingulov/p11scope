//! SPDX-License-Identifier: GPL-2.0-only
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Name the BPF target cfg for direct host builds of the BPF crate
//! (its own workspace checks), mirroring `ebpf-common/build.rs`: a
//! native aarch64 host compiles the ARM register arms, every other
//! host keeps the SysV default. The observer's child BPF invocation
//! carries the cfg explicitly through encoded rustflags instead.

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").ok().as_deref() == Some("aarch64") {
        println!("cargo:rustc-cfg=bpf_target_arch=\"aarch64\"");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
