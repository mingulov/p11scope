//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Declare the privacy-probe cfgs (`src/metered/probe.rs`) so the
//! `unexpected_cfgs` lint stays quiet under `-D warnings`. The probes
//! themselves are enabled only by `tests/privacy_wall.rs`, which
//! invokes `rustc` directly; normal builds never set these cfgs.

fn main() {
    for probe in ["field", "visits", "drive", "table"] {
        println!("cargo::rustc-check-cfg=cfg(scopekit_probe_{probe})");
    }
}
