//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The one reading of an on/off build switch, shared by `build.rs` and the
//! tests that derive what a build should hold (they include this file by path).
//! A word the build does not know stops it: a misspelt switch must never
//! produce an ordinary build that looks like the one asked for.

use std::ffi::OsStr;

/// `None` when unset, else whether the switch is on. `true` is a second word
/// for on only where `true_is_on` says so (the small-capacity switches).
pub fn parse(name: &str, value: Option<&OsStr>, true_is_on: bool) -> Option<bool> {
    match value?.to_str() {
        Some("0") => Some(false),
        Some("1") => Some(true),
        Some("true") if true_is_on => Some(true),
        _ if true_is_on => panic!("{name} must be unset, 0, 1 or true"),
        _ => panic!("{name} must be unset, 0 or 1"),
    }
}

/// Read a switch in the build script. The rerun line goes with the read, so a
/// changed switch can never ship the objects of the previous one.
pub fn switch(name: &str) -> Option<bool> {
    println!("cargo:rerun-if-env-changed={name}");
    parse(name, std::env::var_os(name).as_deref(), false)
}

/// A small-capacity switch: off unless set.
pub fn small_switch(name: &str) -> bool {
    println!("cargo:rerun-if-env-changed={name}");
    parse(name, std::env::var_os(name).as_deref(), true) == Some(true)
}
