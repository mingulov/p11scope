// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Nested eager builtins inside a macro's output expand under
//! rustc but fail in rust-analyzer without a sysroot; the failure
//! is confined to a body expression and stays silent.

macro_rules! redacted_debug {
    ($name:ident) => {
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

pub struct ObjectHandle(u64);
redacted_debug!(ObjectHandle);

pub fn good() -> u32 {
    1
}
