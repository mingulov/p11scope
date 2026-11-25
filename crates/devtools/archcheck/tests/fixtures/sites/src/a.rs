// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture call sites (sites_finds_calls).

pub fn load(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_default()
}

pub fn load_text(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

pub fn wait_for(handle: std::thread::JoinHandle<u32>) -> u32 {
    handle.join().unwrap_or(0)
}

pub fn embedded() -> &'static str {
    include_str!("a.rs")
}

pub fn checked(path: &str) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap_or_default();
    assert_eq!(
        bytes.len(),
        std::fs::read(path).unwrap_or_default().len()
    );
    bytes
}

pub fn nested_macro() -> usize {
    format!("{}", include_str!("b.rs")).len()
}
