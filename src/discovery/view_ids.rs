//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The view-ID allocator lives in the model crate. The shipped engine still
//! allocates through its own fields; `view_ids/differential.rs` checks the two
//! against each other until the view table takes the allocator over.

pub(crate) use p11scope_model::ViewIdAllocator;

#[cfg(test)]
mod tests {
    /// The allocator's refusal-text tests assume this ceiling.
    #[test]
    fn scan_ceiling_is_the_pinned_one() {
        assert_eq!(crate::discovery::engine::MAX_SCAN_PIDS, 1024);
    }
}
