//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Source sentinels shared with a standalone, dependency-free regression seam.
include!("transport_boundaries/part_001.rs");

#[cfg(test)]
mod tests {
    include!("transport_boundaries/part_002.rs");
    include!("transport_boundaries/part_003.rs");
}
