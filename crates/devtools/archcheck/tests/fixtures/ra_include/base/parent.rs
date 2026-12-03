// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Two `include!`-bearing inline modules (Devin fix3-1 shape).

mod one {
    include!("one.rs");
}

mod two {
    include!("two.rs");
}
