//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared words and number types: each has one definition here and the
//! application re-exports it where it was declared before. No I/O.

mod coverage;
mod deferral;
mod refusal;
mod view;

pub use self::coverage::{CoverageNote, UnknownReason};
pub use self::deferral::DeferredReason;
pub use self::refusal::{AttachRefusalClass, RefusalKind};
pub use self::view::{ProcessViewId, RetiredId, ViewIdAllocator};
