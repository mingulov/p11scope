//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A made-up world that finds faults of `inventory` in seconds, without root
//! and without a kernel.
//!
//! The courses, the programs and what was true of them, and the judge are the
//! crate `p11scope-made-up-world`. Here is what is about `inventory`: the real
//! loop, the real reader of the counters, the real owner of the rows and the
//! real report get what each of their questions would have been answered at
//! that moment.
//!
//! - [`machine`]: the kernel's counters and records, the clock.
//! - [`watch`]: p11scope's own loop over that machine, and its report.
//!
//! The kernel side of p11scope is [`crate::attach::capture::world_lane`].

mod machine;
#[cfg(test)]
mod tests;
mod watch;

pub(crate) use machine::{ENDPOINTS, World};
pub(crate) use p11scope_made_up_world::Moment;
