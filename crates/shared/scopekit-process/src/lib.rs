//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which process is it, has it ended, and was it there when something
//! happened: the one owner of these answers.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Weak};

mod born;
mod clock;
#[cfg(any(test, feature = "test-hook"))]
pub mod generation_probe_test;
pub mod leader_exit;
mod life;
mod numbering;
mod pidfd;
mod pin;
mod stat_readers;
mod task_stat;

#[cfg(test)]
mod born_tests;
#[cfg(test)]
mod life_tests;
#[cfg(test)]
mod pidfd_tests;
#[cfg(test)]
mod pin_tests;
#[cfg(test)]
mod proc_custody_tests;
#[cfg(test)]
mod stat_tests;
#[cfg(test)]
mod test_support;

pub use born::*;
pub use life::*;
pub use numbering::*;
pub use pidfd::*;
pub use pin::*;
pub use stat_readers::*;
pub use task_stat::*;
