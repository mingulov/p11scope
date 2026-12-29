//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The made-up world, for tests only: programs and a PKCS#11 library that exist
//! only here. A course says what happens; the world knows what was true, and the
//! judge compares it with what a report says. It knows nothing of p11scope: an
//! adapter in the application's tests hands the course to the real code and puts
//! the report in the words of `said`.

pub mod course;
pub mod judge;
#[cfg(test)]
mod judge_tests;
pub mod library;
pub mod programs;
pub mod said;
pub mod search;

pub use course::{Event, LIBS, Lib, Moment, PROGRAMS, Who};
pub use judge::{Fault, Kind, Shape, judge, same};
