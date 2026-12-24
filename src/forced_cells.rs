//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Faults forced on a running capture and judged against what really
//! happened: the calls made stand in the report's rows or in a gap that
//! names them, and no call is given to the wrong program.
//!
//! `disturb` forces the fault and `truth` says what was called; neither knows
//! anything of PKCS#11. `pkcs11` holds the library, the program that calls
//! it, the capture and its report.

mod burst_at_end;
mod disturb;
mod file_change;
mod moving_mapping;
mod pkcs11;
mod skipped_hook;
mod truth;
