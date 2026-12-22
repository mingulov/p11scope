//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Z2 retained thread-member custody twins: mint/validate/selector plus every
//! refusal (foreign group, independent Arc, changed birth, exits, permission,
//! missing pidfd, deadline, headroom, FD exhaustion, exec, mid-proof).

use super::{RetainedGroupMember, ValidatedMemberSelector};
use crate::discovery::caller_registry;
use crate::discovery::scan::{CaptureWorkBudget, WORK_CEILING_REASON};
use crate::discovery::sweep_attribution::{FD_RESOURCE_REASON, SegmentPolicy};
use crate::fixture_guard::DieWithParent as _;
use crate::process::{PidPin, generation_gone, process_is_zombie};
use scopekit_hostenv::lease::ReservationOwner;
use std::cell::RefCell;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
include!("retained_member_tests/part_001.rs");
include!("retained_member_tests/part_002.rs");
