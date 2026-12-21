//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scripted binder tests: rows, pins, cookie answers and exec records are
//! programmed, never read from the host.

use super::*;
use crate::attach::capture::{CaptureHealth, CapturePhase, ScopeCustody};
use crate::discovery::caller_registry::CallerLifecycle;
use crate::discovery::caller_registry::LauncherOrigin;
use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
use p11scope_ebpf_common::{DiscoveryRecord, ImageIdentity};
use std::collections::HashMap;
include!("native_binding_tests/part_001.rs");
include!("native_binding_tests/part_002.rs");
include!("native_binding_tests/part_003.rs");
include!("native_binding_tests/part_004.rs");
