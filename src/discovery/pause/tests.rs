//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/pause.rs

use super::*;
use crate::attach::DynamicExportIdentity;
use crate::attach::HooksQuiet;
use crate::discovery::engine::TerminalAuthority;
use crate::discovery::engine::session_fixture::ScriptedSession;
use crate::discovery::hooks::HookAbi;
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::loader::LoaderContextId;
use crate::fixture_guard::DieWithParent as _;
use scopekit_procfs::stat::{parse_task_start, parse_task_state};

impl PauseCoordinator {
    pub(crate) fn is_armed(&self) -> bool {
        self.armed
    }
}

include!("tests/part_001.rs");
include!("tests/part_002.rs");
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");
include!("tests/part_009.rs");
include!("tests/part_010.rs");
include!("tests/part_011.rs");
include!("tests/part_012.rs");
include!("tests/part_013.rs");
include!("tests/part_014.rs");
