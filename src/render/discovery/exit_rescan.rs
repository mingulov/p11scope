//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render/discovery.rs

use super::*;

/// Counts behind the "process exited during its memory re-scan" skip:
/// proven-exited processes whose failed re-scan owes a record, their
/// captured PKCS#11 calls (`None` when any one count is unknown), and a
/// bounded per-process list (pid order) with its overflow count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitRescanEvidence {
    pub processes: u64,
    pub calls: Option<u64>,
    pub list: Vec<ExitRescanEntry>,
    pub list_dropped: u64,
}
impl Default for ExitRescanEvidence {
    fn default() -> Self {
        Self {
            processes: 0,
            calls: Some(0),
            list: Vec::new(),
            list_dropped: 0,
        }
    }
}

/// One process of [`ExitRescanEvidence::list`]: pid and `/proc` start
/// time from the view's admission pin; an executable path only when one
/// was sampled at a memory scan start while the group was live — never
/// read from the exiting process, and never `comm` or a command line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitRescanEntry {
    pub pid: u32,
    /// Clock ticks since boot, `null` when unreadable at admission.
    pub start_time: Option<u64>,
    /// The executable path sampled at a live scan start, or `null`.
    pub executable: Option<String>,
    /// Why `executable` is `null`; absent when it is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_unknown: Option<&'static str>,
    /// Captured PKCS#11 calls, `null` when the count is unknown.
    pub calls: Option<u64>,
    /// A provider mapping the process held had no attached table, its
    /// listing was incomplete, or it may have mapped one after its scan:
    /// `calls` may undercount.
    pub unscanned_mapping: bool,
}

/// Most entries `exit_rescan_list` publishes; the rest are counted in
/// `exit_rescan_list_dropped`.
pub(crate) const EXIT_RESCAN_LIST_LIMIT: usize = 16;
/// Default-text entries before "+N more" (`-v` shows every entry).
pub(in crate::render) const EXIT_RESCAN_CONCISE_LIMIT: usize = 3;
/// `executable_unknown`: the view never sampled its executable while
/// the group was live (its first scan already found it in its final exit).
pub(crate) const EXIT_RESCAN_EXECUTABLE_NOT_RETAINED: &str = "not_retained";
/// `executable_unknown`: every sample of `/proc/<pid>/exe` while the
/// group was live failed or lost its generation.
pub(crate) const EXIT_RESCAN_EXECUTABLE_UNREADABLE: &str = "unreadable";
/// The public reason of an exit-rescan record.
pub(crate) const EXIT_RESCAN_PUBLIC_REASON: &str = "process exited during its memory re-scan";
/// The public reason of a held process never proven exited by capture
/// end: it keeps the capture-wide memory latch, named.
pub(crate) const EXIT_RESCAN_UNPROVEN_PUBLIC_REASON: &str = "exit not proven at capture end";

/// Inserts the exit-rescan counts into an evidence object, only when a
/// record is owed (absent otherwise, so documents without one keep their
/// exact key set).
pub(in crate::render) fn insert_exit_rescan_counts(
    object: &mut serde_json::Map<String, serde_json::Value>,
    ev: &Evidence,
) {
    if ev.exit_rescans.processes == 0 {
        return;
    }
    object.insert(
        "exit_rescan_processes".into(),
        ev.exit_rescans.processes.into(),
    );
    object.insert(
        "exit_rescan_calls".into(),
        ev.exit_rescans
            .calls
            .map_or(serde_json::Value::Null, Into::into),
    );
    object.insert(
        "exit_rescan_list".into(),
        serde_json::to_value(&ev.exit_rescans.list).expect("exit-rescan list serializes"),
    );
    object.insert(
        "exit_rescan_list_dropped".into(),
        ev.exit_rescans.list_dropped.into(),
    );
}
