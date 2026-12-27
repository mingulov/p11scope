//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Who may reach which BPF map. `map_key!("NAME")` compiles only in the home
//! of the map: the file or directory `HOMES` names. The key itself is private
//! to that home as long as it keeps the constant to itself.
//!
//! `Key::at_home` without the macro is no way round, but its refusal comes
//! late: outside a constant it compiles anywhere and panics when it runs.

use std::panic::Location;

struct Home {
    map: &'static str,
    path: &'static str,
    refusal: &'static str,
}

macro_rules! homes {
    ($($path:literal: $($map:literal)+;)+) => {
        &[$($(Home {
            map: $map,
            path: $path,
            refusal: concat!("the BPF map ", $map, " is reached only from ", $path),
        },)+)+]
    };
}

/// A map that no part of the program reaches by a key has no row; add one
/// for the first that does. A map used from two places gets an owner in
/// `bpf_maps`.
#[rustfmt::skip]
const HOMES: &[Home] = homes! {
    "src/bpf_maps/call_starts": "START" "OBJECT_START";
    "src/bpf_maps/config": "CONFIG";
    "src/bpf_maps/count_only": "SLOT_COUNT_ONLY";
    "src/bpf_maps/counter_banks": "COUNTER_BANKS";
    "src/bpf_maps/counters": "COUNTERS" "EVIDENCE" "PRODUCED" "STATS" "USAGE";
    "src/bpf_maps/descriptors": "DESCRIPTORS";
    "src/bpf_maps/identity_controls": "COOKIE_CTL" "IMAGE_BANK_SELECT" "LOADER_GATE_CTL" "OWNER_CTL" "ROOT_CTL" "TASK_COOKIE";
    "src/bpf_maps/instance": "INSTANCE_GEN" "JOURNAL_MARKER_CTL";
    "src/bpf_maps/rings": "EVENTS" "DISCOVERY";
    "src/bpf_maps/scope_bitmap": "scope_bitmap";
    "src/bpf_maps/scope_filter": "PID_FILTER" "PID_START_TICK";
    "src/attach/counter_banks": "COUNTER_BANK_COMMIT" "COUNTER_BANK_META";
    "src/attach/identity_iter": "config";
    "src/attach/image_query": "IMAGE_QUERY_CTL" "IMAGE_QUERY_REQUESTS";
    "src/attach/instance": "G_EPOCH" "INSTANCE_CALIB" "INSTANCE_COUNT" "PROC_EPOCH" "SHARER_NOTES" "SLOT_FILE" "UNMARKED_SHARER" "WATCHED_FILES";
    "src/attach/inventory": "USAGE_CONFIG";
    "src/attach/inventory/activation": "INFO" "INFO_EVIDENCE" "INFO_KIND" "INFO_LIVE" "INFO_START" "USAGE_EVIDENCE";
    "src/attach/inventory/callers": "CALLER_EVIDENCE" "CALLER_USE" "ENDPOINT_OBJECT";
    "src/attach/load/identity_maps": "ROOT_AFFILIATION";
    "src/attach/member_stop": "MS_ANSWER" "MS_CFG" "MS_CGROUP" "MS_CLEARED" "MS_COUNTS" "MS_STOPS";
    "src/attach/object_stop": "EVIDENCE_START" "JOURNAL_START";
    "src/attach/prearm_witness": "PW_CALIB" "PW_CFG" "PW_STATE" "PW_WATCHED";
    "src/attach/probes_single": "SLOT_OBJECT";
    "src/attach/selected_detailed": "INV_BASELINE_CT" "INV_BASELINE_RQ" "SELECTED_BCTL" "SELECTED_DETAIL" "SELECTED_DSTATE";
    "src/attach/session": "JOURNAL_CLASSES";
    "src/attach/snapshot": "ASYNC_FUNCTIONS" "ATTR_BOOL_BITS" "COOKIE_CTL_B" "OBJECT_DESCRIPTORS" "OBJECT_ZERO" "PAIR_CALLS" "STACK_GUARD" "TAIL_CALLS";
    "src/attach/stop_gate": "STOP_GATE";
    "src/discovery/loader_gate": "LOADER_GATE" "LOADER_GATE_ACK";
    "src/discovery/pause": "PAUSE_PIDS";
    "src/metrics": "COUNTER_BANK_FAULT" "COUNTER_HEALTH" "INTERNAL" "RV_COUNTS";
    "src/scope": "CGROUP_FILTER";
    "src/shapes": "MECH_SHAPE";
};

/// The right to reach one map of the loaded object.
#[derive(Clone, Copy)]
pub(crate) struct Key(&'static str);

impl Key {
    /// Refuses a map whose home is not the calling file, which the compiler
    /// itself names. `map_key!` runs this while compiling. A plain call
    /// compiles anywhere and panics when it runs, so use the macro.
    #[track_caller]
    pub(crate) const fn at_home(map: &'static str) -> Self {
        let caller = Location::caller().file().as_bytes();
        let mut row = 0;
        while row < HOMES.len() {
            let home = &HOMES[row];
            if same(home.map.as_bytes(), map.as_bytes(), 0) && map.len() == home.map.len() {
                assert!(within(caller, home.path.as_bytes()), "{}", home.refusal);
                return Self(map);
            }
            row += 1;
        }
        panic!("this BPF map has no home in src/bpf_maps/keys.rs")
    }

    pub(crate) const fn name(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for Key {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.pad(self.0)
    }
}

/// Whether `part` stands in `text` at `at`.
const fn same(text: &[u8], part: &[u8], at: usize) -> bool {
    if at + part.len() > text.len() {
        return false;
    }
    let mut index = 0;
    while index < part.len() {
        if text[at + index] != part[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `file` is `path` with `.rs` or lies in the directory `path`. A
/// build may put its own directories before `src/`.
const fn within(file: &[u8], path: &[u8]) -> bool {
    let mut at = 0;
    while at < file.len() {
        let end = at + path.len();
        if (at == 0 || file[at - 1] == b'/')
            && same(file, path, at)
            && (same(file, b".rs", end) || same(file, b"/", end))
        {
            return true;
        }
        at += 1;
    }
    false
}

/// The key of a map, in its home only. A named constant, because `cargo check`
/// and clippy leave a `const` block in a function to the full build.
macro_rules! map_key {
    ($name:literal) => {{
        const KEY: $crate::bpf_maps::keys::Key = $crate::bpf_maps::keys::Key::at_home($name);
        KEY
    }};
}
pub(crate) use map_key;

#[cfg(test)]
mod tests {
    use super::*;

    /// `map_key!` runs the same call while compiling, where the refusal is
    /// the compiler's error.
    #[test]
    fn a_key_is_refused_outside_the_home_of_its_map() {
        let refusal = |map: &'static str| {
            let refused = std::panic::catch_unwind(|| Key::at_home(map)).err();
            *refused.unwrap().downcast::<String>().unwrap()
        };
        assert_eq!(
            refusal("CONFIG"),
            "the BPF map CONFIG is reached only from src/bpf_maps/config"
        );
    }

    #[test]
    fn a_home_is_a_file_or_a_directory_wherever_the_build_puts_it() {
        let home = b"src/attach/snapshot";
        for file in [
            "src/attach/snapshot.rs",
            "src/attach/snapshot/publish.rs",
            "/build/p11scope/src/attach/snapshot.rs",
        ] {
            assert!(within(file.as_bytes(), home), "{file}");
        }
        for file in [
            "src/attach/snapshots.rs",
            "src/attach.rs",
            "other_src/attach/snapshot.rs",
        ] {
            assert!(!within(file.as_bytes(), home), "{file}");
        }
    }

    #[test]
    fn every_map_has_one_home() {
        let names: std::collections::BTreeSet<_> = HOMES.iter().map(|home| home.map).collect();
        assert_eq!(names.len(), HOMES.len());
    }
}
