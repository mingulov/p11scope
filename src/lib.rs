//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! p11scope — non-interposing PKCS#11 observer (eBPF uprobes).

#![cfg_attr(not(test), deny(clippy::disallowed_methods, clippy::disallowed_macros))]

/// Crate-wide, non-panicking `eprintln!`/`eprint!` (HIGH-4). The Rust
/// runtime ignores SIGPIPE, so std's macros panic on EPIPE, and stderr is
/// commonly a pipe whose reader can die first (`2>&1 | tee cap.log`, then
/// Ctrl-C kills `tee`). A panic there would unwind past an unpublished
/// report (lost) and SIGKILL a `run` child instead of settling it, all for
/// a diagnostic nobody can read. These definitions come before every
/// `mod`, so their textual scope shadows std's macros throughout the
/// library; a failed diagnostic write is dropped. Test builds keep std's
/// macros so libtest still captures test output.
///
/// Bounded (v070-stderr-stall): both macros route through the no-wait
/// diagnostic sink instead of blocking writes, so a full pipe or stalled
/// terminal sheds the line instead of parking the capture thread before
/// its readiness line. Bytes on a healthy stderr are unchanged.
#[cfg(not(test))]
#[allow(unused_macros)]
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        #[allow(clippy::useless_format)]
        let line = format!($($arg)*);
        let _ = $crate::sink::try_stderr_line(&line);
    }};
}

#[cfg(not(test))]
#[allow(unused_macros)]
macro_rules! eprint {
    ($($arg:tt)*) => {{
        #[allow(clippy::useless_format)]
        let text = format!($($arg)*);
        let _ = $crate::sink::try_stderr_text(&text);
    }};
}

/// Best-effort bounded stderr for a scan progress line. Formatting and
/// argument evaluation stay inside the enabled branch: verbose-only,
/// and off while the dashboard owns the terminal (see
/// [`inspect_system::set_progress_lines`]). Defined before every
/// `mod`, so every module routes its progress through this one gate
/// instead of raw `eprintln!`.
macro_rules! progress {
    ($($arg:tt)*) => {
        if $crate::cli::text_is_verbose() && $crate::inspect_system::progress_lines_on() {
            let line = format!($($arg)*);
            let _ = $crate::sink::try_stderr_line(&$crate::render::escape_controls(&line));
        }
    };
}

// First, so that every later module sees `owned_state!`.
#[macro_use]
mod owned_state;

pub mod allocator;
pub(crate) mod app_hint;
pub mod attach;
pub(crate) mod bpf_maps;
// DR04's private parser/acquisition packet is staged; the opt-in coordinator
// must validate image/sample authority before these values can be published.
#[allow(dead_code)]
pub(crate) mod caller_metadata;
pub mod capacity;
pub mod caps;
pub(crate) mod cgroup_stop_acceptance;
pub mod cli;
pub(crate) mod cli_validation;
pub(crate) mod clock;
pub mod discovery;
pub mod doctor;
pub(crate) mod env_switches;
pub mod events;
pub(crate) mod fanotify;
pub(crate) mod fd_budget;
#[cfg(test)]
pub(crate) mod fixture_guard;
#[cfg(test)]
mod forced_cells;
pub mod inspect;
pub(crate) mod inspect_identity;
pub mod inspect_system;
pub mod inventory;
#[path = "inventory/capture.rs"]
pub(crate) mod inventory_capture;
#[path = "inventory/cbom/mod.rs"]
pub mod inventory_cbom;
#[path = "inventory/dashboard.rs"]
pub mod inventory_dashboard;
#[path = "inventory/diagnostics.rs"]
pub(crate) mod inventory_diagnostics;
#[path = "inventory/diagnostics_output.rs"]
pub(crate) mod inventory_diagnostics_output;
#[path = "inventory/diff/mod.rs"]
pub mod inventory_diff;
#[path = "inventory/event_identity.rs"]
pub(crate) mod inventory_event_identity;
#[path = "inventory/events.rs"]
pub mod inventory_events;
#[path = "inventory/output.rs"]
pub(crate) mod inventory_output;
#[path = "inventory/present.rs"]
pub mod inventory_present;
#[path = "inventory/promotion.rs"]
pub(crate) mod inventory_promotion;
#[path = "inventory/provider_info.rs"]
pub(crate) mod inventory_provider_info;
#[path = "inventory/semantics.rs"]
pub(crate) mod inventory_semantics;
pub(crate) mod key_operation_projection;
pub(crate) mod keymeta;
pub mod kinds;
pub mod longrun;
pub mod manifest_input;
pub mod mechanism_names;
pub(crate) mod memory_counters;
pub mod metrics;
pub(crate) mod observer_fatal;
pub mod output;
pub mod pidns;
pub mod plan;
pub(crate) mod prearm_module;
pub mod process;
pub(crate) mod process_access;
pub(crate) mod provider_sum;
pub mod render;
pub(crate) mod ring_accounting;
pub(crate) mod run;
pub mod scope;
pub(crate) mod semantic_capture;
pub mod semantics;
pub mod semantics_edge;
// Guarded H9 feed (N1): the feed driver, key-use reducer and receipt
// pipeline ship in production behind the install guard — the
// registry owns per-instance feeds and a capture-wide reducer, but
// feeds stay S1Only until a Joint receipt is installed (only the
// staged driver and tests install today; the live loop will supply
// H8 grants when the joint seal tick lands).
pub(crate) mod semantics_key_use;
pub(crate) mod semantics_objects;
pub mod shapes;
pub(crate) mod sink;
pub(crate) mod tail_jump;
pub(crate) mod threads;
pub mod timing;
pub mod trace;
pub(crate) mod trace_identity;
pub(crate) mod uretprobe_hazard;
pub mod userns;
pub mod vendor_mechanisms;

/// The run member-stop watchdog's entry: `Some(exit code)` when this
/// process was started as the watchdog (a hidden first argument), else
/// `None`. `main` calls it second, right after the allocator cap.
pub fn member_stop_watchdog_entry() -> Option<i32> {
    attach::member_stop::watchdog::entry(std::env::args_os())
}

/// Best-effort frontend diagnostic through the existing bounded stderr sink.
/// A full or closed descriptor may drop some or all text; successful return
/// does not guarantee delivery. Diagnostic delivery never determines exit status.
pub fn try_stderr_line(line: &str) -> std::io::Result<()> {
    sink::try_stderr_line(line).map(|_| ())
}

/// Preserves private stdout/stderr descriptions for the shed run, before
/// the CLI drops unneeded capabilities: after the shed a reopen of an
/// invoker-owned pipe or terminal fails EACCES, so the transports clone
/// these instead of reopening. Best-effort: a fd that is not a pipe or
/// terminal, or whose open fails, keeps the reopen fallback.
pub fn preserve_stdio_private_descriptions() {
    sink::preserve_stdio_private_descriptions();
}

/// The build's capability flavor for `--version`: `full`, or what a
/// limited build cannot do. Mirrors the `--key-sizes` and
/// `--provider-info` refusals, so the version line tells the operator
/// which build they have.
pub fn build_flavor() -> &'static str {
    if cfg!(feature = "stub-object-attributes") {
        "limited: no key-size or provider-info capture"
    } else {
        "full"
    }
}

/// The whole public production surface of the capture loops. `run` stays a
/// crate-private module: the owned child, the pause coordinator, its clocks,
/// maps, drains, guards and injected actions are unreachable from outside.
pub use run::{
    OwnedRunOutcome, capture, capture_startup_signal_dispositions, check_run_user,
    failure_already_reported, failure_exit_code, run_owned,
};

/// The BPF object, built by build.rs. Alignment matters: aya parses it
/// as ELF in place.
pub static EBPF_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p11scope-ebpf"));

/// Dedicated endpoint-use inventory object. It has no ordinary call event or
/// return/latency state; loader preparation is a separate capability contract.
pub static EBPF_INVENTORY_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-inventory"));

/// Caller/object Inventory producer for private caller preparation and static
/// activation. Public caller selection and query remain separate contracts.
pub static EBPF_INVENTORY_CALLERS_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-inventory-callers"));

/// Counter bank objects, built and embedded by FULL and wide release
/// builds (`P11SCOPE_COUNTER_OBJECTS` unset or `1`). `=0` and SMALL
/// builds omit them; the statics below are then empty and preparation
/// refuses every mode with `counter-mode-unavailable-in-build` before
/// any work.
#[cfg(p11scope_counter_objects)]
pub static EBPF_COUNTER_COUNTS_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(
    env!("OUT_DIR"),
    "/counter-bank-growth-v2/p11scope-ebpf-counts-bank-growth-v2"
));
#[cfg(p11scope_counter_objects)]
pub static EBPF_COUNTER_TIMESTAMPS_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(
    env!("OUT_DIR"),
    "/counter-bank-growth-v2/p11scope-ebpf-timestamps-bank-growth-v2"
));
#[cfg(p11scope_counter_objects)]
pub static EBPF_COUNTER_LATENCY_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(
    env!("OUT_DIR"),
    "/counter-bank-growth-v2/p11scope-ebpf-latency-bank-growth-v2"
));
#[cfg(not(p11scope_counter_objects))]
pub static EBPF_COUNTER_COUNTS_OBJECT: &[u8] = &[];
#[cfg(not(p11scope_counter_objects))]
pub static EBPF_COUNTER_TIMESTAMPS_OBJECT: &[u8] = &[];
#[cfg(not(p11scope_counter_objects))]
pub static EBPF_COUNTER_LATENCY_OBJECT: &[u8] = &[];

/// Production journal object, built and embedded by default in FULL,
/// wide and P0 builds that can carry it (P0 stubs its attribute
/// capture, like its Detailed object; wide carries the wide Detailed
/// geometry). `P11SCOPE_JOURNAL=0` omits it, as do SMALL and unsafe
/// builds silently; the static below is then empty and journal
/// preparation refuses with `journal-pair-unavailable-in-build` before any
/// work. Explicit `P11SCOPE_JOURNAL=1` with an incompatible build refuses
/// instead of omitting the object. The private journal-proof ELF is never
/// embedded here.
#[cfg(p11scope_journal)]
pub static EBPF_JOURNAL_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(
    env!("OUT_DIR"),
    "/journal-v1/p11scope-ebpf-journal-v1"
));
#[cfg(not(p11scope_journal))]
pub static EBPF_JOURNAL_OBJECT: &[u8] = &[];

#[cfg(test)]
mod compat_v071_tests;
pub(crate) mod history;
#[cfg(test)]
mod key_operation_tests;
#[cfg(test)]
mod manifest_getter_failure_records;
#[cfg(test)]
mod manifest_getter_privileged_tests;
#[cfg(test)]
mod regress071_privileged_tests;
#[cfg(test)]
mod run_learned_tables_privileged_tests;
#[cfg(test)]
mod s1_tests;
#[cfg(test)]
mod s2s3_tests;
#[cfg(test)]
pub(crate) mod test_alloc;
// Fixture code; other crates compile some of these files by path.
#[allow(clippy::disallowed_methods, clippy::disallowed_macros)]
pub mod test_support;
