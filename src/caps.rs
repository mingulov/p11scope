//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Least-privilege capability profiles for the observer.
//!
//! p11scope runs as an ordinary user with file capabilities (`setcap` on
//! the binary): no sudo and no `CAP_SYS_ADMIN`. This module owns the
//! minimal live-capture set, the per-command keep sets dropped to at
//! startup, the exact missing-capability lines the doctor and capture
//! renders print, and the one-line `setcap` recipe. See `docs/usage.md`
//! ("Run without sudo") for the operator story.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub use scopekit_hostenv::caps::read_effective;
pub(crate) use scopekit_hostenv::caps::{
    CAP_BPF_BIT, CAP_CHECKPOINT_RESTORE_BIT, CAP_CHOWN_BIT, CAP_DAC_OVERRIDE_BIT,
    CAP_DAC_READ_SEARCH_BIT, CAP_FOWNER_BIT, CAP_KILL_BIT, CAP_PERFMON_BIT, CAP_SETGID_BIT,
    CAP_SETUID_BIT, CAP_SYS_ADMIN_BIT, CAP_SYS_PTRACE_BIT,
};
pub(crate) use scopekit_hostenv::caps::{CapSets, drop_to_keep, read_sets_via_capget};

/// One capability of the minimal live-capture set: its `CapEff` bit, its
/// display name, and what it enables. `CAP_SYS_ADMIN` is deliberately
/// absent: every probe attaches through uprobe-multi links, which
/// `kernel.perf_event_paranoid` does not gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KnownCap {
    /// Bit in the `CapEff` mask.
    pub bit: u32,
    /// Display name (`CAP_BPF`); lowercased it is the `setcap(8)` name.
    pub name: &'static str,
    /// What live capture uses it for, in operator words.
    pub enables: &'static str,
}

/// The minimal live-capture set, in canonical (alphabetical) order. One
/// source for the doctor row, the capture hints, the keep sets and the
/// `setcap` recipe, so they cannot drift apart.
pub(crate) const MINIMAL_LIVE: [KnownCap; 5] = [
    KnownCap {
        bit: CAP_BPF_BIT,
        name: "CAP_BPF",
        enables: "load BPF programs and attach probes",
    },
    KnownCap {
        bit: CAP_CHECKPOINT_RESTORE_BIT,
        name: "CAP_CHECKPOINT_RESTORE",
        enables: "prove executables through /proc/<pid>/map_files",
    },
    KnownCap {
        bit: CAP_DAC_READ_SEARCH_BIT,
        name: "CAP_DAC_READ_SEARCH",
        enables: "open provider files and target paths unreadable to the observer",
    },
    KnownCap {
        bit: CAP_PERFMON_BIT,
        name: "CAP_PERFMON",
        enables: "load BPF programs alongside CAP_BPF",
    },
    KnownCap {
        bit: CAP_SYS_PTRACE_BIT,
        name: "CAP_SYS_PTRACE",
        enables: "read a target's memory",
    },
];

/// The minimal live-capture set as a `CapEff` mask.
pub(crate) fn minimal_live_mask() -> u64 {
    MINIMAL_LIVE
        .iter()
        .fold(0u64, |mask, cap| mask | (1u64 << cap.bit))
}

/// The minimal-set capabilities absent from `effective`, in canonical
/// order. Empty when the set is complete.
pub(crate) fn missing_for_live(effective: u64) -> Vec<&'static KnownCap> {
    MINIMAL_LIVE
        .iter()
        .filter(|cap| effective & (1u64 << cap.bit) == 0)
        .collect()
}

/// The exact remediation line for one missing capability.
pub(crate) fn needs_line(cap: &KnownCap) -> String {
    format!("needs {} ({})", cap.name, cap.enables)
}

/// The `setcap(8)` capability list granting exactly the minimal live set:
/// canonical order, `=ep` (effective + permitted, never ambient: the `run`
/// child must not inherit any).
fn setcap_spec() -> String {
    let names: Vec<String> = MINIMAL_LIVE
        .iter()
        .map(|cap| cap.name.to_ascii_lowercase())
        .collect();
    format!("{}=ep", names.join(","))
}

/// Shell-quote `binary` for the recipe line: bare when it is plain path
/// characters, single-quoted otherwise, so a hostile path cannot break
/// out of the one-liner.
fn quote_binary(binary: &str) -> String {
    const PLAIN: fn(char) -> bool = |c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '@' | '%' | '+' | '=' | ':' | ',' | '.' | '/' | '-')
    };
    if !binary.is_empty() && binary.chars().all(PLAIN) {
        binary.to_string()
    } else {
        format!("'{}'", binary.replace('\'', "'\\''"))
    }
}

/// The exact one-line `setcap` command granting exactly the minimal live
/// set to `binary`.
pub(crate) fn setcap_command(binary: &str) -> String {
    format!("sudo setcap '{}' {}", setcap_spec(), quote_binary(binary))
}

/// The `CapEff` bits gating BPF program load and link attach: a load
/// refusal names the missing ones of these, never the wider live set.
pub(crate) const LOAD_BITS: [u32; 2] = [CAP_BPF_BIT, CAP_PERFMON_BIT];

/// The `CapEff` bits gating reads of another process's memory, mount
/// namespace and mappings: either can be the cause of an access refusal.
pub(crate) const TARGET_READ_BITS: [u32; 2] = [CAP_DAC_READ_SEARCH_BIT, CAP_SYS_PTRACE_BIT];

/// The `CapEff` bit gating `/proc/<pid>/map_files` for another uid.
pub(crate) const MAP_FILES_BITS: [u32; 1] = [CAP_CHECKPOINT_RESTORE_BIT];

/// Among `bits`, the known minimal-live entries absent from `effective`,
/// in canonical order. Empty when the gated operation's set is complete.
pub(crate) fn missing_in(effective: u64, bits: &[u32]) -> Vec<&'static KnownCap> {
    MINIMAL_LIVE
        .iter()
        .filter(|cap| bits.contains(&cap.bit) && effective & (1u64 << cap.bit) == 0)
        .collect()
}

/// This binary's path for the recipe line: the running executable, or a
/// bare `p11scope` when it cannot be determined.
pub(crate) fn current_binary() -> String {
    std::env::current_exe()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|_| "p11scope".to_string())
}

/// The plain clause for a refusal gated by `missing`: each capability
/// with what it enables, then the one-line setcap recipe. Never empty:
/// callers use it only for a non-empty missing set.
pub(crate) fn lacking_line(missing: &[&KnownCap], binary: &str) -> String {
    let needs: Vec<String> = missing.iter().map(|cap| needs_line(cap)).collect();
    format!(
        "{}. Grant the minimal set: {}",
        needs.join("; "),
        setcap_command(binary)
    )
}

/// The stderr note for `missing`, or `None` when no grant can help: in
/// a proven child user namespace (`Some(false)`) cross-userns reads need
/// capabilities in the *target's* userns, so a setcap recipe misleads and
/// the userns refusal already names the remedy. Pure over the proven
/// cause, so twins stay off the live namespace.
pub(crate) fn lacking_note(
    missing: &[&KnownCap],
    binary: &str,
    init_user_ns: Option<bool>,
) -> Option<String> {
    if init_user_ns == Some(false) {
        return None;
    }
    Some(lacking_line(missing, binary))
}

/// Name the missing ones of `bits` on stderr, once per process per
/// capability: a missing capability gets its line exactly where its
/// operation fails, without repeating for every object in a scan. A
/// closed stderr drops the line instead of panicking. Silent in a proven
/// child user namespace: no in-namespace grant can fix the read there.
pub(crate) fn note_lacking(bits: &[u32]) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NOTED: AtomicU64 = AtomicU64::new(0);
    let Some(effective) = read_effective() else {
        return;
    };
    let mut newly = Vec::new();
    for cap in missing_in(effective, bits) {
        let bit = 1u64 << cap.bit;
        if NOTED.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
            newly.push(cap);
        }
    }
    if !newly.is_empty()
        && let Some(note) =
            lacking_note(&newly, &current_binary(), crate::userns::in_init_user_ns())
    {
        let _ = crate::try_stderr_line(&format!("p11scope: {note}"));
    }
}

/// The keep mask after setup: a multi session whose dynamic probes link
/// (`dynamic_multi`: multi backend plus a proven kernel pid filter, so
/// no `perf_event_open` remains past attach, measured lane F15) sheds
/// the transient `CAP_SYS_ADMIN`, unless it is the only BPF/PERFMON/
/// map_files grant — the effective set lacks any of `CAP_BPF`,
/// `CAP_PERFMON` or `CAP_CHECKPOINT_RESTORE` (the DaemonSet lacks all
/// three), so later dynamic links and identity proofs still need it.
/// A singles session, or a multi session whose dynamics stay on perf
/// (an unproven pid filter on 6.6-6.9 without the backport), keeps it
/// for dynamic perf re-attach. An owned `run` session (`owned`) always
/// keeps it when held and never sheds it; a setcap `run` needs none
/// (bisected to be50cad25: before the re-key, after the shed the first
/// attach reran the return-probe safety check's uretprobe self-probe,
/// keyed on the thread's effective capabilities, inside the owned pause
/// window; controller ruling 2026-11-08, F1; shedding sessions now
/// re-key the stored approval to the post-shed context via
/// `uretprobe_hazard::rekey_approval_to_current`).
pub(crate) fn post_setup_keep(
    multi: bool,
    dynamic_multi: bool,
    owned: bool,
    effective: u64,
) -> u64 {
    if owned {
        return effective;
    }
    let narrow =
        (1u64 << CAP_BPF_BIT) | (1u64 << CAP_PERFMON_BIT) | (1u64 << CAP_CHECKPOINT_RESTORE_BIT);
    if multi && dynamic_multi && effective & narrow == narrow {
        effective & !(1u64 << CAP_SYS_ADMIN_BIT)
    } else {
        effective
    }
}

/// Whether the post-setup shed must run `drop_to_keep(keep)`: `keep`
/// (from [`post_setup_keep`]) differs from effective, a
/// permitted/inheritable surplus must be cleared, or effective is not
/// inside permitted (then the drop still narrows it). When every set is
/// already at `keep` the drop would change nothing, so the shed skips
/// it: the shed stays observable-only-when-real, and a post-shed hook
/// fires only for a capture that actually shed. Ambient is not compared:
/// the startup drop cleared it on this thread, the worker inherited it
/// clear, and nothing raises it before the post-setup shed (only
/// `PR_CAP_AMBIENT_CLEAR_ALL` exists in tree).
pub(crate) fn post_setup_shed_needed(keep: u64, sets: CapSets) -> bool {
    keep != sets.effective
        || sets.permitted & !keep != 0
        || sets.inheritable & !keep != 0
        || sets.effective & !sets.permitted != 0
}

/// The invoking effective set `main` records before the startup drop
/// for `doctor`, which reports it instead of the dropped live set.
/// Unset for every other command and in tests unless set.
static INVOKING_EFFECTIVE: AtomicU64 = AtomicU64::new(0);
static INVOKING_SET: AtomicBool = AtomicBool::new(false);

/// Record the invoking set before the startup drop (doctor only).
pub fn set_invoking_effective(mask: u64) {
    INVOKING_EFFECTIVE.store(mask, Ordering::Relaxed);
    INVOKING_SET.store(true, Ordering::Relaxed);
}

/// The recorded invoking set, if any.
pub(crate) fn invoking_effective() -> Option<u64> {
    if INVOKING_SET.load(Ordering::Relaxed) {
        Some(INVOKING_EFFECTIVE.load(Ordering::Relaxed))
    } else {
        None
    }
}

#[cfg(test)]
static SNAPSHOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serialize the invoking-snapshot tests: the snapshot is global.
#[cfg(test)]
pub(crate) fn snapshot_test_guard() -> std::sync::MutexGuard<'static, ()> {
    SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

/// Clear the invoking snapshot between tests.
#[cfg(test)]
pub(crate) fn clear_invoking_effective_for_test() {
    INVOKING_SET.store(false, Ordering::Relaxed);
}

/// The capabilities one command keeps after startup: everything it can
/// need later, nothing else. That is the minimal live set plus the
/// root-functional extras, each conditioned on the flags that need it:
/// File outputs anywhere need DAC_OVERRIDE, CHOWN and FOWNER (the
/// handover plus the post-handover chmod): `-o` on every lane plus
/// inventory `--event-log` and `--diagnostics`, which share the sudo
/// handover and reopen mid-run, so the bits last the whole run. The
/// singles fallback needs SYS_ADMIN, `run` always needs
/// SETUID/SETGID/KILL (the sudo drop runs without `--user`, and the
/// parent signals the re-owned child across uids). A setcap user never
/// holds the extras, so the same masks shed
/// the whole grant surplus there; root keeps a functional subset instead
/// of the full set. Live capture keeps the minimal set whole (dynamic
/// attach and rescans run until the end); `doctor` needs the live set
/// whole (it reports the invoking snapshot `main` records before the
/// drop, so the drop itself still applies); `inspect` and scan-only
/// `inventory` keep the live set whole (both load the kernel identity
/// witness for overlay/9p proofs); `diff` keeps file IO only.
pub(crate) fn keep_mask_for_command(command: &crate::cli::Command) -> u64 {
    use crate::cli::Command;
    let live = minimal_live_mask();
    let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT;
    let out = |out: &Option<std::path::PathBuf>| {
        if out.is_some() {
            (1u64 << CAP_CHOWN_BIT) | (1u64 << CAP_DAC_OVERRIDE_BIT) | (1u64 << CAP_FOWNER_BIT)
        } else {
            0
        }
    };
    match command {
        Command::Profile(a) | Command::Trace(a) => live | sys_admin | out(&a.out),
        // Scan keeps the full live set including the BPF pair exactly
        // like inspect: the shared scan loads the kernel identity
        // witness (BPF) for overlay/9p original-file proofs
        // (controller ruling 2026-11-08, r2 F1).
        Command::Inventory(a) if a.capture == crate::cli::CaptureMode::Scan => {
            live | out(&a.out) | out(&a.event_log) | out(&a.diagnostics)
        }
        Command::Inventory(a) => {
            live | sys_admin | out(&a.out) | out(&a.event_log) | out(&a.diagnostics)
        }
        Command::Run(a) => {
            // Always: the sudo drop re-owns the child without `--user`
            // (setgroups/setresgid/setresuid need SETGID/SETUID), and the
            // parent signals it across uids (pidfd/kill need KILL).
            let ids = (1u64 << CAP_SETUID_BIT) | (1u64 << CAP_SETGID_BIT) | (1u64 << CAP_KILL_BIT);
            live | sys_admin | out(&a.out) | ids
        }
        // The diagnostic session links its self-probe on multi hosts,
        // so doctor needs no SYS_ADMIN even at paranoid 4; the perf
        // fallback on pre-multi hosts degrades to a failed row.
        Command::Doctor(_) => live,
        // `inspect` loads the kernel identity witness (BPF) for
        // overlay/9p original-file proofs, so it keeps the BPF pair
        // (controller ruling 2026-11-08, F2); it has no `-o`.
        Command::Inspect(_) => live,
        // `diff` reads two inputs: root keeps DAC_READ_SEARCH for
        // unreadable ones, anyone else sheds it (offline inputs must be
        // readable; a setcap surplus must not survive here).
        Command::InventoryDiff(a) => {
            let read = if unsafe { libc::geteuid() } == 0 {
                1u64 << CAP_DAC_READ_SEARCH_BIT
            } else {
                0
            };
            read | out(&a.out)
        }
        // `cbom` converts one saved input offline, like `diff`: root
        // keeps DAC_READ_SEARCH for unreadable inputs, anyone else
        // sheds it.
        Command::InventoryCbom(a) => {
            let read = if unsafe { libc::geteuid() } == 0 {
                1u64 << CAP_DAC_READ_SEARCH_BIT
            } else {
                0
            };
            read | out(&a.out)
        }
        Command::Version => 0,
    }
}

/// The BPF/PERFMON/CHECKPOINT_RESTORE bits `command` needs for its own
/// operations: where the effective set lacks any of them, `CAP_SYS_ADMIN`
/// is the only grant the kernel accepts instead (the DaemonSet holds
/// SYS_ADMIN, not the narrow caps), so the keep must retain it. Live
/// capture keeps SYS_ADMIN already for the singles fallback; doctor needs
/// the BPF pair for its self-probe link plus map_files; inspect and
/// scan need all three (the witness BPF load plus map_files); diff,
/// cbom and version need none of the three.
fn sys_admin_fallback_bits(command: &crate::cli::Command) -> u64 {
    use crate::cli::Command;
    let bpf =
        (1u64 << CAP_BPF_BIT) | (1u64 << CAP_PERFMON_BIT) | (1u64 << CAP_CHECKPOINT_RESTORE_BIT);
    match command {
        Command::Profile(_)
        | Command::Trace(_)
        | Command::Run(_)
        | Command::Doctor(_)
        | Command::Inspect(_)
        | Command::Inventory(_) => {
            // Every live lane needs all three, including scan: the
            // shared scan loads the kernel identity witness exactly
            // like inspect (controller ruling 2026-11-08, r2 F1).
            bpf
        }
        Command::InventoryDiff(_) | Command::InventoryCbom(_) | Command::Version => 0,
    }
}

/// The keep mask for `command` given the `effective` set it runs with:
/// the static keep plus `CAP_SYS_ADMIN` when the effective set lacks any
/// of the BPF/PERFMON/CHECKPOINT_RESTORE bits the command needs (the
/// DaemonSet holds SYS_ADMIN, not the narrow caps, and the kernel
/// accepts SYS_ADMIN for those checks).
pub(crate) fn keep_mask_for_command_in(effective: u64, command: &crate::cli::Command) -> u64 {
    let base = keep_mask_for_command(command);
    let needs = sys_admin_fallback_bits(command);
    if effective & needs != needs {
        base | (1u64 << CAP_SYS_ADMIN_BIT)
    } else {
        base
    }
}

/// Drop what `command` never needs, before it runs. Returns the kept mask.
/// The fallback reads the effective set from `/proc`; an unreadable
/// status keeps `CAP_SYS_ADMIN` (fail-safe, never a silent loss of the
/// only grant), and a refused drop still fails closed below.
pub fn drop_unneeded_for_command(command: &crate::cli::Command) -> io::Result<u64> {
    let effective = read_effective().unwrap_or(0);
    let keep = keep_mask_for_command_in(effective, command);
    drop_to_keep(keep)?;
    Ok(keep)
}

#[cfg(test)]
mod tests;
