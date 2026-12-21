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
mod tests {
    use super::*;

    /// The stub bodies above must fail these until implemented (RED).
    #[test]
    fn minimal_set_lists_five_caps_in_canonical_order() {
        let names: Vec<&str> = MINIMAL_LIVE.iter().map(|cap| cap.name).collect();
        assert_eq!(
            names,
            [
                "CAP_BPF",
                "CAP_CHECKPOINT_RESTORE",
                "CAP_DAC_READ_SEARCH",
                "CAP_PERFMON",
                "CAP_SYS_PTRACE",
            ]
        );
        assert_eq!(
            minimal_live_mask(),
            (1u64 << CAP_BPF_BIT)
                | (1u64 << CAP_CHECKPOINT_RESTORE_BIT)
                | (1u64 << CAP_DAC_READ_SEARCH_BIT)
                | (1u64 << CAP_PERFMON_BIT)
                | (1u64 << CAP_SYS_PTRACE_BIT)
        );
        assert!(
            !names.contains(&"CAP_SYS_ADMIN"),
            "the minimal set must never need CAP_SYS_ADMIN"
        );
    }

    /// Per-capability twins: held -> absent from the missing list, missing
    /// -> exactly its own entry, with the exact remediation line.
    #[test]
    fn each_minimal_cap_missing_gives_its_exact_line() {
        let full = minimal_live_mask();
        assert!(missing_for_live(full).is_empty());
        assert!(missing_for_live(u64::MAX).is_empty());
        for cap in &MINIMAL_LIVE {
            assert!(
                missing_for_live(full)
                    .iter()
                    .all(|got| got.name != cap.name),
                "{} held but reported missing",
                cap.name
            );
            let missing = missing_for_live(full & !(1u64 << cap.bit));
            assert_eq!(missing, vec![cap], "only {} is missing", cap.name);
            assert_eq!(
                needs_line(cap),
                format!("needs {} ({})", cap.name, cap.enables),
                "exact line for {}",
                cap.name
            );
        }
        let all_missing = missing_for_live(0);
        assert_eq!(all_missing.len(), MINIMAL_LIVE.len());
    }

    #[test]
    fn setcap_command_grants_exactly_the_minimal_set() {
        assert_eq!(
            setcap_command("/usr/local/bin/p11scope"),
            "sudo setcap 'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep' /usr/local/bin/p11scope"
        );
        assert_eq!(setcap_command("/usr/local/bin/p11scope").lines().count(), 1);
    }

    #[test]
    fn setcap_command_quotes_a_hostile_binary_path() {
        let line = setcap_command("/tmp/evil dir/p11scope;id");
        assert_eq!(line.lines().count(), 1);
        assert!(
            line.ends_with("'/tmp/evil dir/p11scope;id'") || !line.contains(";id"),
            "the path must not break out of the command line: {line}"
        );
    }

    /// A refusal names only the capabilities gating its own operation:
    /// a load refusal never blames checkpoint/restore, a map_files
    /// refusal never blames the BPF pair.
    #[test]
    fn missing_in_scopes_blame_to_the_gated_operation() {
        let full = minimal_live_mask();
        assert!(missing_in(full, &LOAD_BITS).is_empty());
        assert!(missing_in(u64::MAX, &LOAD_BITS).is_empty());
        let names =
            |missing: Vec<&KnownCap>| missing.iter().map(|cap| cap.name).collect::<Vec<_>>();
        // One load cap missing: exactly it, even with the rest held.
        assert_eq!(
            names(missing_in(full & !(1u64 << CAP_BPF_BIT), &LOAD_BITS)),
            ["CAP_BPF"]
        );
        assert_eq!(
            names(missing_in(full & !(1u64 << CAP_PERFMON_BIT), &LOAD_BITS)),
            ["CAP_PERFMON"]
        );
        // Capabilities outside the gated set are never blamed.
        assert!(missing_in(full & !(1u64 << CAP_CHECKPOINT_RESTORE_BIT), &LOAD_BITS).is_empty());
        assert!(missing_in(full & !(1u64 << CAP_BPF_BIT), &MAP_FILES_BITS).is_empty());
        // The target-read pair blames either member, in canonical order.
        assert_eq!(
            names(missing_in(0, &TARGET_READ_BITS)),
            ["CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE"]
        );
    }

    /// The refusal clause: every missing capability with what it
    /// enables, then the one-line recipe. Byte-exact: refusals embed it.
    #[test]
    fn lacking_line_names_each_cap_then_the_recipe() {
        let binary = "/usr/bin/p11scope";
        let line = lacking_line(&missing_in(0, &LOAD_BITS), binary);
        assert_eq!(
            line,
            "needs CAP_BPF (load BPF programs and attach probes); needs CAP_PERFMON \
             (load BPF programs alongside CAP_BPF). Grant the minimal set: sudo setcap \
             'cap_bpf,cap_checkpoint_restore,cap_dac_read_search,cap_perfmon,cap_sys_ptrace=ep' \
             /usr/bin/p11scope"
        );
        assert_eq!(line.lines().count(), 1);
    }

    /// Twins for the grant-advice note: a proven child user namespace
    /// suppresses it (no in-namespace grant can fix cross-userns reads —
    /// the userns refusal already names the remedy), while initial and
    /// unknown namespaces keep the old clause byte for byte.
    #[test]
    fn lacking_note_suppressed_only_in_a_proven_child_userns() {
        let binary = "/usr/bin/p11scope";
        let missing = missing_in(0, &TARGET_READ_BITS);
        assert_eq!(
            lacking_note(&missing, binary, Some(false)),
            None,
            "a proven child userns must not print grant advice"
        );
        let old = lacking_line(&missing, binary);
        assert!(old.contains("Grant the minimal set"), "{old}");
        assert!(old.contains("sudo"), "{old}");
        for init_user_ns in [Some(true), None] {
            assert_eq!(
                lacking_note(&missing, binary, init_user_ns),
                Some(old.clone()),
                "{init_user_ns:?} keeps the old clause"
            );
        }
    }

    /// Post-setup least privilege: multi with linked dynamics sheds the
    /// transient `CAP_SYS_ADMIN`, singles keeps it, multi with perf
    /// dynamics (an unproven pid filter) keeps it for re-attach, and a
    /// setcap process without it is untouched either way. An owned `run`
    /// always keeps it when held and never sheds it; a setcap `run`
    /// needs none (bisected to be50cad25: the shed broke owned
    /// pause_auto, F1 — the first attach after it reran the
    /// return-probe safety check's uretprobe self-probe, keyed on the
    /// thread's effective capabilities; shedding sessions now re-key the
    /// stored approval to the post-shed context via
    /// `uretprobe_hazard::rekey_approval_to_current`; least privilege
    /// must never behave worse than v0.6.0).
    #[test]
    fn post_setup_keep_sheds_only_the_transient_sys_admin() {
        let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT;
        let live = minimal_live_mask();
        assert_eq!(post_setup_keep(true, true, false, live | sys_admin), live);
        assert_eq!(post_setup_keep(true, true, false, live), live);
        assert_eq!(post_setup_keep(true, true, false, u64::MAX), !sys_admin);
        assert_eq!(
            post_setup_keep(false, false, false, live | sys_admin),
            live | sys_admin
        );
        assert_eq!(post_setup_keep(false, false, false, live), live);
        // Multi backend with perf dynamics: the pid-filter probe failed,
        // so dynamic re-attach still needs SYS_ADMIN.
        assert_eq!(
            post_setup_keep(true, false, false, live | sys_admin),
            live | sys_admin
        );
        assert_eq!(post_setup_keep(true, false, false, u64::MAX), u64::MAX);
        // Owned keeps SYS_ADMIN even when multi+linked would shed it.
        assert_eq!(
            post_setup_keep(true, true, true, live | sys_admin),
            live | sys_admin,
            "owned multi must keep SYS_ADMIN for post-setup attach (F1)"
        );
        assert_eq!(
            post_setup_keep(true, true, true, u64::MAX),
            u64::MAX,
            "owned multi keeps the full set (F1)"
        );
    }

    /// Post-setup keeps `CAP_SYS_ADMIN` unless the narrow BPF, PERFMON
    /// and CHECKPOINT_RESTORE grants all survive it: later dynamic
    /// links still need BPF/PERFMON, and later identity proofs still
    /// need map_files, so any missing narrow grant keeps the fallback.
    /// Owned always keeps it regardless of the narrow grants
    /// (controller ruling 2026-11-08, F1).
    #[test]
    fn post_setup_keep_requires_bpf_perfmon_and_cr_to_shed() {
        let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT;
        let live = minimal_live_mask();
        // Each missing narrow grant keeps SYS_ADMIN, even with the
        // other two held (late dynamic work still needs the fallback).
        for bit in [CAP_BPF_BIT, CAP_PERFMON_BIT, CAP_CHECKPOINT_RESTORE_BIT] {
            let without = (live & !(1u64 << bit)) | sys_admin;
            assert_eq!(
                post_setup_keep(true, true, false, without),
                without,
                "missing bit {bit} must keep SYS_ADMIN"
            );
        }
        // All three held sheds; none held (the DaemonSet shape) keeps.
        assert_eq!(post_setup_keep(true, true, false, live | sys_admin), live);
        let daemonset =
            sys_admin | (1u64 << CAP_SYS_PTRACE_BIT) | (1u64 << CAP_DAC_READ_SEARCH_BIT);
        assert_eq!(post_setup_keep(true, true, false, daemonset), daemonset);
        // Owned keeps even with all narrow grants held (F1).
        assert_eq!(
            post_setup_keep(true, true, true, live | sys_admin),
            live | sys_admin,
            "owned keeps SYS_ADMIN with full narrow grants (F1)"
        );
    }

    /// The post-setup shed runs exactly when `drop_to_keep` would change
    /// a set: a transient effective grant, a permitted/inheritable
    /// surplus, or effective outside permitted. Sets already at `keep`
    /// (the unprivileged minimal set, the kept DaemonSet grant, the zeroed
    /// test thread) skip.
    #[test]
    fn post_setup_shed_needed_skips_only_sets_already_at_keep() {
        let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT;
        let live = minimal_live_mask();
        let sets = |effective: u64, permitted: u64, inheritable: u64| CapSets {
            effective,
            permitted,
            inheritable,
        };
        // The transient grant sheds.
        assert!(post_setup_shed_needed(
            live,
            sets(live | sys_admin, live | sys_admin, 0)
        ));
        // Already at keep in every set: skip.
        assert!(!post_setup_shed_needed(live, sets(live, live, 0)));
        assert!(!post_setup_shed_needed(0, sets(0, 0, 0)));
        let daemonset =
            sys_admin | (1u64 << CAP_SYS_PTRACE_BIT) | (1u64 << CAP_DAC_READ_SEARCH_BIT);
        assert!(!post_setup_shed_needed(
            daemonset,
            sets(daemonset, daemonset, 0)
        ));
        // A permitted or inheritable surplus still drops, even with
        // effective already at keep.
        assert!(post_setup_shed_needed(
            live,
            sets(live, live | sys_admin, 0)
        ));
        assert!(post_setup_shed_needed(live, sets(live, live, sys_admin)));
        assert!(post_setup_shed_needed(0, sets(0, live, 0)));
        // Effective outside permitted still drops (the drop narrows it).
        assert!(post_setup_shed_needed(
            live,
            sets(live, 1u64 << CAP_BPF_BIT, 0)
        ));
    }

    fn parse(argv: &[&str]) -> crate::cli::Command {
        crate::cli::parse(argv.iter().map(std::ffi::OsString::from)).expect("test argv parses")
    }

    /// Per-command keep sets: live capture keeps the minimal set plus
    /// the root-functional extras (file outputs anywhere need
    /// DAC_OVERRIDE, CHOWN and FOWNER for the handoff: `-o` on every
    /// capture lane plus inventory `--event-log`/`--diagnostics`, which
    /// share the same sudo handover and rotation reopen; the singles
    /// fallback needs SYS_ADMIN, `run` always keeps SETUID/SETGID/KILL
    /// for the sudo-drop identity change and signalling its re-owned
    /// child);
    /// `inspect` keeps the full live set including the BPF pair: it
    /// loads the kernel identity witness for overlay/9p proofs
    /// (controller ruling 2026-11-08, F2; dropping CAP_BPF broke every
    /// vng INV with `maps_matched` 0); `diff` keeps file IO
    /// only; `--version` keeps nothing. A setcap user never holds the
    /// extras, so the same masks shed them there automatically.
    #[test]
    fn keep_masks_match_command_needs() {
        let live = minimal_live_mask();
        assert_ne!(live, 0, "the live set is not empty");
        for cap in &MINIMAL_LIVE {
            assert_ne!(live & (1u64 << cap.bit), 0, "{} is kept", cap.name);
        }
        // `-o` extras: CHOWN for the handover, DAC_OVERRIDE to write
        // where only privilege allows, FOWNER to chmod the handed-over
        // stream private.
        let file_out =
            (1u64 << CAP_CHOWN_BIT) | (1u64 << CAP_DAC_OVERRIDE_BIT) | (1u64 << CAP_FOWNER_BIT);
        let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT;
        let set_ids = (1u64 << CAP_SETUID_BIT) | (1u64 << CAP_SETGID_BIT);
        let kill = 1u64 << CAP_KILL_BIT;
        let run_keep = live | sys_admin | set_ids | kill;
        // Live capture without `-o`: minimal set plus the singles fallback.
        for argv in [
            vec!["profile", "--pid", "1"],
            vec!["trace", "--pid", "1"],
            vec!["inventory", "--system"],
        ] {
            assert_eq!(
                keep_mask_for_command(&parse(&argv)),
                live | sys_admin,
                "{argv:?}"
            );
        }
        // `run` without `--user` still drops to the sudo invoker and
        // signals across uids, so it keeps the identity caps always.
        for argv in [
            vec!["run", "--", "/bin/true"],
            vec!["run", "--user", "nobody", "--", "/bin/true"],
        ] {
            assert_eq!(keep_mask_for_command(&parse(&argv)), run_keep, "{argv:?}");
        }
        // `-o` anywhere needs DAC_OVERRIDE on top (root runs).
        for argv in [
            vec!["profile", "--pid", "1", "-o", "out.json"],
            vec!["trace", "--pid", "1", "-o", "out.json"],
            vec!["inventory", "--system", "-o", "out.json"],
        ] {
            assert_eq!(
                keep_mask_for_command(&parse(&argv)),
                live | sys_admin | file_out,
                "{argv:?}"
            );
        }
        for argv in [
            vec!["run", "-o", "out.json", "--", "/bin/true"],
            vec![
                "run",
                "--user",
                "nobody",
                "-o",
                "out.json",
                "--",
                "/bin/true",
            ],
        ] {
            assert_eq!(
                keep_mask_for_command(&parse(&argv)),
                run_keep | file_out,
                "{argv:?}"
            );
        }
        // Inventory file sinks share the `-o` sudo handover
        // (`create_private_stream` at-create plus `AtomicFile` commit-time `fchown`),
        // and event-log rotation reopens mid-run, so the bits last the
        // whole run: `--event-log` (scan and auto) and `--diagnostics`
        // (auto) need the file-output bits even without `-o`.
        for argv in [
            vec![
                "inventory",
                "--pid",
                "1",
                "--capture",
                "scan",
                "--event-log",
                "events.jsonl",
            ],
            vec![
                "inventory",
                "--system",
                "--capture",
                "scan",
                "--event-log",
                "events.jsonl",
            ],
        ] {
            assert_eq!(
                keep_mask_for_command(&parse(&argv)),
                live | file_out,
                "{argv:?}"
            );
        }
        for argv in [
            vec![
                "inventory",
                "--system",
                "--capture",
                "auto",
                "--event-log",
                "events.jsonl",
            ],
            vec![
                "inventory",
                "--system",
                "--capture",
                "auto",
                "--diagnostics",
                "diag.jsonl",
            ],
            vec![
                "inventory",
                "--pid",
                "1",
                "--capture",
                "auto",
                "--duration",
                "2s",
                "--diagnostics",
                "diag.jsonl",
            ],
        ] {
            assert_eq!(
                keep_mask_for_command(&parse(&argv)),
                live | sys_admin | file_out,
                "{argv:?}"
            );
        }
        // Inspect keeps the BPF pair for the identity witness load
        // (F2): without CAP_BPF the witness bpf() fails EPERM and every
        // overlay/9p join refuses, so maps_matched drops to 0.
        for argv in [vec!["inspect", "--pid", "1"], vec!["inspect", "--system"]] {
            let mask = keep_mask_for_command(&parse(&argv));
            assert_eq!(mask, live, "{argv:?} must keep the full live set (F2)");
            assert_ne!(
                mask & (1u64 << CAP_BPF_BIT),
                0,
                "{argv:?} must keep CAP_BPF for the witness (F2)"
            );
            assert_ne!(
                mask & (1u64 << CAP_PERFMON_BIT),
                0,
                "{argv:?} must keep CAP_PERFMON for the witness (F2)"
            );
        }
        // Doctor needs no SYS_ADMIN: its self-probe links on multi
        // hosts, and the perf fallback only degrades a row elsewhere.
        assert_eq!(keep_mask_for_command(&parse(&["doctor"])), live);
        // `diff` reads two inputs and optionally writes one output;
        // only root keeps DAC_READ_SEARCH for unreadable ones.
        let dac_read_search = if unsafe { libc::geteuid() } == 0 {
            1u64 << CAP_DAC_READ_SEARCH_BIT
        } else {
            0
        };
        assert_eq!(
            keep_mask_for_command(&parse(&["inventory", "diff", "a.json", "b.json"])),
            dac_read_search
        );
        assert_eq!(
            keep_mask_for_command(&parse(&[
                "inventory",
                "diff",
                "a.json",
                "b.json",
                "-o",
                "out.json"
            ])),
            dac_read_search | file_out
        );
        assert_eq!(keep_mask_for_command(&parse(&["--version"])), 0);
    }

    /// Scan-only inventory keeps the BPF pair for the kernel identity
    /// witness (controller ruling 2026-11-08, r2 F1): the shared scan
    /// loads the witness for overlay/9p original-file proofs, so
    /// shedding `CAP_BPF`/`CAP_PERFMON` turns every overlay provider
    /// into an "identity BPF load refused (permission)" gap — worse
    /// than v0.6.0, which never shed. Scan keeps the full live set
    /// exactly like inspect, plus `-o` extras; never the singles
    /// `SYS_ADMIN` transient.
    #[test]
    fn scan_inventory_keeps_witness_caps_for_overlay_proofs() {
        let live = minimal_live_mask();
        let file_out =
            (1u64 << CAP_CHOWN_BIT) | (1u64 << CAP_DAC_OVERRIDE_BIT) | (1u64 << CAP_FOWNER_BIT);
        let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT;
        // Scan in every scope keeps the full live set (r2 F1).
        for argv in [
            vec!["inventory", "--system", "--capture", "scan"],
            vec!["inventory", "--pid", "1", "--capture", "scan"],
            vec![
                "inventory",
                "--cgroup",
                "/sys/fs/cgroup/test.slice",
                "--capture",
                "scan",
            ],
        ] {
            let mask = keep_mask_for_command(&parse(&argv));
            assert_eq!(mask, live, "{argv:?}");
            assert_ne!(
                mask & (1u64 << CAP_BPF_BIT),
                0,
                "{argv:?} must keep CAP_BPF for the witness (r2 F1)"
            );
            assert_ne!(
                mask & (1u64 << CAP_PERFMON_BIT),
                0,
                "{argv:?} must keep CAP_PERFMON for the witness (r2 F1)"
            );
            assert_eq!(
                mask & sys_admin,
                0,
                "{argv:?} must not keep the singles sys_admin transient"
            );
        }
        // Scan with `-o` adds only file extras.
        assert_eq!(
            keep_mask_for_command(&parse(&[
                "inventory",
                "--system",
                "--capture",
                "scan",
                "-o",
                "out.json"
            ])),
            live | file_out
        );
        // Auto/native still need live plus the transient.
        for argv in [
            vec!["inventory", "--system", "--capture", "auto"],
            vec!["inventory", "--system", "--capture", "native"],
            vec!["inventory", "--pid", "1", "--capture", "native"],
        ] {
            assert_eq!(
                keep_mask_for_command(&parse(&argv)),
                live | sys_admin,
                "{argv:?}"
            );
        }
    }

    #[test]
    fn read_effective_matches_proc_self_status() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let expected = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok());
        assert_eq!(read_effective(), expected);
    }

    /// This process's `CapEff`, parsed here instead of through the
    /// production parser: the independent host truth for the
    /// capable-host cell below.
    fn host_truth_cap_eff() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
    }

    /// Capable-host killing cell for the `read_effective`/`drop_to_keep`
    /// survivors: on an all-zero host both mutants pass every
    /// unprivileged test, so this cell runs only where capabilities
    /// exist. The drop and every read run in a fork child (single
    /// thread, so `capset` pid 0 and `/proc/self/status` agree — in the
    /// parent they do not, since libtest runs the test on a worker
    /// thread while the status file shows the main thread); the child
    /// reports by exit code and the parent reaps it, so the runner
    /// process itself never sheds. Exit codes: 0 pass, 10 no starting
    /// capabilities, 11 pre-drop read mismatch, 12 drop failed,
    /// 13 the live set did not move, 14 post-drop read mismatch.
    /// Fails loud without privilege instead of self-skipping
    /// (a self-skip is not a pass). Runs alone via
    /// `run-privileged-lib-tests.sh` (`--exact`, `--test-threads=1`),
    /// like every curated privileged cell.
    #[test]
    #[ignore = "privileged: cap read/drop pinned to host truth as root"]
    fn privileged_cap_read_and_drop_match_host_truth() {
        // SAFETY: the child parses status text and `_exit`s on every
        // path, so no destructors run post-fork; it runs alone in the
        // process (see above), so no other thread can hold the
        // allocator lock across the fork.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            let code = match host_truth_cap_eff() {
                Some(raw) if raw != 0 => {
                    let keep = raw & (raw - 1);
                    if read_effective() != Some(raw) {
                        11
                    } else if drop_to_keep(keep).is_err() {
                        12
                    } else if host_truth_cap_eff() != Some(keep) {
                        13
                    } else if read_effective() != Some(keep) {
                        14
                    } else {
                        0
                    }
                }
                _ => 10,
            };
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: `child` is the live fork child above; `status` is a
        // caller-owned out-word.
        let reaped = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(reaped, child, "the drop child must reap");
        assert!(
            libc::WIFEXITED(status),
            "the drop child must exit, not die on a signal"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "the drop child reports: 10 needs capabilities via run-privileged-lib-tests.sh, \
             11 read_effective misreports the pre-drop set, 12 the drop failed, \
             13 the live set did not move to the keep set, 14 read_effective \
             misreports the post-drop set"
        );
    }

    /// Runs `action` (syscalls only, no allocation) in a fork child and
    /// polls the child's own `/proc/<pid>/status` until its
    /// (`CapEff`, `CapAmb`) reaches `expect`, or a one-second deadline.
    /// Returns the last observed pair. The child is killed and reaped, so
    /// the parent's sets are untouched and this is safe in every lane.
    fn child_cap_sets_after(
        expect: (u64, u64),
        action: impl FnOnce() -> std::io::Result<u64>,
    ) -> (Option<u64>, Option<u64>) {
        // SAFETY: the child runs only the syscall-only action, then spins
        // on `usleep` until killed; it `_exit`s on every path, so no
        // destructors run post-fork.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork failed");
        if child == 0 {
            let outcome = action();
            unsafe {
                if outcome.is_err() {
                    libc::_exit(41);
                }
                for _ in 0..200 {
                    libc::usleep(100_000);
                }
                libc::_exit(42);
            }
        }
        let child = child as u32;
        let status_path = format!("/proc/{child}/status");
        let mut observed = (None, None);
        for _ in 0..200 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let Ok(status) = std::fs::read_to_string(&status_path) else {
                break;
            };
            let at = |label: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(label))
                    .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            };
            observed = (at("CapEff:"), at("CapAmb:"));
            if observed == (Some(expect.0), Some(expect.1)) {
                break;
            }
        }
        unsafe {
            libc::kill(child as i32, libc::SIGKILL);
        }
        let mut status = 0;
        unsafe {
            libc::waitpid(child as i32, &mut status, 0);
        }
        observed
    }

    /// The drop runs in a fork child and the parent reads the child's own
    /// `CapEff`: dropping to zero must zero it (non-vacuous as root, where
    /// the child starts with capabilities), and ambient must clear too.
    /// The parent's sets are untouched, so this is safe in every lane.
    #[test]
    fn drop_to_keep_zeroes_a_child_without_touching_the_parent() {
        let parent_before = read_effective();
        let observed = child_cap_sets_after((0, 0), || drop_to_keep(0).map(|()| 0));
        assert_eq!(
            observed,
            (Some(0), Some(0)),
            "the child must reach zero effective+ambient capabilities"
        );
        assert_eq!(read_effective(), parent_before, "the parent keeps its sets");
    }

    /// The startup entry keeps exactly the command's keep set intersected
    /// with what the process holds (non-vacuous as root: `inspect` keeps
    /// the full live set there, including the BPF pair for the identity
    /// witness — controller ruling 2026-11-08, F2).
    #[test]
    fn drop_unneeded_for_command_applies_per_command_keep_sets() {
        let parent_before = read_effective();
        let command = parse(&["inspect", "--pid", "1"]);
        let keep = keep_mask_for_command(&command);
        let expected = parent_before.unwrap_or(0) & keep;
        let observed = child_cap_sets_after((expected, 0), || drop_unneeded_for_command(&command));
        assert_eq!(
            observed,
            (Some(expected), Some(0)),
            "the child must keep exactly the inspect set"
        );
        assert_eq!(read_effective(), parent_before, "the parent keeps its sets");
    }

    /// The DaemonSet grant (`SYS_ADMIN`, `SYS_PTRACE`, `DAC_READ_SEARCH`):
    /// where it lacks a narrow capability the command needs, the keep
    /// must retain `SYS_ADMIN` as the only grant the kernel accepts for
    /// it; where the narrow set is complete, no `SYS_ADMIN` is kept.
    #[test]
    fn sys_admin_fallback_keeps_the_only_grant() {
        let daemonset = (1u64 << CAP_SYS_ADMIN_BIT)
            | (1u64 << CAP_SYS_PTRACE_BIT)
            | (1u64 << CAP_DAC_READ_SEARCH_BIT);
        let sys_admin = 1u64 << CAP_SYS_ADMIN_BIT;
        let live = minimal_live_mask();
        // Doctor needs the BPF pair: the DaemonSet lacks both, so the
        // keep retains SYS_ADMIN; the minimal set holds both, so none.
        let doctor = parse(&["doctor"]);
        assert_ne!(
            keep_mask_for_command_in(daemonset, &doctor) & sys_admin,
            0,
            "doctor under the DaemonSet set must keep SYS_ADMIN for BPF"
        );
        assert_eq!(
            keep_mask_for_command_in(live, &doctor) & sys_admin,
            0,
            "doctor with the minimal set must not keep SYS_ADMIN"
        );
        // Inspect loads the kernel identity witness (BPF), so it needs
        // the BPF pair plus map_files: the DaemonSet lacks all three,
        // so SYS_ADMIN stays; the minimal set holds them, so SYS_ADMIN
        // goes (controller ruling 2026-11-08, F2: inspect keeps CAP_BPF
        // whenever it may load the witness).
        for argv in [vec!["inspect", "--pid", "1"], vec!["inspect", "--system"]] {
            let command = parse(&argv);
            assert_ne!(
                keep_mask_for_command_in(daemonset, &command) & sys_admin,
                0,
                "{argv:?} under the DaemonSet set must keep SYS_ADMIN for the witness BPF load"
            );
            assert_eq!(
                keep_mask_for_command_in(live, &command) & sys_admin,
                0,
                "{argv:?} with the minimal set must not keep SYS_ADMIN"
            );
        }
        // Scan needs the BPF pair plus map_files exactly like inspect
        // (controller ruling 2026-11-08, r2 F1: the shared scan loads
        // the kernel identity witness): the DaemonSet lacks all three,
        // so SYS_ADMIN stays; the minimal set holds them, so SYS_ADMIN
        // goes.
        for argv in [
            vec!["inventory", "--system", "--capture", "scan"],
            vec!["inventory", "--pid", "1", "--capture", "scan"],
        ] {
            let command = parse(&argv);
            assert_ne!(
                keep_mask_for_command_in(daemonset, &command) & sys_admin,
                0,
                "{argv:?} under the DaemonSet set must keep SYS_ADMIN for the witness"
            );
            assert_eq!(
                keep_mask_for_command_in(live, &command) & sys_admin,
                0,
                "{argv:?} with the minimal set must not keep SYS_ADMIN"
            );
        }
        // Scan keeps the witness BPF pair exactly like inspect
        // (controller ruling 2026-11-08, r2 F1): a set that holds
        // map_files but lacks the BPF pair must keep SYS_ADMIN for
        // both inspect (F2) and scan (r2 F1), the only grant the
        // kernel accepts for the witness load.
        let no_bpf = live & !(1u64 << CAP_BPF_BIT);
        for argv in [
            vec!["inspect", "--pid", "1"],
            vec!["inspect", "--system"],
            vec!["inventory", "--system", "--capture", "scan"],
            vec!["inventory", "--pid", "1", "--capture", "scan"],
        ] {
            let command = parse(&argv);
            assert_ne!(
                keep_mask_for_command_in(no_bpf, &command) & sys_admin,
                0,
                "{argv:?} without CAP_BPF must keep SYS_ADMIN for the witness"
            );
        }
        // Live `--system` capture keeps SYS_ADMIN either way (the singles
        // fallback), so the DaemonSet twin pins the kept bit.
        for argv in [
            vec!["inventory", "--system"],
            vec!["profile", "--system", "--duration", "1s"],
        ] {
            let command = parse(&argv);
            assert_ne!(
                keep_mask_for_command_in(daemonset, &command) & sys_admin,
                0,
                "{argv:?} under the DaemonSet set must keep SYS_ADMIN"
            );
        }
        // Post-setup: multi sheds only when CHECKPOINT_RESTORE survives
        // it; the DaemonSet lacks it, so the shed keeps SYS_ADMIN.
        // Owned keeps regardless (controller ruling 2026-11-08, F1).
        assert_eq!(
            post_setup_keep(true, true, false, daemonset),
            daemonset,
            "post-setup under the DaemonSet set must keep SYS_ADMIN for map_files"
        );
        assert_eq!(
            post_setup_keep(true, true, false, live | sys_admin),
            live,
            "post-setup with CHECKPOINT_RESTORE sheds SYS_ADMIN"
        );
        assert_eq!(
            post_setup_keep(true, true, true, live | sys_admin),
            live | sys_admin,
            "owned post-setup keeps SYS_ADMIN (F1)"
        );
        // The capget read agrees with `/proc` (no silent divergence
        // between the shed's input and the observable set).
        assert_eq!(
            read_sets_via_capget().map(|sets| sets.effective).ok(),
            read_effective(),
            "capget and /proc must report the same effective set"
        );
    }

    /// The invoking snapshot for `doctor`: `main` records the effective
    /// set before the startup drop, `doctor` reports it instead of the
    /// dropped live set, and clearing restores live reads. Serialized:
    /// the snapshot is process-global.
    #[test]
    fn invoking_snapshot_reports_snapshot_until_cleared() {
        let _guard = snapshot_test_guard();
        clear_invoking_effective_for_test();
        assert_eq!(invoking_effective(), None);
        set_invoking_effective(0x1234);
        assert_eq!(invoking_effective(), Some(0x1234));
        clear_invoking_effective_for_test();
        assert_eq!(invoking_effective(), None);
    }
}
