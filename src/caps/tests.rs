//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/caps.rs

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

#[test]
fn setcap_command_quotes_every_character_a_shell_may_read() {
    assert!(
        setcap_command("/opt/p11scope@1:2=a,b%c+d/p11scope")
            .ends_with(" '/opt/p11scope@1:2=a,b%c+d/p11scope'")
    );
    assert!(setcap_command("/opt/it's/p11scope").ends_with(" '/opt/it'\\''s/p11scope'"));
}

/// A refusal names only the capabilities gating its own operation:
/// a load refusal never blames checkpoint/restore, a map_files
/// refusal never blames the BPF pair.
#[test]
fn missing_in_scopes_blame_to_the_gated_operation() {
    let full = minimal_live_mask();
    assert!(missing_in(full, &LOAD_BITS).is_empty());
    assert!(missing_in(u64::MAX, &LOAD_BITS).is_empty());
    let names = |missing: Vec<&KnownCap>| missing.iter().map(|cap| cap.name).collect::<Vec<_>>();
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
    let line = user(0).lacking(&missing_in(0, &LOAD_BITS), binary);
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
    let nested = Rights {
        init_user_ns: Some(false),
        ..user(0)
    };
    assert_eq!(
        lacking_note(&nested, &missing, binary),
        None,
        "a proven child userns must not print grant advice"
    );
    let old = user(0).lacking(&missing, binary);
    assert!(old.contains("Grant the minimal set"), "{old}");
    assert!(old.contains("sudo"), "{old}");
    for init_user_ns in [Some(true), None] {
        let rights = Rights {
            init_user_ns,
            ..user(0)
        };
        assert_eq!(
            lacking_note(&rights, &missing, binary),
            Some(old.clone()),
            "{init_user_ns:?} keeps the old clause"
        );
    }
}

/// An ordinary user in the initial user namespace, outside a container.
fn user(effective: u64) -> Rights {
    Rights {
        effective: Some(effective),
        init_user_ns: Some(true),
        euid_root: false,
        container: false,
    }
}

/// `CAP_SYS_ADMIN` alone is enough for BPF, perf and map_files, so none
/// of the three is ever asked for beside it; it reads no other process's
/// memory, and it counts for nothing in a child user namespace.
#[test]
fn sys_admin_covers_what_the_kernel_accepts_it_for() {
    let admin = 1u64 << CAP_SYS_ADMIN_BIT;
    for bits in [&LOAD_BITS[..], &MAP_FILES_BITS[..]] {
        assert_eq!(user(admin).missing(bits), Some(vec![]));
        let nested = Rights {
            init_user_ns: Some(false),
            ..user(admin)
        };
        assert_eq!(nested.missing(bits).unwrap().len(), bits.len());
    }
    assert_eq!(user(admin).missing(&TARGET_READ_BITS).unwrap().len(), 2);
    let unknown = Rights {
        effective: None,
        ..user(0)
    };
    assert_eq!(unknown.missing(&LOAD_BITS), None, "unknown is not missing");
}

/// The advice fits the place: a `setcap` line helps neither in a
/// container, nor a root process started with less, nor in a child user
/// namespace.
#[test]
fn advice_fits_where_we_run() {
    let binary = "/usr/bin/p11scope";
    let user = user(0);
    let container = Rights {
        container: true,
        euid_root: true,
        ..user
    };
    let service = Rights {
        euid_root: true,
        ..user
    };
    let nested = Rights {
        init_user_ns: Some(false),
        ..container
    };
    assert!(user.advice(binary).contains("sudo setcap"));
    assert!(container.advice(binary).contains(CONTAINER_FLAGS));
    assert!(service.advice(binary).contains("service or pod"));
    assert!(nested.advice(binary).contains("on the host"));
    for rights in [container, service, nested] {
        let advice = rights.advice(binary);
        assert!(!advice.contains("setcap"), "{advice}");
        assert!(!advice.contains("sudo"), "{advice}");
    }
}

/// A refused read of another process names the capabilities that are
/// enough for it, never root alone.
#[test]
fn a_refused_process_read_names_the_capability_not_root() {
    let binary = "/usr/bin/p11scope";
    let plain = user(0).read_fix(binary, "inspect --pid 7");
    assert!(plain.contains("needs CAP_SYS_PTRACE"), "{plain}");
    assert!(plain.contains("sudo p11scope inspect --pid 7"), "{plain}");
    for container in [false, true] {
        let root = Rights {
            euid_root: true,
            container,
            ..user(0)
        };
        let text = root.read_fix(binary, "inspect --pid 7");
        assert!(text.contains("needs CAP_SYS_PTRACE"), "{text}");
        assert!(!text.contains("sudo"), "{text}");
    }
    let held = user((1u64 << CAP_SYS_PTRACE_BIT) | (1u64 << CAP_DAC_READ_SEARCH_BIT));
    let text = held.read_fix(binary, "inspect --pid 7");
    assert!(text.contains("something else refuses"), "{text}");
    assert!(!text.contains("sudo"), "{text}");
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
    let daemonset = sys_admin | (1u64 << CAP_SYS_PTRACE_BIT) | (1u64 << CAP_DAC_READ_SEARCH_BIT);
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
    let daemonset = sys_admin | (1u64 << CAP_SYS_PTRACE_BIT) | (1u64 << CAP_DAC_READ_SEARCH_BIT);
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
    // Whatever sets hooks can ask to be told before a library file is written.
    let hooks = live | sys_admin | (1u64 << CAP_LEASE_BIT);
    let run_keep = hooks | set_ids | kill;
    // Live capture without `-o`: minimal set plus the singles fallback.
    for argv in [
        vec!["profile", "--pid", "1"],
        vec!["trace", "--pid", "1"],
        vec!["inventory", "--system"],
    ] {
        assert_eq!(keep_mask_for_command(&parse(&argv)), hooks, "{argv:?}");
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
            hooks | file_out,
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
            hooks | file_out,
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
    let hooks = live | sys_admin | (1u64 << CAP_LEASE_BIT);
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
        assert_eq!(keep_mask_for_command(&parse(&argv)), hooks, "{argv:?}");
    }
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
