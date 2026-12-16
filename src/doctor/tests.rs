//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
/// The exact Multi-row detail for one probe shape: the plain
/// one-line refusal for its cause, with the errno name spelled out
/// (independent of the libc rendering the producer uses).
fn expected_multi_detail(
    stage: crate::attach::MultiHostStage,
    errno_name: Option<&str>,
    cause: &str,
) -> String {
    use crate::attach::MultiHostStage;
    let operation = match stage {
        MultiHostStage::Anchor => "prepare p11scope's self-probe",
        MultiHostStage::ProgramLoad => "load p11scope's BPF programs",
        MultiHostStage::SelfLink => "attach p11scope's probes",
    };
    let doing = match stage {
        MultiHostStage::Anchor => "preparing p11scope's self-probe",
        MultiHostStage::ProgramLoad => "loading p11scope's BPF programs",
        MultiHostStage::SelfLink => "attaching p11scope's probes",
    };
    let reason = errno_name
        .map(|name| format!(" ({name})"))
        .unwrap_or_default();
    let scan = "use 'p11scope inventory --capture scan' or 'p11scope inspect --pid N' \
        for a scan without capture.";
    match cause {
        // The denied wording reads the runner's own mask and user
        // namespace, exactly like the producer's `Display` it mirrors.
        "denied" => crate::attach::denied_line(
            operation,
            &reason,
            crate::caps::read_effective().unwrap_or(0),
            &crate::caps::current_binary(),
            crate::userns::in_init_user_ns(),
        ),
        "unavailable" => format!(
            "live capture unavailable: {doing} is not supported on this host{reason}; \
             run 'p11scope doctor' for host readiness, or {scan}"
        ),
        _ => format!(
            "live capture did not start: {doing} failed{reason}; run 'p11scope doctor' \
             for host readiness, or {scan}"
        ),
    }
}

/// The Next step for a Multi row that carries no kernel-age claim.
const GENERIC_MULTI_NEXT: &str = "review uprobe-multi attach (own libc) in the checks below before retrying qualification or capture";

/// The Next step for a Multi row whose errno names a permission failure.
const UNCLASSIFIED_DENIAL_NEXT: &str = "denial cause is unclassified; inspect the failed operation and launcher policy before changing privileges";

/// The Next step for the same failure without privilege: escalate first.
const RUN_AS_ROOT_NEXT: &str = "run as root: sudo p11scope doctor";

/// The Next step for a probe refusal that proves a pre-Multi kernel.
const PREMULTI_KERNEL_NEXT: &str = "use a host with uprobe-multi (normally Linux 6.6+) for live capture; p11scope inspect --pid <PID> works here without live capture";

// ---- Slice 1b-2 doctor contract (design §10.1) ------------------------

/// Every live-discovery row doctor may print, and the finite vocabulary its
/// detail is drawn from. A row that classified itself any other way is
/// publishing something the operator cannot act on.
const FROZEN_ROWS: [(&str, &[&str]); 7] = [
    ("target loader build", &["bound", "unbound"]),
    ("debug-state hook", &["available", "unavailable"]),
    (
        "loader timing (initial_set)",
        &[
            "qualified_pre_constructor",
            "known_pre_relocation",
            "not in this build",
        ],
    ),
    (
        "loader timing (dlopen)",
        &[
            "qualified_pre_constructor",
            "known_pre_relocation",
            "not in this build",
        ],
    ),
    ("loader-state live read", &["available", "unavailable"]),
    ("live export reads", &["available", "unavailable"]),
    (
        "run initial-set capture",
        &["eligible", "not in this build"],
    ),
];

fn capable_host_environment_rows() -> Vec<Check> {
    [
        "kernel release",
        "BTF /sys/kernel/btf/vmlinux",
        "lockdown",
        "kernel.perf_event_paranoid",
        "kernel.yama.ptrace_scope",
        "effective capabilities",
        "BPF map create",
        UPROBE_ATTACH_SELF_ROW,
        "uretprobe vs seccomp",
        "cgroup version",
        "host program preflight",
        "lifecycle preflight",
    ]
    .into_iter()
    .map(|name| Check {
        name: name.into(),
        status: Status::Ok("ok".into()),
    })
    .collect()
}

/// A minimal statically linked ELF64 executable: one `PT_LOAD`, no
/// `PT_INTERP`. File-only; parsed, never loaded or executed. Shaped
/// like the static musl release build, which has no interpreter.
fn static_exe_fixture(dir: &std::path::Path) -> PathBuf {
    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let mut bytes = vec![0u8; 0x110];
    bytes[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 32, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 1);
    put32(&mut bytes, 64, 1);
    put32(&mut bytes, 68, 5);
    for (at, value) in [
        (72, 0u64),
        (80, 0x400_000),
        (88, 0x400_000),
        (96, 0x110),
        (104, 0x110),
        (112, 0x1000),
    ] {
        put64(&mut bytes, at, value);
    }
    let path = dir.join("static-exe");
    std::fs::write(&path, &bytes).expect("a static fixture");
    path
}

/// Read the `PT_INTERP` path out of an ELF64 executable's
/// bytes: the path, its file range, and the program-header entry
/// (for shrinking the length after a redirect).
fn interp_path_of(bytes: &[u8]) -> (String, usize, usize, usize) {
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    for index in 0..phnum {
        let at = phoff + index * phentsize;
        if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 3 {
            continue;
        }
        let off = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize;
        let bytes = &bytes[off..off + len];
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        return (
            String::from_utf8_lossy(&bytes[..end]).into_owned(),
            off,
            len,
            at,
        );
    }
    panic!("no PT_INTERP in the fixture");
}

/// Point `bytes`' `PT_INTERP` at `target`: the path must fit, and
/// the length shrinks to it (a shorter path over a longer field
/// would read as an embedded NUL, which the parser refuses).
/// A short home for the redirected loader: the test's own temp
/// dir when a short name there fits the interpreter field, else
/// `/tmp` — the field's fixed length sets the budget, not the
/// test, so the fallback stays documented and narrow. Callers
/// remove the file when done.
fn redirected_loader_path(
    dir: &std::path::Path,
    tag: &str,
    interp_len: usize,
) -> std::path::PathBuf {
    let name = format!("l{tag}{}.so", std::process::id());
    let preferred = dir.join(&name);
    if preferred.to_string_lossy().len() < interp_len {
        preferred
    } else {
        std::path::PathBuf::from("/tmp").join(name)
    }
}

fn redirect_interp(bytes: &mut [u8], target: &str) {
    let (_, off, len, entry) = interp_path_of(bytes);
    assert!(
        target.len() < len,
        "the {}-byte redirect fits the {}-byte interpreter field: {target}",
        target.len() + 1,
        len,
    );
    bytes[off..off + target.len()].copy_from_slice(target.as_bytes());
    bytes[off + target.len()] = 0;
    let shrunk = (target.len() + 1) as u64;
    bytes[entry + 32..entry + 40].copy_from_slice(&shrunk.to_le_bytes());
    bytes[entry + 40..entry + 48].copy_from_slice(&shrunk.to_le_bytes());
}

/// A sparse provider in the libLLVM shape: headers up front, the
/// dynamic segment, section table and symbol/string/hash tables
/// past the prefix retention. The loader resolves
/// `C_GetFunctionList` from the far tables.
fn write_scattered_provider(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    use p11scope_manifest::elf::MAX_BOUNDED_PROOF_BYTES;
    use std::os::unix::fs::FileExt as _;
    const VBASE: u64 = 0x400_000;
    const CODE_OFF: u64 = 0x1000;
    const DYN_LEN: u64 = 128;
    let va = |off: u64| VBASE + off;
    let dyn_off = MAX_BOUNDED_PROOF_BYTES + 0x1000;
    let sh_off = MAX_BOUNDED_PROOF_BYTES + 0x2000;
    let sym_off = MAX_BOUNDED_PROOF_BYTES + 0x3000;
    let str_off = MAX_BOUNDED_PROOF_BYTES + 0x3100;
    let hash_off = MAX_BOUNDED_PROOF_BYTES + 0x3200;
    let file_len = MAX_BOUNDED_PROOF_BYTES + 0x4000;
    fn put16(bytes: &mut [u8], at: usize, value: u16) {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let mut head = vec![0u8; 64 + 4 * 56];
    head[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
    put16(&mut head, 16, 3);
    put16(&mut head, 18, 62);
    put32(&mut head, 20, 1);
    put64(&mut head, 32, 64);
    put64(&mut head, 40, sh_off);
    put16(&mut head, 52, 64);
    put16(&mut head, 54, 56);
    put16(&mut head, 56, 4);
    put16(&mut head, 58, 64);
    put16(&mut head, 60, 5);
    put32(&mut head, 64, 1);
    put32(&mut head, 68, 5);
    put64(&mut head, 72, 0);
    put64(&mut head, 80, VBASE);
    put64(&mut head, 88, VBASE);
    put64(&mut head, 96, 0x2000);
    put64(&mut head, 104, 0x2000);
    put64(&mut head, 112, 0x1000);
    put32(&mut head, 120, 1);
    put32(&mut head, 124, 6);
    put64(&mut head, 128, MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 136, va(MAX_BOUNDED_PROOF_BYTES));
    put64(&mut head, 144, va(MAX_BOUNDED_PROOF_BYTES));
    put64(&mut head, 152, file_len - MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 160, file_len - MAX_BOUNDED_PROOF_BYTES);
    put64(&mut head, 168, 0x1000);
    put32(&mut head, 176, 2);
    put32(&mut head, 180, 6);
    put64(&mut head, 184, dyn_off);
    put64(&mut head, 192, va(dyn_off));
    put64(&mut head, 200, va(dyn_off));
    put64(&mut head, 208, DYN_LEN);
    put64(&mut head, 216, DYN_LEN);
    put64(&mut head, 224, 8);
    put32(&mut head, 232, 0x6474_e551);
    put32(&mut head, 236, 6);
    put64(&mut head, 280, 0x10);
    let strtab = b"\0C_GetFunctionList\0printf\0".to_vec();
    let mut sections = vec![0u8; 5 * 64];
    let section =
        |sections: &mut [u8], index: usize, stype: u32, off: u64, size: u64, link: u32| {
            let at = index * 64;
            put32(sections, at + 4, stype);
            put64(sections, at + 16, va(off));
            put64(sections, at + 24, off);
            put64(sections, at + 32, size);
            put32(sections, at + 40, link);
        };
    section(&mut sections, 1, 11, sym_off, 72, 2);
    put32(&mut sections, 64 + 44, 1);
    put64(&mut sections, 64 + 56, 24);
    section(&mut sections, 2, 3, str_off, strtab.len() as u64, 0);
    section(&mut sections, 3, 5, hash_off, 24, 1);
    section(&mut sections, 4, 6, dyn_off, DYN_LEN, 2);
    put64(&mut sections, 4 * 64 + 56, 16);
    let mut dynamic_bytes = vec![0u8; DYN_LEN as usize];
    let mut entry = |at: usize, tag: i64, value: u64| {
        dynamic_bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        dynamic_bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    };
    entry(0, 6, va(sym_off));
    entry(16, 5, va(str_off));
    entry(32, 10, strtab.len() as u64);
    entry(48, 4, va(hash_off));
    entry(64, 11, 24);
    entry(80, 0, 0);
    let mut dynsym = vec![0u8; 72];
    dynsym[24..28].copy_from_slice(&1u32.to_le_bytes());
    dynsym[28] = 0x12;
    dynsym[30..32].copy_from_slice(&1u16.to_le_bytes());
    dynsym[32..40].copy_from_slice(&va(CODE_OFF).to_le_bytes());
    dynsym[40..48].copy_from_slice(&1u64.to_le_bytes());
    dynsym[48..52].copy_from_slice(&19u32.to_le_bytes());
    dynsym[52] = 0x10;
    let mut hash = vec![0u8; 24];
    put32(&mut hash, 0, 1);
    put32(&mut hash, 4, 3);
    put32(&mut hash, 8, 1);
    put32(&mut hash, 16, 2);
    let path = dir.join(name);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    file.set_len(file_len).unwrap();
    file.write_at(&head, 0).unwrap();
    file.write_at(&[0xC3], CODE_OFF).unwrap();
    file.write_at(&dynamic_bytes, dyn_off).unwrap();
    file.write_at(&sections, sh_off).unwrap();
    file.write_at(&dynsym, sym_off).unwrap();
    file.write_at(&strtab, str_off).unwrap();
    file.write_at(&hash, hash_off).unwrap();
    path
}

fn concise_checks() -> Vec<Check> {
    // The failure detail deliberately names no errno: the EPERM Next
    // step depends on privilege (see next_step_for), which the test
    // runner's own uid must not decide.
    vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Fail("out of memory".into()),
        },
        Check {
            name: "kernel release".into(),
            status: Status::Ok("7.0.0 (informational)".into()),
        },
        Check {
            name: "kernel.yama.ptrace_scope".into(),
            status: Status::Warn("1 - needs CAP_SYS_PTRACE".into()),
        },
        Check {
            name: "run initial-set capture".into(),
            status: Status::NotApplicable("not in this build".into()),
        },
        Check {
            name: "target readability".into(),
            status: Status::NotApplicable("no --pid".into()),
        },
    ]
}
mod checks;
mod lanes;
mod output;
mod progress;
mod report;
