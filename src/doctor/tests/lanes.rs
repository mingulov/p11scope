//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests (lanes).
use super::*;

/// With the five-capability set (sufficient, no `CAP_SYS_ADMIN`),
/// the verdict names file learning as unavailable in one info
/// line — never a warning row. Both renders carry it: the default
/// line is where a five-cap operator looks.
#[test]
fn verdict_names_file_learning_unavailable_on_a_sufficient_set_without_admin() {
    let without_admin = vec![
        Check {
            name: "effective capabilities".into(),
            status: Status::Ok("CAP_BPF held".into()),
        },
        Check {
            name: "file learning".into(),
            status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()),
        },
    ];
    for line in [
        verdict_line(&without_admin),
        verdict_line_concise(&without_admin),
    ] {
        assert!(
            line.contains("file learning unavailable (needs CAP_SYS_ADMIN)"),
            "{line}"
        );
    }
    // Admin held: learning can mark, so the verdict stays silent.
    let held = vec![
        Check {
            name: "effective capabilities".into(),
            status: Status::Ok("CAP_SYS_ADMIN held".into()),
        },
        Check {
            name: "file learning".into(),
            status: Status::Ok("available".into()),
        },
    ];
    assert!(!verdict_line(&held).contains("file learning"), "{held:?}");
    // Capabilities lacking: the capabilities warning covers it, so
    // the file-learning fragment stays out of the way.
    let lacking = vec![
        Check {
            name: "effective capabilities".into(),
            status: Status::Warn("missing CAP_BPF".into()),
        },
        Check {
            name: "file learning".into(),
            status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()),
        },
    ];
    assert!(
        !verdict_line(&lacking).contains("file learning"),
        "{lacking:?}"
    );
}
/// A degraded timing value is a warning: it makes complete timing
/// unavailable without making every capture lane fatal. A requested lane
/// that is genuinely unavailable stays nonzero.
#[test]
fn a_degraded_timing_row_warns_while_a_requested_lane_still_refuses() {
    let degraded = vec![
        Check {
            name: "uprobe attach (self)".into(),
            status: Status::Ok("attached and detached".into()),
        },
        Check {
            name: "loader timing (dlopen)".into(),
            status: Status::Warn("unproven".into()),
        },
    ];
    assert_eq!(verdict(&degraded), 0);

    let mut refused = degraded.clone();
    refused.push(Check {
        name: "run initial-set capture".into(),
        status: Status::Fail("none".into()),
    });
    assert_eq!(
        verdict(&refused),
        1,
        "a requested lane that cannot run is nonzero"
    );
}
#[test]
fn cgroup_version_reports_unified_when_controllers_and_self_entry_agree() {
    let dir = tempfile::tempdir().unwrap();
    let controllers = dir.path().join("cgroup.controllers");
    std::fs::write(&controllers, "cpuset cpu io memory\n").unwrap();
    let self_cgroup = dir.path().join("cgroup");
    std::fs::write(&self_cgroup, "0::/user.slice\n").unwrap();
    let check = cgroup_version_check_at(&controllers, &self_cgroup);
    assert_eq!(check.name, "cgroup version");
    assert!(
        matches!(check.status, Status::Ok(_)),
        "unified hierarchy must pass: {:?}",
        check.status
    );
}
#[test]
fn cgroup_version_fails_loudly_without_unified_hierarchy() {
    let dir = tempfile::tempdir().unwrap();
    // v1-style self entries and no controllers file at all.
    let self_cgroup = dir.path().join("cgroup");
    std::fs::write(
        &self_cgroup,
        "2:cpu,cpuacct:/user.slice\n1:name=systemd:/user.slice\n",
    )
    .unwrap();
    let check = cgroup_version_check_at(&dir.path().join("cgroup.controllers"), &self_cgroup);
    let detail = match check.status {
        Status::Fail(detail) => detail,
        status => panic!("a v1 host must fail loudly: {status:?}"),
    };
    assert!(
        detail.contains("cgroup v2"),
        "the failure must name the requirement: {detail}"
    );
}
/// `probe` loads and attaches BPF; nothing of it may outlive the call.
#[test]
fn no_bpf_program_link_or_map_survives_a_doctor_probe() {
    const TEST: &str = "doctor::tests::lanes::no_bpf_program_link_or_map_survives_a_doctor_probe";
    // A process of its own: the descriptors of tests beside it count too.
    if !crate::test_support::isolation::enter(TEST, "doctor-probe") {
        return;
    }
    let bpf_descriptors = || {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
            .filter(|target| target.to_string_lossy().contains("bpf"))
            .count()
    };
    let before = bpf_descriptors();
    let _ = probe(None, None);
    assert_eq!(
        bpf_descriptors(),
        before,
        "doctor left a BPF program, link, or map loaded"
    );
}
/// HIGH-5: the loader timing rows and `run initial-set capture` read
/// n/a on every host because this build's timing catalog is empty. They
/// are limits of the build, not of the host, so a host whose every
/// other row is clean must pass `--extra-strict` — and the refusal/pass
/// line still names them, so nothing is hidden.
#[test]
fn extra_strict_passes_a_capable_host_whatever_this_build_cannot_prove() {
    use crate::fixture_guard::DieWithParent as _;

    // Probe a small owned child, not this test binary: the live checks
    // snapshot the target executable, and instrumented builds exceed
    // the object limit. The host loader is the same either way.
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .unwrap();
    let mut checks = capable_host_environment_rows();
    checks.extend(live_discovery_checks(Some(child.id()), true));
    child.kill().unwrap();
    child.wait().unwrap();
    let names = |checks: &[Check]| {
        extra_strict_violations(checks)
            .iter()
            .map(|check| check.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&checks), Vec::<String>::new());
    assert_eq!(verdict_extra_strict(&checks), 0);
    let rendered = render_extra_strict(&checks);
    assert!(
        rendered.contains("extra-strict: no qualification violations"),
        "{rendered}"
    );
    for row in [
        "loader timing (initial_set)",
        "loader timing (dlopen)",
        "run initial-set capture",
    ] {
        let line = rendered
            .lines()
            .find(|line| line.starts_with("extra-strict: not counted"))
            .unwrap_or_else(|| panic!("no not-counted line:\n{rendered}"));
        assert!(line.contains(row), "{line}");
    }

    // A real host problem still refuses, beside the exempt rows.
    checks[0].status = Status::Warn("below floor".into());
    assert_eq!(names(&checks), vec!["kernel release".to_string()]);
    // And a build-limit row with a value this build could reach (a
    // future catalog) is no longer exempt.
    let mut failed = capable_host_environment_rows();
    failed.push(Check {
        name: "run initial-set capture".into(),
        status: Status::Fail("refused".into()),
    });
    assert_eq!(verdict_extra_strict(&failed), 1);
}
/// A static executable offers no loader to assess: no `PT_INTERP`
/// means no sample, not an unbound loader. An unreadable path is no
/// sample either.
#[test]
fn a_static_executable_offers_no_loader_sample() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let fixture = static_exe_fixture(dir.path());
    let file = std::fs::File::open(&fixture).expect("the fixture opens");
    let snapshot = scopekit_elf::ElfSnapshot::read(&file).expect("the fixture parses");
    assert_eq!(snapshot.interpreter(), None);
    assert_eq!(
        loader_sample_at(&fixture.to_string_lossy()),
        None,
        "a static executable is no loader sample"
    );
    assert_eq!(loader_sample_at("/nonexistent-doctor-sample"), None);
}
/// The loader rows are per-target checks: without `--pid` there
/// is no target to assess, so they read not applicable — never a
/// warning about the observer's own (possibly static) binary.
#[test]
fn live_discovery_checks_without_pid_names_loader_rows_not_applicable() {
    let checks = live_discovery_checks(None, true);
    for name in [
        "target loader build",
        "debug-state hook",
        "loader-state live read",
    ] {
        let check = checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
        assert_eq!(
            check.status,
            Status::NotApplicable("no --pid".into()),
            "{name}"
        );
    }
}
/// The healthy twin: with `--pid` the same rows assess exactly
/// that target's loader — a dynamic target reads bound/available.
#[test]
fn live_discovery_checks_with_pid_assesses_the_target_loader() {
    use crate::fixture_guard::DieWithParent as _;

    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .expect("a dynamic control process");
    let checks = live_discovery_checks(Some(child.id()), true);
    child.kill().expect("the control process dies");
    child.wait().expect("the control process is reaped");
    for (name, detail) in [
        ("target loader build", "bound"),
        ("debug-state hook", "available"),
        ("loader-state live read", "available"),
    ] {
        let check = checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
        assert_eq!(check.status, Status::Ok(detail.into()), "{name}");
    }
}
/// An explicit `--pid` assesses exactly that target's loader.
#[test]
fn pid_loader_sample_stays_exact() {
    assert_eq!(loader_sample_exes(42), vec!["/proc/42/exe".to_string()]);
}
/// The sample list resolves to the first sample that offers loader
/// facts: a static first sample falls through to a dynamic one, and
/// an all-static list stays unbound, as before.
#[test]
fn loader_facts_fall_through_a_static_sample_to_a_dynamic_one() {
    use crate::fixture_guard::DieWithParent as _;

    let dir = tempfile::tempdir().expect("a fixture directory");
    let blocked = static_exe_fixture(dir.path())
        .to_string_lossy()
        .into_owned();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()
        .expect("a dynamic control process");
    let dynamic = format!("/proc/{}/exe", child.id());
    let expected = loader_sample_at(&dynamic).expect("a dynamic executable offers a sample");
    assert_eq!(loader_facts_from(&[blocked.clone(), dynamic]), expected);
    assert_eq!(
        loader_facts_from(&[blocked.clone(), blocked]),
        (false, false, false)
    );
    assert_eq!(loader_facts_from(&[]), (false, false, false));
    child.kill().expect("the control process dies");
    child.wait().expect("the control process is reaped");
}
#[test]
fn redirected_loader_path_prefers_the_provided_dir() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let roomy = redirected_loader_path(dir.path(), "t", 4096);
    assert_eq!(
        roomy.parent(),
        Some(dir.path()),
        "a fitting field keeps the provided dir: {roomy:?}"
    );
    let tight = redirected_loader_path(dir.path(), "t", 10);
    assert_eq!(
        tight.parent(),
        Some(std::path::Path::new("/tmp")),
        "an over-long field falls back to /tmp: {tight:?}"
    );
}
/// A dynamic executable whose loader lost its section table is
/// doubt, never a bound negative: the section-driven walk cannot
/// see the loader's hook or state, so the sample is unbound.
#[test]
fn loader_sample_at_marks_a_sectionless_loader_unbound() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let c = dir.path().join("hello.c");
    let exe = dir.path().join("hello");
    std::fs::write(&c, "int main(void){return 0;}\n").unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-o"])
            .arg(&exe)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&exe).unwrap();
    let (interp, _, interp_len, _) = interp_path_of(&bytes);
    // The redirected loader lives at a short path (read, never
    // executed) so it fits any host interpreter field.
    let redirected = redirected_loader_path(dir.path(), "", interp_len);
    let mut loader = std::fs::read(&interp).expect("the system loader reads");
    loader[40..48].copy_from_slice(&0u64.to_le_bytes());
    loader[60..62].copy_from_slice(&0u16.to_le_bytes());
    loader[62..64].copy_from_slice(&0u16.to_le_bytes());
    std::fs::write(&redirected, &loader).unwrap();
    let mut patched = bytes.clone();
    redirect_interp(&mut patched, &redirected.to_string_lossy());
    let patched_exe = dir.path().join("hello-patched");
    std::fs::write(&patched_exe, &patched).unwrap();

    assert_eq!(
        loader_sample_at(&patched_exe.to_string_lossy()),
        Some((false, false, false)),
        "a section-less loader is unbound doubt, not a bound negative"
    );
    let _ = std::fs::remove_file(&redirected);
}
/// Fifty gibibytes of prefix prove exactly what the whole bytes
/// would: a grown executable samples like its small twin, and a
/// grown loader binds like its small twin — on bounded memory.
#[test]
fn loader_sample_at_proves_a_fifty_gigabyte_prefix() {
    const FIFTY_GIB: u64 = 50 * 1024 * 1024 * 1024;
    let dir = tempfile::tempdir().expect("a fixture directory");
    let c = dir.path().join("hello.c");
    let exe = dir.path().join("hello");
    std::fs::write(&c, "int main(void){return 0;}\n").unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-o"])
            .arg(&exe)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&exe).unwrap();
    // Differential only: whatever the host loader offers, the
    // grown twins must offer the same (never pinned absolute, so
    // a libc without the hook still passes).
    let expected = loader_sample_at(&exe.to_string_lossy()).expect("the small executable samples");

    // The executable grown sparse: same sample, bounded reads.
    let grown_exe = dir.path().join("hello-grown");
    std::fs::write(&grown_exe, &bytes).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&grown_exe)
        .unwrap();
    file.set_len(FIFTY_GIB).unwrap();
    drop(file);
    assert_eq!(
        loader_sample_at(&grown_exe.to_string_lossy()),
        Some(expected),
        "a fifty-gigabyte executable samples like its small twin"
    );

    // The loader grown sparse behind a redirected interpreter.
    let (interp, _, interp_len, _) = interp_path_of(&bytes);
    let redirected = redirected_loader_path(dir.path(), "g", interp_len);
    let loader = std::fs::read(&interp).expect("the system loader reads");
    std::fs::write(&redirected, &loader).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&redirected)
        .unwrap();
    file.set_len(FIFTY_GIB).unwrap();
    drop(file);
    let mut patched = bytes.clone();
    redirect_interp(&mut patched, &redirected.to_string_lossy());
    let patched_exe = dir.path().join("hello-loader-grown");
    std::fs::write(&patched_exe, &patched).unwrap();
    assert_eq!(
        loader_sample_at(&patched_exe.to_string_lossy()),
        Some(expected),
        "a fifty-gigabyte loader binds like its small twin"
    );
    let _ = std::fs::remove_file(&redirected);
}
/// The readability proof survives a fifty-gigabyte executable
/// mapping: the target maps a grown provider `PROT_EXEC`, the
/// proof reads it bounded, and the provider counts.
#[test]
fn target_readability_survives_a_fifty_gigabyte_mapping() {
    use crate::fixture_guard::DieWithParent as _;
    use std::io::Read as _;

    const FIFTY_GIB: u64 = 50 * 1024 * 1024 * 1024;
    let dir = tempfile::tempdir().expect("a fixture directory");
    let c = dir.path().join("vendor.c");
    let so = dir.path().join("libvendor.so");
    std::fs::write(
        &c,
        "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&so)
            .arg(&c)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(&so).unwrap();
    let grown = dir.path().join("libgrown.so");
    std::fs::write(&grown, &bytes).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&grown)
        .unwrap();
    file.set_len(FIFTY_GIB).unwrap();
    drop(file);

    // A child that maps the grown file executable, then signals
    // readiness on stdout (a blocking byte, never a sleep).
    let mapper_c = dir.path().join("mapper.c");
    std::fs::write(
        &mapper_c,
        r#"
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
int fd = open(argv[1], O_RDONLY);
if (fd < 0) return 1;
off_t len = lseek(fd, 0, SEEK_END);
void *p = mmap(NULL, (size_t)len, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
if (p == MAP_FAILED) return 2;
if (write(STDOUT_FILENO, "R", 1) != 1) return 3;
pause();
return 0;
}
"#,
    )
    .unwrap();
    let mapper = dir.path().join("mapper");
    assert!(
        std::process::Command::new("gcc")
            .args(["-O2", "-o"])
            .arg(&mapper)
            .arg(&mapper_c)
            .status()
            .unwrap()
            .success()
    );
    let mut child = std::process::Command::new(&mapper)
        .arg(&grown)
        .stdout(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("the mapping child spawns");
    let mut ready = [0u8; 1];
    child
        .stdout
        .as_mut()
        .expect("the child pipes readiness")
        .read_exact(&mut ready)
        .expect("the child maps before the proof runs");
    assert_eq!(ready, [b'R']);

    let providers =
        assess_target_readability(child.id()).expect("the proof completes on bounded memory");
    assert!(providers >= 1, "the grown provider counts: {providers}");
    child.kill().expect("the mapping child dies");
    child.wait().expect("the mapping child is reaped");
}
/// A past-retention provider counts: its export tables sit past
/// the prefix retention, so prefix-only code refuses it for size
/// while the ranged proof resolves the export. Kills the old
/// `exports_matching_bounded` call in target readability.
#[test]
fn target_readability_counts_a_past_retention_provider() {
    use crate::fixture_guard::DieWithParent as _;
    use std::io::Read as _;

    let dir = tempfile::tempdir().expect("a fixture directory");
    let grown = write_scattered_provider(dir.path(), "libscattered.so");
    let mapper_c = dir.path().join("mapper.c");
    std::fs::write(
        &mapper_c,
        r#"
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
int fd = open(argv[1], O_RDONLY);
if (fd < 0) return 1;
off_t len = lseek(fd, 0, SEEK_END);
void *p = mmap(NULL, (size_t)len, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
if (p == MAP_FAILED) return 2;
if (write(STDOUT_FILENO, "R", 1) != 1) return 3;
pause();
return 0;
}
"#,
    )
    .unwrap();
    let mapper = dir.path().join("mapper");
    assert!(
        std::process::Command::new("gcc")
            .args(["-O2", "-o"])
            .arg(&mapper)
            .arg(&mapper_c)
            .status()
            .unwrap()
            .success()
    );
    let mut child = std::process::Command::new(&mapper)
        .arg(&grown)
        .stdout(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("the mapping child spawns");
    let mut ready = [0u8; 1];
    child
        .stdout
        .as_mut()
        .expect("the child pipes readiness")
        .read_exact(&mut ready)
        .expect("the child maps before the proof runs");
    assert_eq!(ready, [b'R']);

    let providers = assess_target_readability(child.id())
        .expect("a provable past-retention provider is never refused for size");
    assert!(providers >= 1, "the scattered provider counts: {providers}");
    child.kill().expect("the mapping child dies");
    child.wait().expect("the mapping child is reaped");
}
/// The self-probe anchor still binds: the observer's own libc (or
/// its own text on static builds) offers an attach offset.
#[test]
fn self_probe_anchor_binds() {
    let (path, offset) = self_probe_anchor().expect("the anchor binds");
    if path.to_string_lossy().contains("libc") {
        assert!(offset > 0, "getpid sits past the headers: {offset:#x}");
    }
}
/// HIGH-5: a restrictive sysctl is only a limit for a process that
/// lacks the capability which lifts it. As root on stock Ubuntu
/// (`perf_event_paranoid=4`, `ptrace_scope=1`) neither row limits the
/// capture, so neither may fail `--extra-strict`; unprivileged, both
/// still warn, and `ptrace_scope=3` binds even root. The paranoid half
/// runs through the row's own constructor on the singles (below-6.9)
/// branch, where the lift still applies.
#[test]
fn a_sysctl_lifted_by_a_held_capability_is_not_a_warning() {
    let paranoid = |held| {
        paranoid_status(
            Ok("4\n".into()),
            "/proc/sys/kernel/perf_event_paranoid",
            held,
            false,
        )
    };
    let Status::Ok(detail) = paranoid(true) else {
        panic!(
            "CAP_SYS_ADMIN lifts perf_event_paranoid: {:?}",
            paranoid(true)
        );
    };
    assert!(detail.starts_with("4 - "), "{detail}");
    assert!(
        detail.contains("this process has CAP_SYS_ADMIN"),
        "{detail}"
    );
    assert!(matches!(paranoid(false), Status::Warn(_)));

    let ptrace = |value: &str, held| {
        sysctl_status(
            Ok(value.into()),
            "/proc/sys/kernel/yama/ptrace_scope",
            1,
            "same-uid non-descendants need CAP_SYS_PTRACE",
            Some(SysctlLift {
                capability: "CAP_SYS_PTRACE",
                up_to: 2,
                held,
            }),
        )
    };
    assert!(matches!(ptrace("1", true), Status::Ok(_)));
    assert!(matches!(ptrace("1", false), Status::Warn(_)));
    assert!(matches!(ptrace("3", true), Status::Warn(_)));
}
/// F3 + DR-K8S-3: on a multi-capable kernel paranoid does not
/// gate uprobe-multi links — every probe attaches through them now —
/// but at 3 or above it still refuses `perf_event_open` without
/// CAP_SYS_ADMIN, which only the singles fallback uses. So the row
/// warns there unless CAP_SYS_ADMIN is held, scopes the need to
/// `--attach-backend singles`, and never claims the lane's probes
/// need it.
#[test]
fn paranoid_row_on_multi_kernels_names_what_still_needs_cap_sys_admin() {
    let row = |value: &str, held| {
        paranoid_status(
            Ok(value.into()),
            "/proc/sys/kernel/perf_event_paranoid",
            held,
            true,
        )
    };
    for value in ["3\n", "4\n"] {
        let Status::Warn(detail) = row(value, false) else {
            panic!(
                "paranoid {value:?} without CAP_SYS_ADMIN must warn: {:?}",
                row(value, false)
            );
        };
        assert!(
            detail.starts_with(&format!("{} - ", value.trim())),
            "{detail}"
        );
        assert!(detail.contains("uprobe-multi"), "{detail}");
        assert!(detail.contains("--attach-backend singles"), "{detail}");
        assert!(!detail.contains("uretprobe self-probe"), "{detail}");
        assert!(!detail.contains("live-discovery"), "{detail}");
        assert!(!detail.contains("suffice"), "{detail}");
        let Status::Ok(detail) = row(value, true) else {
            panic!(
                "CAP_SYS_ADMIN lifts paranoid {value:?}: {:?}",
                row(value, true)
            );
        };
        assert!(detail.contains("CAP_SYS_ADMIN"), "{detail}");
        assert!(detail.contains("singles fallback"), "{detail}");
    }
    for value in ["-1\n", "0\n", "1\n", "2\n"] {
        let Status::Ok(detail) = row(value, false) else {
            panic!(
                "paranoid {value:?} gates nothing for CAP_PERFMON: {:?}",
                row(value, false)
            );
        };
        assert!(detail.contains("CAP_BPF+CAP_PERFMON suffice"), "{detail}");
    }
    assert!(matches!(row("x\n", false), Status::Warn(_)));
}
/// DR-K8S-1: the `PID namespace` row. Initial is `ok`; a nested or
/// unreadable namespace warns (cgroup/system captures stay PARTIAL)
/// and FAILs when `--pid` was requested, because that capture is
/// refused. The FAIL gates the exit code, names the refusal on the
/// verdict line, and keeps the tier below T4.
#[test]
fn the_pid_namespace_row_refuses_a_requested_pid_scope_outside_the_initial_namespace() {
    use crate::pidns::{ObserverPidNs, PidNumbering, ProcView};
    let with = |observer| PidNumbering {
        observer,
        proc_view: ProcView::Own,
    };
    let initial = pid_namespace_check(&PidNumbering::agreeing(), true);
    assert_eq!(initial.name, PID_NAMESPACE_ROW);
    assert!(
        matches!(&initial.status, Status::Ok(d) if d.starts_with("initial")),
        "{initial:?}"
    );
    let foreign = PidNumbering {
        observer: ObserverPidNs::Initial,
        proc_view: ProcView::Foreign("/proc/self: gone".into()),
    };
    for numbering in [
        with(ObserverPidNs::Nested),
        with(ObserverPidNs::Unknown("gone".into())),
        foreign.clone(),
    ] {
        let observer = &numbering.observer;
        let Status::Warn(detail) = pid_namespace_check(&numbering, false).status else {
            panic!("{observer:?} without --pid must warn");
        };
        assert!(detail.starts_with(observer.label()), "{detail}");
        assert!(detail.contains("pid_namespace"), "{detail}");
        let Status::Fail(detail) = pid_namespace_check(&numbering, true).status else {
            panic!("{observer:?} with --pid must fail");
        };
        assert!(detail.contains("pid-namespace-mismatch"), "{detail}");
    }
    // DR-RETRO-PIDNS-2: a /proc with no entry for this observer fails
    // the row for every scope, saying every capture except inventory
    // --system is refused (inventory --system warns and carries the
    // pid namespace gap instead: inventory/mod.rs lets that scope
    // through, run.rs refuses every classic scope by name).
    let unserved = PidNumbering {
        observer: ObserverPidNs::Unknown("gone".into()),
        proc_view: ProcView::Unserved("/proc/self: ENOENT".into()),
    };
    for pid_requested in [false, true] {
        let Status::Fail(detail) = pid_namespace_check(&unserved, pid_requested).status else {
            panic!("an unserved /proc must fail the row");
        };
        assert!(
            detail.contains("every capture except inventory --system is refused"),
            "{detail}"
        );
        assert!(
            detail.contains("inventory --system warns and carries the pid namespace gap"),
            "{detail}"
        );
        assert!(
            detail
                .contains("/proc numbering foreign, no entry for this process: /proc/self: ENOENT"),
            "{detail}"
        );
    }
    let unknown = pid_namespace_check(&with(ObserverPidNs::Unknown("gone".into())), false);
    let foreign_row = pid_namespace_check(&foreign, false);
    assert!(
        matches!(&foreign_row.status, Status::Warn(d) if d.contains("/proc numbering foreign: /proc/self: gone")),
        "{foreign_row:?}"
    );
    assert!(
        matches!(&unknown.status, Status::Warn(d) if d.contains("(gone)")),
        "{unknown:?}"
    );

    let ok_row = |name: &str| Check {
        name: name.into(),
        status: Status::Ok("ok".into()),
    };
    let mut checks = vec![
        ok_row("BPF map create"),
        ok_row(UPROBE_ATTACH_SELF_ROW),
        ok_row("host program preflight"),
        ok_row("target readability"),
        ok_row("lifecycle preflight"),
        ok_row("scope preflight"),
        pid_namespace_check(&PidNumbering::agreeing(), true),
        ok_row("uprobe-multi attach (own libc)"),
    ];
    assert_eq!(verdict(&checks), 0);
    assert_eq!(capability_tier(&checks).tier, CapabilityTier::T4);
    assert!(!verdict_line(&checks).contains("PID scope"));
    checks[6] = pid_namespace_check(&with(ObserverPidNs::Nested), false);
    assert_eq!(verdict(&checks), 0, "a warning does not gate");
    assert!(
        verdict_line(&checks).starts_with("verdict: capture available; "),
        "{}",
        verdict_line(&checks)
    );
    assert!(verdict_line(&checks).contains("PID scope unavailable"));
    checks[6] = pid_namespace_check(&with(ObserverPidNs::Nested), true);
    assert_eq!(verdict(&checks), 1, "a refused --pid lane gates");
    assert_eq!(capability_tier(&checks).tier, CapabilityTier::T3);
    assert!(verdict_line(&checks).contains("PID scope unavailable"));
}
/// F3: below the multi floor the per-probe path still needs the old
/// rule — restrictive paranoid warns verbatim, `CAP_SYS_ADMIN` lifts.
#[test]
fn paranoid_row_keeps_the_sysadmin_rule_below_the_multi_floor() {
    let warn = paranoid_status(
        Ok("4\n".into()),
        "/proc/sys/kernel/perf_event_paranoid",
        false,
        false,
    );
    let Status::Warn(detail) = warn else {
        panic!("the per-probe path must still warn: {warn:?}");
    };
    assert!(
        detail.contains("uprobes need CAP_SYS_ADMIN on this host"),
        "{detail}"
    );
    assert!(
        matches!(
            paranoid_status(
                Ok("4\n".into()),
                "/proc/sys/kernel/perf_event_paranoid",
                true,
                false,
            ),
            Status::Ok(_)
        ),
        "CAP_SYS_ADMIN still lifts paranoid below 6.9"
    );
}
// T2 extra-strict (RED): any Warn refuses, even where the default
// verdict stays green.
#[test]
fn extra_strict_refuses_on_any_warn() {
    let checks = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        },
        Check {
            name: "kernel.perf_event_paranoid".into(),
            status: Status::Warn("4 - needs privilege".into()),
        },
    ];
    assert_eq!(verdict(&checks), 0, "default verdict tolerates warns");
    assert_eq!(verdict_extra_strict(&checks), 1);
    let names: Vec<&str> = extra_strict_violations(&checks)
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, vec!["kernel.perf_event_paranoid"]);
}
// T2 extra-strict (RED): a Fail outside the gated rows refuses too.
#[test]
fn extra_strict_refuses_on_fail_outside_gated_rows() {
    let checks = vec![Check {
        name: "kernel release".into(),
        status: Status::Fail("below floor".into()),
    }];
    assert_eq!(verdict(&checks), 0, "kernel release is not a gated row");
    assert_eq!(verdict_extra_strict(&checks), 1);
    assert_eq!(extra_strict_violations(&checks).len(), 1);
}
// T2 extra-strict (RED): Ok and NotApplicable rows never violate.
#[test]
fn extra_strict_passes_all_ok_and_not_applicable() {
    let checks = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        },
        Check {
            name: "target readability".into(),
            status: Status::NotApplicable("no --pid".into()),
        },
    ];
    assert_eq!(verdict_extra_strict(&checks), 0);
    assert!(extra_strict_violations(&checks).is_empty());
}
// T2 extra-strict (RED): the render names every violating row.
// HIGH-5: `loader timing (dlopen): unproven` used to be the sample warn
// here; it is a by-design limit of this build now listed as not counted,
// so a genuine host warning stands in for it.
#[test]
fn extra_strict_render_names_violating_rows() {
    let checks = vec![
        Check {
            name: "BPF map create".into(),
            status: Status::Fail("EPERM".into()),
        },
        Check {
            name: "live export reads".into(),
            status: Status::Warn("unavailable".into()),
        },
        Check {
            name: "loader timing (dlopen)".into(),
            status: Status::Warn("unproven".into()),
        },
    ];
    let out = render_extra_strict(&checks);
    let refusal = out
        .lines()
        .find(|line| line.starts_with("extra-strict refusal:"))
        .unwrap_or_else(|| panic!("refusal line missing: {out:?}"));
    assert!(refusal.contains("BPF map create"), "{out:?}");
    assert!(refusal.contains("live export reads"), "{out:?}");
    assert!(refusal.contains("2 qualification violation"), "{out:?}");
    assert!(!refusal.contains("loader timing (dlopen)"), "{out:?}");
    assert!(
        out.contains(
            "extra-strict: not counted (limits of this build, the same on every host): \
             loader timing (dlopen)"
        ),
        "{out:?}"
    );
}
// T2 extra-strict (RED): a clean render says so explicitly.
#[test]
fn extra_strict_render_clean_states_no_violations() {
    let checks = vec![Check {
        name: "BPF map create".into(),
        status: Status::Ok("created".into()),
    }];
    let out = render_extra_strict(&checks);
    assert!(
        out.contains("extra-strict: no qualification violations"),
        "{out:?}"
    );
    assert!(!out.contains("refusal"), "{out:?}");
}
