//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: `fdinfo`, `cgroup`, `ns` and `proc_dir` against
//! frozen copies of the in-tree logic at base `656260c35`.

use scopekit_procfs::{cgroup as cgroupfs, fdinfo as fdinfofs, ns as nsfs, proc_dir as procdir};

mod oracle {
    use std::ffi::{CStr, CString};
    use std::io::Read;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    // oracle-pin: file=crates/manifest/src/identity.rs item=fd_mount_id hash=6ccd527b9fd4a1fa0ba44f9c8e7109c22f03c0dd58bacf6dd8e0961fe301c7c2
    // shape (strict prefix, text out).
    pub fn fd_mount_id_text(fdinfo: &str) -> Result<String, String> {
        fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:\t"))
            .map(str::to_string)
            .ok_or_else(|| "fd mount identity is missing".to_string())
    }

    // oracle-pin: file=src/fanotify.rs item=mount_identity_of_fd hash=a60ddee4e4cbc4df2f297b052d0d64d882b32cdecac5e3e7b17456ec778b45f1 shape=2:a6c0bd120bb45727d2851e7f9a4420cfaa27b6a0d6372316f0f89d0aa5a4064b
    // shape (lenient prefix + trim + parse).
    pub fn fanotify_mnt_id(text: &str) -> Option<u64> {
        text.lines().find_map(|line| {
            line.strip_prefix("mnt_id:")
                .and_then(|value| value.trim().parse().ok())
        })
    }

    // The pre-transfer cold filesystem proof accepts only the first field.
    pub fn cold_mnt_id(fdinfo: &str) -> Option<u64> {
        fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .and_then(|value| value.trim().parse().ok())
    }

    // oracle-pin: file=src/pidns.rs item=parse_pid_ns_link hash=108424dde992522a15319ed957e10821c7d5da84708e9c7b82c21bb2c543e3ad
    pub fn parse_pid_ns_link(link: &str) -> Option<u64> {
        let digits = link.strip_prefix("pid:[")?.strip_suffix(']')?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    }

    // oracle-pin: file=src/userns.rs item=parse_user_ns_link hash=4e54f4db698529c03a940c6dbeba2094a0f468e47cef8dc79cb9d703524fdc61
    // (frozen; the port generalizes over kinds).
    pub fn parse_user_ns_link(link: &str) -> Option<u64> {
        let digits = link.strip_prefix("user:[")?.strip_suffix(']')?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    }

    // oracle-pin: file=src/app_hint.rs item=read_cgroup_text hash=d1d54111c74ebee93003cb68f4c88592a15001d21437d7ae95c9f75c10bc009b
    // shape (bounded take + read_to_string).
    pub fn read_cgroup_text_bounded<R: Read>(reader: R) -> Option<String> {
        let mut text = String::new();
        reader.take(65536).read_to_string(&mut text).ok()?;
        Some(text)
    }

    // oracle-pin: file=src/discovery/caller_registry/process_identity.rs item=read_cgroup_text hash=e53f5533445a93e32b0b295b480850d41fdaa7b58bb20ae7bd3471f553cf8643
    // shape (unbounded).
    pub fn read_cgroup_text_unbounded<R: Read>(mut reader: R) -> Option<String> {
        let mut text = String::new();
        reader.read_to_string(&mut text).ok()?;
        Some(text)
    }

    // oracle-pin: file=src/app_hint.rs item=cgroup_hint hash=232d29179df0db65c2d21202e46998bbbb107ea419fdec2f9800508d77f19e29 shape=1:351f231a05fe9d58120e2ee9ac62870f40422027610134a79adbe9a13af986c7
    // extraction.
    pub fn cgroup_v2_line(cgroup: &str) -> Option<&str> {
        cgroup.lines().find_map(|line| line.strip_prefix("0::"))
    }

    // oracle-pin: file=src/scope.rs item=parse_cgroup_v2_relative hash=cccc2e1e76dd81051f8acca034c80923cd9e33406c2477b423d528352a25f593
    // relative shape.
    pub fn cgroup_v2_relative(text: &str) -> Option<&str> {
        text.lines()
            .find_map(|line| line.strip_prefix("0::"))
            .map(|path| path.strip_prefix('/').unwrap_or(path))
    }

    // The shared fdinfo Pid acceptance of fanotify.rs and
    // inventory_workload.rs (trim shape).
    pub fn fdinfo_pid(fdinfo: &str) -> Option<u32> {
        fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|value| value.trim().parse::<u32>().ok())
    }

    // The pre-transfer signed FD census expression (including -1).
    pub fn fdinfo_pid_signed(info: &str) -> Option<i32> {
        info.lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse().ok())
    }

    // oracle-pin: file=src/discovery/inventory_workload.rs item=count_owned_pidfds hash=8a481d832e513d44652c89b525a79d635fe38ce0de07664c63b0267cee9dd58f shape=19:24bf6ba17996c978dc7fee1fc6b712c451dd3ecaec39d4ea1af6cbd98ca25901
    // split shape (first token, not trim).
    pub fn fdinfo_pid_split(fdinfo: &str) -> Option<u32> {
        fdinfo.lines().find_map(|line| {
            line.strip_prefix("Pid:")
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|pid| pid.parse::<u32>().ok())
        })
    }

    // oracle-pin: file=src/process.rs item=relative_proc_open hash=737520360081fc86110743b84ae8b27b0b018a33acb170a1ba10f28de409e0ad
    // shape (openat nofollow; errno out).
    pub fn relative_proc_open(
        directory: BorrowedFd<'_>,
        path: &CStr,
    ) -> Result<OwnedFd, std::io::Error> {
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                path.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    // oracle-pin: file=src/discovery/retained_member.rs item=open_proc_dir hash=6860e0e54fa44856d9d6da17f0fc09403a16464b8560514d7f10743783df2c7f
    pub fn open_proc_dir(path: &std::path::Path) -> Result<OwnedFd, std::io::Error> {
        let path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    // oracle-pin: file=src/process/leader_exit.rs item=read_relative hash=504f3732b89c7ebeb790519d5fef9dce4bedb22854ebbf67f0b4463b1791c343
    // shape (take + bound + UTF-8, () error).
    pub fn read_relative_text<R: Read>(reader: R, limit: u64) -> Result<String, ()> {
        let mut bytes = Vec::new();
        reader
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() as u64 > limit {
            return Err(());
        }
        String::from_utf8(bytes).map_err(|_| ())
    }

    // oracle-pin: file=src/process.rs item=ProcPin::read_retained hash=06e6575af0fb0693c1b76beb9f27bcd77b1fd9c5ec0aea30af6daae5fac17260
    // (deadline/liveness/open elided: the byte bound rules only,
    // including the upfront invalid-bound refusal).
    pub fn read_retained_loop<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>, ()> {
        if max_bytes == 0 || max_bytes > 8 * 1024 * 1024 {
            return Err(());
        }
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            let count = reader.read(&mut buffer).map_err(|_| ())?;
            if count == 0 {
                return Ok(bytes);
            }
            if count > max_bytes.saturating_sub(bytes.len()) {
                return Err(());
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn fdinfo_matches_strict_and_pins_the_trim_delta() {
    let mut inputs = vec![
        "pos:\t0\nflags:\t0100000\nmnt_id:\t23\nino:\t42\n".to_string(),
        "pos:\t0\n".to_string(),
        String::new(),
        "mnt_id:\txx\n".to_string(),
        "mnt_id:\t7\nmnt_id:\t8\n".to_string(),
        // The D2 divergence inputs: the strict shape refuses, the trim
        // shape accepts (kernel text never looks like this).
        "mnt_id:  23\n".to_string(),
        "mnt_id:23\n".to_string(),
        "mnt_id:\t 23 \n".to_string(),
    ];
    let mut rng = Rng(0x1bad_b002_1bad_b002);
    for _ in 0..3000 {
        let mut lines = Vec::new();
        for _ in 0..rng.below(6) {
            let prefix =
                ["mnt_id:\t", "mnt_id:", "mnt_id: ", "pos:\t", "mnt_id:\t\t"][rng.below(5)];
            let value = match rng.below(6) {
                0 => (rng.next() % 100000).to_string(),
                1 => "xx".to_string(),
                2 => String::new(),
                3 => format!(" {} ", rng.next() % 100),
                _ => u64::MAX.to_string(),
            };
            lines.push(format!("{prefix}{value}"));
        }
        inputs.push(lines.join("\n"));
    }
    if let Ok(live) = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::fd::AsRawFd::as_raw_fd(&std::io::stdin())
    )) {
        inputs.push(live);
    }
    for fdinfo in &inputs {
        // Same acceptance; the typed error keeps its own message.
        match (
            fdinfofs::fdinfo_mnt_id_text(fdinfo).map(str::to_owned),
            oracle::fd_mount_id_text(fdinfo),
        ) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "strict text {fdinfo:?}"),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("strict split on {fdinfo:?}: {a:?} vs {b:?}"),
        }
        // The strict parse agrees with the trim shape wherever the
        // strict shape accepts on kernel-shaped text (one `mnt_id:`
        // line; the kernel emits exactly one). Multi-line adversarial
        // input can order the two first-matches differently, which is
        // the documented D2 divergence, not a parity break.
        let mnt_lines = fdinfo
            .lines()
            .filter(|line| line.starts_with("mnt_id:"))
            .count();
        if mnt_lines <= 1
            && let Ok(strict) = fdinfofs::fdinfo_mnt_id(fdinfo)
        {
            assert_eq!(oracle::fanotify_mnt_id(fdinfo), Some(strict), "{fdinfo:?}");
        }
    }
    // D2, pinned: the trim shape is strictly more lenient.
    assert_eq!(oracle::fanotify_mnt_id("mnt_id:  23\n"), Some(23));
    assert!(fdinfofs::fdinfo_mnt_id("mnt_id:  23\n").is_err());
}

#[test]
fn fdinfo_pid_matches_trim_and_pins_the_split_delta() {
    let mut inputs = vec![
        "pos:\t0\nPid:\t42\n".to_string(),
        "pos:\t0\n".to_string(),
        String::new(),
        "Pid:\t-1\n".to_string(),
        "Pid:\txx\n".to_string(),
        "Pid:\t5 extra\n".to_string(),
        "Pid:\t 7 \n".to_string(),
    ];
    let mut rng = Rng(0x3c3c_3c3c_3c3c_3c3c);
    for _ in 0..3000 {
        let mut lines = Vec::new();
        for _ in 0..rng.below(5) {
            let prefix = ["Pid:\t", "Pid:", "Pid: ", "pos:\t"][rng.below(4)];
            let value = match rng.below(7) {
                0 => (rng.next() % 100000).to_string(),
                1 => "-1".to_string(),
                2 => "xx".to_string(),
                3 => String::new(),
                4 => format!("{} trailing", rng.next() % 100),
                _ => format!(" {} ", rng.next() % 100),
            };
            lines.push(format!("{prefix}{value}"));
        }
        inputs.push(lines.join("\n"));
    }
    if let Ok(live) = std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        std::os::fd::AsRawFd::as_raw_fd(&std::io::stdin())
    )) {
        inputs.push(live);
    }
    for fdinfo in &inputs {
        assert_eq!(
            fdinfofs::fdinfo_pid(fdinfo).ok(),
            oracle::fdinfo_pid(fdinfo),
            "pid {fdinfo:?}"
        );
        // D6: on kernel-shaped text (one `Pid:` line, which the kernel
        // always emits) the split shape agrees with the trim shape
        // except for a leading token with trailing garbage, which only
        // the split shape accepts. (Multi-line input also differs in
        // search scope — the split shape scans past malformed lines —
        // which non-kernel text alone exhibits.)
        let pid_lines = fdinfo
            .lines()
            .filter(|line| line.starts_with("Pid:"))
            .count();
        if pid_lines <= 1 && oracle::fdinfo_pid_split(fdinfo) != oracle::fdinfo_pid(fdinfo) {
            assert!(
                fdinfo
                    .lines()
                    .filter_map(|line| line.strip_prefix("Pid:"))
                    .any(|rest| rest.split_whitespace().count() > 1),
                "split-only accept needs trailing garbage: {fdinfo:?}"
            );
        }
    }
    assert_eq!(oracle::fdinfo_pid_split("Pid:\t5 extra\n"), Some(5));
    assert!(fdinfofs::fdinfo_pid("Pid:\t5 extra\n").is_err());
}

#[test]
fn ns_pid_shape_matches_exactly() {
    let mut inputs = vec![
        "pid:[4026531836]".to_string(),
        "pid:[]".to_string(),
        "pid:[12x]".to_string(),
        "mnt:[4026531836]".to_string(),
        String::new(),
        "pid:[99999999999999999999999]".to_string(),
        "pid:[1]]".to_string(),
        "xpid:[1]".to_string(),
    ];
    let mut rng = Rng(0x5a5a_5a5a_5a5a_5a5a);
    for _ in 0..3000 {
        let kind = ["pid", "mnt", "net", "", "pid ", "PID"][rng.below(6)];
        let digits: String = (0..rng.below(22))
            .map(|_| (b'0' + rng.below(12) as u8) as char)
            .collect();
        let mut link = format!("{kind}:[{digits}]");
        match rng.below(6) {
            1 => {
                link.pop();
            }
            2 => link.push(']'),
            3 => link = digits.clone(),
            _ => {}
        }
        inputs.push(link);
    }
    for link in &inputs {
        assert_eq!(
            nsfs::parse_pid_ns_link(link),
            oracle::parse_pid_ns_link(link),
            "{link:?}"
        );
        // The generalized kind parse re-parses its own rendering.
        if let Some((kind, ino)) = nsfs::parse_ns_link(link) {
            assert!(!kind.is_empty());
            assert_eq!(
                nsfs::parse_ns_link(&format!("{kind}:[{ino}]")),
                Some((kind, ino))
            );
        }
    }
}

#[test]
fn user_ns_shape_matches_frozen_parse() {
    let mut inputs = vec![
        "user:[4026531837]".to_string(),
        "user:[]".to_string(),
        "user:[12x]".to_string(),
        "user:[1]]".to_string(),
        "xuser:[1]".to_string(),
        "user:[99999999999999999999999]".to_string(),
        "pid:[42]".to_string(),
        "mnt:[42]".to_string(),
        String::new(),
        "user:[".to_string(),
    ];
    let mut rng = Rng(0x75e4_9a54_5eed_c0de);
    for _ in 0..3000 {
        let kind = ["user", "pid", "mnt", "net", "", "user ", "USER"][rng.below(7)];
        let digits: String = (0..rng.below(22))
            .map(|_| (b'0' + rng.below(12) as u8) as char)
            .collect();
        let mut link = format!("{kind}:[{digits}]");
        match rng.below(6) {
            1 => {
                link.pop();
            }
            2 => link.push(']'),
            3 => link = digits.clone(),
            _ => {}
        }
        inputs.push(link);
    }
    for link in &inputs {
        let expected = oracle::parse_user_ns_link(link);
        let actual = nsfs::parse_ns_link(link)
            .filter(|(kind, _)| *kind == "user")
            .map(|(_, ino)| ino);
        assert_eq!(actual, expected, "{link:?}");
    }
}

#[test]
fn cgroup_bounded_shape_matches_and_agrees_unbounded_when_small() {
    let mut inputs: Vec<Vec<u8>> = vec![
        b"11:memory:/user.slice\n0::/system.slice/sshd.service\n".to_vec(),
        b"".to_vec(),
        b"11:memory:/x\n".to_vec(),
        vec![0xff, 0xfe],
        "0::/".to_string().into_bytes(),
    ];
    let mut rng = Rng(0x7777_0000_7777_0000);
    for _ in 0..1000 {
        let mut text = String::new();
        for _ in 0..rng.below(4) {
            if rng.below(2) == 0 {
                text.push_str(&format!(
                    "0::{}\n",
                    ["/a", "/system.slice/x.service", ""][rng.below(3)]
                ));
            } else {
                text.push_str(&format!("{}:memory:/s\n", rng.next() % 12));
            }
        }
        inputs.push(text.into_bytes());
    }
    // An over-bound input.
    inputs.push(
        b"0::/"
            .to_vec()
            .into_iter()
            .chain(vec![b'x'; 70000])
            .collect(),
    );
    for input in &inputs {
        let bounded_oracle = oracle::read_cgroup_text_bounded(&input[..]);
        let port = cgroupfs::read_cgroup_text(&input[..]);
        assert_eq!(
            bounded_oracle.is_some(),
            port.is_ok(),
            "len {}",
            input.len()
        );
        if let (Some(a), Ok(b)) = (bounded_oracle, port) {
            assert_eq!(a, b);
            // Small files: the unbounded reader agrees too (D3).
            if input.len() <= 65536 {
                assert_eq!(oracle::read_cgroup_text_unbounded(&input[..]), Some(a));
            }
        }
        if let Ok(text) = std::str::from_utf8(input) {
            assert_eq!(cgroupfs::cgroup_v2_path(text), oracle::cgroup_v2_line(text));
            assert_eq!(
                cgroupfs::cgroup_v2_relative(text),
                oracle::cgroup_v2_relative(text)
            );
        }
    }
}

#[test]
fn proc_dir_opens_and_reads_match_the_oracle() {
    use std::os::fd::AsRawFd;
    // Held-dir opens: oracle and port open the same fds-or-errnos.
    for pid in [std::process::id(), 1, u32::MAX] {
        let path = std::path::PathBuf::from(format!("/proc/{pid}"));
        let oracle_fd = oracle::open_proc_dir(&path).map(|fd| {
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) }, 0);
            (stat.st_dev, stat.st_ino)
        });
        let port_fd = procdir::ProcDir::open(procdir::Pid::new(pid)).map(|dir| {
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::fstat(dir.as_fd().as_raw_fd(), &mut stat) },
                0
            );
            (stat.st_dev, stat.st_ino)
        });
        match (oracle_fd, port_fd) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(a), Err(b)) => assert_eq!(a.raw_os_error(), b.raw_os_error(), "errno for {pid}"),
            (a, b) => panic!("open split for {pid}: {a:?} vs {b:?}"),
        }
    }
    // Entry opens + bounded reads over scripted contents.
    let me = procdir::ProcDir::open(procdir::Pid::new(std::process::id())).unwrap();
    for name in [c"stat", c"status", c"mountinfo", c"no-such-entry"] {
        let oracle_open = oracle::relative_proc_open(me.as_fd(), name).map(|_| ());
        let port_open = me.open_entry(name).map(|_| ());
        assert_eq!(oracle_open.is_ok(), port_open.is_ok(), "open {name:?}");
        if port_open.is_ok() {
            let oracle_text = oracle::read_relative_text(
                std::fs::File::from(oracle::relative_proc_open(me.as_fd(), name).unwrap()),
                1 << 20,
            );
            let port_text = procdir::read_limited_text(
                std::fs::File::from(me.open_entry(name).unwrap()),
                1 << 20,
            );
            assert_eq!(oracle_text.is_ok(), port_text.is_ok(), "read {name:?}");
            if let (Ok(a), Ok(b)) = (oracle_text, port_text) {
                // Live entries move between reads (stat/state fields,
                // mount churn); only the shape compares here — exact
                // bytes are pinned on scripted readers below.
                assert!(!a.is_empty() && !b.is_empty(), "live {name:?} reads");
            }
        }
    }
    // Bound rules over scripted readers.
    let mut rng = Rng(0xabcd_abcd_abcd_abcd);
    for _ in 0..2000 {
        let len = rng.below(40);
        let mut data: Vec<u8> = (0..len).map(|_| rng.below(256) as u8).collect();
        if rng.below(3) > 0 {
            data = b"ok ".to_vec().into_iter().chain(data).collect();
        }
        let limit = [0u64, 1, 3, 8, 100][rng.below(5)];
        let oracle_out = oracle::read_relative_text(&data[..], limit).map_err(|_| ());
        let port_out = procdir::read_limited_text(&data[..], limit).map_err(|_| ());
        assert_eq!(
            oracle_out.is_ok(),
            port_out.is_ok(),
            "limit {limit} len {len}"
        );
        if let (Ok(a), Ok(b)) = (oracle_out, port_out) {
            assert_eq!(a, b);
        }
        let bound = [0usize, 1, 3, 8, 100][rng.below(5)];
        let oracle_bound = oracle::read_retained_loop(&data[..], bound).map_err(|_| ());
        let port_bound = procdir::read_bounded_to_end(&data[..], bound).map_err(|_| ());
        assert_eq!(oracle_bound, port_bound, "bound {bound} len {len}");
    }
}

/// A reader that must never be touched: any read is a test failure.
struct RefusedReader;

impl std::io::Read for RefusedReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        panic!("invalid bound must refuse before any I/O");
    }
}

/// The invalid-bound refusal (`max_bytes == 0` or above 8 MiB) fires
/// identically on both sides, before any I/O, over empty and
/// non-empty readers. Deleting either guard turns this red.
#[test]
fn retained_bound_refusals_match_the_oracle() {
    const MIB8: usize = 8 * 1024 * 1024;
    // Refusals: no I/O may happen (RefusedReader panics on read).
    for bound in [0usize, MIB8 + 1, usize::MAX] {
        assert_eq!(
            oracle::read_retained_loop(RefusedReader, bound).map_err(|_| ()),
            procdir::read_bounded_to_end(RefusedReader, bound).map_err(|_| ()),
            "refuse bound {bound}"
        );
        assert!(oracle::read_retained_loop(RefusedReader, bound).is_err());
        assert!(procdir::read_bounded_to_end(RefusedReader, bound).is_err());
    }
    // Boundary validity and exact bytes across reader shapes.
    let big = vec![0xA5u8; MIB8];
    let over = vec![0xA5u8; MIB8 + 10];
    for (data, bound) in [
        (&b""[..], 1usize),
        (&b"abc"[..], 3),
        (&b"abc"[..], MIB8),
        (&big[..], MIB8),
        (&big[..], MIB8 - 1),
        (&over[..], MIB8),
    ] {
        let oracle_out = oracle::read_retained_loop(data, bound).map_err(|_| ());
        let port_out = procdir::read_bounded_to_end(data, bound).map_err(|_| ());
        assert_eq!(oracle_out, port_out, "bound {bound} len {}", data.len());
    }
}

#[test]
fn cold_mount_id_preserves_first_field_and_does_not_skip_refusals() {
    let prefixes = ["mnt_id:", "mnt_id:\t", "mnt_id: ", "mnt_id :", "ino:"];
    let values = [
        "",
        "0",
        "23",
        "+8",
        "-1",
        "18446744073709551615",
        "18446744073709551616",
        " x ",
        "9 extra",
        " 11\u{2003}",
        "１２",
        "\t 17",
    ];
    let mut cases = 0;
    for first_prefix in prefixes {
        for first in values {
            for next in values {
                let fdinfo = format!("pos:\t0\r\n{first_prefix}{first}\r\nmnt_id:\t{next}\n");
                assert_eq!(
                    fdinfofs::fdinfo_mnt_id_first_trimmed(&fdinfo),
                    oracle::cold_mnt_id(&fdinfo),
                    "{fdinfo:?}"
                );
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 720);
    let malformed = "mnt_id:\tinvalid\nmnt_id:\t88\n";
    assert_eq!(fdinfofs::fdinfo_mnt_id_first_trimmed(malformed), None);
    assert_eq!(oracle::fanotify_mnt_id(malformed), Some(88));
    let spaces = "mnt_id:  23\n";
    assert_eq!(fdinfofs::fdinfo_mnt_id_first_trimmed(spaces), Some(23));
    assert!(fdinfofs::fdinfo_mnt_id(spaces).is_err());
}

#[test]
fn fdinfo_signed_pid_preserves_the_census_sentinel() {
    let values = [
        "",
        "0",
        "24",
        "-1",
        "-0",
        "+1",
        "-2147483648",
        "2147483647",
        "-2147483649",
        "2147483648",
        "4294967295",
        "4294967296",
        "5 extra",
        "5\u{2003}",
        "１２",
        " 7 ",
        "x",
    ];
    let prefixes = ["Pid:", "Pid:\t", "Pid: ", "Name:", "Pid :"];
    let mut cases = 0;
    for prefix in prefixes {
        for value in values {
            for next in values {
                let text = format!("Name:\tjob\r\n{prefix}{value}\r\nPid:\t{next}\n");
                assert_eq!(
                    fdinfofs::fdinfo_pid_signed(&text).ok(),
                    oracle::fdinfo_pid_signed(&text),
                    "{text:?}"
                );
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 1445);
    assert_eq!(fdinfofs::fdinfo_pid_signed("Pid: -1"), Ok(-1));
    assert!(fdinfofs::fdinfo_pid("Pid: -1").is_err());
    assert!(fdinfofs::fdinfo_pid_signed("Pid: x\nPid: 7").is_err());
}
