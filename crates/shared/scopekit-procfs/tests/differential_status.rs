//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: `scopekit_procfs::status` against frozen copies
//! of the in-tree logic at base `656260c35`.

use scopekit_procfs::status as procfs;

mod oracle {
    // The shared Tgid acceptance (shape pins).
    // oracle-pin: file=src/process/view_filesystem.rs item=ColdFilesystem::validate_with hash=eed700ff5a0afbd7a5901e655433868e430cfd9f5512c112e4cfe93113feb77f shape=33:e2238ef10b8b1747227dc8a40e637ffbfcfc38c6569a33602ff83caed1107f62, file=src/discovery/retained_member.rs item=read_relative_tgid hash=d47d92883653f44cef30e4b246adbdd6703f66a5fc2e50e17939db9698deb52f shape=5:68795d02fa72b4edf96e12e72103737d5150aff29de51d45821480444e5225f1
    // oracle-pin: file=src/process/leader_exit.rs item=OsExitIo::member_tgid hash=873219cb468958572ec307a515fd9c0f8c27bf74f6d0e22c6a01724d94c4a367 shape=1:4c4b9cd806db8daf4cc0372b71814b61ea8f4be2e9315fec2ec1405145bd6b33, file=src/process/leader_exit.rs item=OsExitIo::task_tgid hash=82ca18100442fd99adcaa5a93bd2ca9b3da76a0e3bc57e9470dd35c330c8fddc shape=1:85f2f58cba62f5d5bd1265e6e5b399a2d70725a82f7e38d9e4ad9053a60d5d9e
    pub fn status_tgid(status: &str) -> Option<u32> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("Tgid:"))
            .and_then(|value| value.trim().parse::<u32>().ok())
    }

    // oracle-pin: file=src/pidns.rs item=nspid_field hash=eb58d9588452889fb0c363ad1d236e242406f7a7a7dedf81e6f55f0c4c4e2454
    fn nspid_field(status: &str) -> Option<&str> {
        status.lines().find_map(|line| line.strip_prefix("NSpid:"))
    }

    // oracle-pin: file=src/pidns.rs item=parse_nspid hash=19d8435c40e73266271ba7e51fc5478c499afec334e6d992fadabd9941f36a4a
    pub fn parse_nspid(status: &str) -> Option<Vec<u32>> {
        let values: Vec<u32> = nspid_field(status)?
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()
            .ok()?;
        (!values.is_empty()).then_some(values)
    }

    // oracle-pin: file=src/pidns.rs item=nspid_is_container_init hash=98bd278797f25577cf322bacb4d123221a3804e7ca66f21ef737414f1fc2b058
    pub fn nspid_is_container_init(nspid: &[u32]) -> bool {
        nspid.len() > 1 && nspid.last() == Some(&1) && nspid.first() != Some(&1)
    }

    // oracle-pin: file=src/timing.rs item=parse_status_hwm_kb hash=1dae3d6721e20548597c44700c75760fa588e5d4036b1690b3cda7d5e307c45a
    pub fn parse_status_hwm_kb(status: &str) -> Option<u64> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|rest| rest.split_ascii_whitespace().next())
            .and_then(|value| value.parse().ok())
    }

    // oracle-pin: file=src/timing.rs item=parse_io_bytes hash=2838b29aba6a9e335cd22c4505033f1a3d8944c530ede02f5fb2f11913a05401
    pub fn parse_io_bytes(io: &str) -> Option<(u64, u64)> {
        let mut read_bytes = None;
        let mut write_bytes = None;
        for line in io.lines() {
            let (key, value) = line.split_once(':')?;
            match key {
                "read_bytes" => read_bytes = Some(value.trim().parse().ok()?),
                "write_bytes" => write_bytes = Some(value.trim().parse().ok()?),
                _ => {}
            }
        }
        Some((read_bytes?, write_bytes?))
    }

    // The shared CapEff acceptance of caps.rs, doctor.rs and uretprobe_hazard.rs.
    pub fn parse_cap_eff(status: &str) -> Option<u64> {
        let hex = status
            .lines()
            .find_map(|line| line.strip_prefix("CapEff:"))?;
        u64::from_str_radix(hex.trim(), 16).ok()
    }

    // uretprobe_hazard.rs mechanical part (the enum mapping stays upstream).
    pub fn seccomp_value(status: &str) -> Option<&str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("Seccomp:"))
            .map(str::trim)
    }

    pub fn seccomp_filters(status: &str) -> Option<u64> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("Seccomp_filters:"))?
            .trim()
            .parse()
            .ok()
    }

    // oracle-pin: file=crates/discover/src/isolation.rs item=read_fence_context hash=41aa6dae5bbb05c534d2c43bd7ede6c30f1b9495005252376917a9642cf000d3 shape=10:1b2ca27720759565b6a26e28d0336d89e8d3a3f56e287001c3467b5276ac4578
    pub fn status_threads(status: &str) -> Option<u32> {
        status
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))
            .and_then(|value| value.trim().parse::<u32>().ok())
    }

    // memory_counters.rs self_rss_hwm_kb shape (last-wins, paired).
    pub fn rss_hwm_kb(status: &str) -> Option<(u64, u64)> {
        let mut rss = None;
        let mut hwm = None;
        for line in status.lines() {
            let Some((key, rest)) = line.split_once(':') else {
                continue;
            };
            let Some(value) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            else {
                continue;
            };
            match key {
                "VmRSS" => rss = Some(value),
                "VmHWM" => hwm = Some(value),
                _ => {}
            }
        }
        Some((rss?, hwm?))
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

fn gen_value(rng: &mut Rng) -> String {
    match rng.below(10) {
        0 => (rng.next() % 100000).to_string(),
        1 => "0".to_string(),
        2 => "xx".to_string(),
        3 => String::new(),
        4 => u64::MAX.to_string(),
        5 => format!("  {}  ", rng.next() % 100),
        6 => format!("\t{}\tkB", rng.next() % 100000),
        _ => (rng.next() % 1000).to_string(),
    }
}

fn gen_status(rng: &mut Rng) -> String {
    let names = [
        "Name:",
        "Tgid:",
        "Pid:",
        "NSpid:",
        "VmHWM:",
        "VmRSS:",
        "State:",
        "Uid:",
        "CapEff:",
        "Seccomp:",
        "Seccomp_filters:",
        "Threads:",
    ];
    let mut lines = Vec::new();
    for _ in 0..rng.below(10) {
        let name = names[rng.below(names.len())];
        let value = if name == "NSpid:" && rng.below(2) == 0 {
            (0..rng.below(3) + 1)
                .map(|_| (rng.next() % 50000).to_string())
                .collect::<Vec<_>>()
                .join("\t")
        } else if name == "CapEff:" && rng.below(2) == 0 {
            format!("{:016x}", rng.next())
        } else if name == "Seccomp:" && rng.below(2) == 0 {
            ["0", "1", "2", "00", "3", ""][rng.below(6)].to_string()
        } else {
            gen_value(rng)
        };
        let sep = if rng.below(3) == 0 { "" } else { "\t" };
        lines.push(format!("{name}{sep}{value}"));
    }
    if rng.below(4) == 0 {
        lines.push("garbage without colons".to_string());
    }
    lines.join("\n") + if rng.below(2) == 0 { "\n" } else { "" }
}

fn gen_io(rng: &mut Rng) -> String {
    let names = [
        "rchar:",
        "wchar:",
        "read_bytes:",
        "write_bytes:",
        "cancelled:",
    ];
    let mut lines = Vec::new();
    for _ in 0..rng.below(8) {
        if rng.below(8) == 0 {
            lines.push("colonless".to_string());
        } else {
            lines.push(format!(
                "{} {}",
                names[rng.below(names.len())],
                gen_value(rng)
            ));
        }
    }
    lines.join("\n")
}

#[test]
fn status_fields_match_the_oracle() {
    let mut inputs = vec![
        "Name:\tp11scope\nTgid:\t42\nPid:\t43\nNSpid:\t42\nVmHWM:\t906112 kB\n".to_string(),
        "Name:\tp11scope\n".to_string(),
        String::new(),
        "VmHWM:\t   xx kB\n".to_string(),
        "Tgid:  7\n".to_string(),
        "Tgid:\n".to_string(),
        "NSpid:\t10\t1\n".to_string(),
        "NSpid:\n".to_string(),
        "NSpid:\t10\txx\n".to_string(),
        "Tgid:\t1\nTgid:\t2\n".to_string(),
        "tgid:\t1\n".to_string(),
        "Tgid:\t4294967296\n".to_string(),
    ];
    if let Ok(live) = std::fs::read_to_string("/proc/self/status") {
        inputs.push(live);
    }
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for _ in 0..5000 {
        inputs.push(gen_status(&mut rng));
    }
    for status in &inputs {
        assert_eq!(
            procfs::status_tgid(status).ok(),
            oracle::status_tgid(status),
            "tgid {status:?}"
        );
        assert_eq!(
            procfs::parse_nspid(status),
            oracle::parse_nspid(status),
            "nspid {status:?}"
        );
        assert_eq!(
            procfs::parse_status_hwm_kb(status),
            oracle::parse_status_hwm_kb(status),
            "hwm {status:?}"
        );
        assert_eq!(
            procfs::status_cap_eff(status),
            oracle::parse_cap_eff(status),
            "capeff {status:?}"
        );
        assert_eq!(
            procfs::status_seccomp_value(status),
            oracle::seccomp_value(status),
            "seccomp {status:?}"
        );
        assert_eq!(
            procfs::status_seccomp_filters(status),
            oracle::seccomp_filters(status),
            "filters {status:?}"
        );
        assert_eq!(
            procfs::status_threads(status).ok(),
            oracle::status_threads(status),
            "threads {status:?}"
        );
        assert_eq!(
            procfs::status_rss_hwm_kb(status),
            oracle::rss_hwm_kb(status),
            "rss/hwm {status:?}"
        );
    }
    // Container-init predicate over level vectors.
    let mut rng = Rng(0x1111_2222_3333_4444);
    for _ in 0..2000 {
        let levels: Vec<u32> = (0..rng.below(4))
            .map(|_| [1u32, 10, 42, u32::MAX][rng.below(4)])
            .collect();
        assert_eq!(
            procfs::nspid_is_container_init(&levels),
            oracle::nspid_is_container_init(&levels),
            "{levels:?}"
        );
    }
}

#[test]
fn io_bytes_match_the_oracle_including_the_colon_rule() {
    let mut inputs = vec![
        "rchar: 1\nread_bytes: 2\nwrite_bytes: 3\n".to_string(),
        "read_bytes: 2\n".to_string(),
        String::new(),
        "read_bytes: 2\ngarbage\nwrite_bytes: 3\n".to_string(),
        "read_bytes: xx\nwrite_bytes: 3\n".to_string(),
        "read_bytes: 1\nread_bytes: 2\nwrite_bytes: 3\n".to_string(),
        "read_bytes : 2\nwrite_bytes: 3\n".to_string(),
    ];
    if let Ok(live) = std::fs::read_to_string("/proc/self/io") {
        inputs.push(live);
    }
    let mut rng = Rng(0x7777_8888_9999_aaaa);
    for _ in 0..5000 {
        inputs.push(gen_io(&mut rng));
    }
    for io in &inputs {
        assert_eq!(
            procfs::parse_io_bytes(io),
            oracle::parse_io_bytes(io),
            "{io:?}"
        );
    }
}
