//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: `scopekit_procfs::{maps, maps_read}` against
//! frozen copies of the in-tree logic at base `656260c35`
//! (`crates/manifest/src/maps.rs`, the `scan/acquire.rs` maps readers, and the
//! manifest self-maps probe reader).

use scopekit_procfs::maps as procfs;
use scopekit_procfs::maps_read as reads;

// ---------------------------------------------------------------------------
// Frozen oracles (verbatim in-tree logic at 656260c35).
// ---------------------------------------------------------------------------

mod oracle {
    use scopekit_procfs::maps::{Device, MapEntry, MappedPath, ObjectKey};
    use std::collections::BTreeSet;
    use std::io::Read;
    use std::path::PathBuf;

    // oracle-pin: file=crates/manifest/src/maps.rs item=parse_maps hash=5ef8dfee9fdb63d6851afe85e37b6f2d945c990953b50397afcf74a77de24a03
    pub fn parse_maps(bytes: &[u8]) -> Result<Vec<MapEntry>, String> {
        bytes
            .split(|byte| *byte == b'\n')
            .enumerate()
            .filter(|(_, line)| !line.is_empty())
            .map(|(index, line)| {
                parse_line(line)
                    .map_err(|error| format!("invalid /proc maps line {}: {error}", index + 1))
            })
            .collect()
    }

    // oracle-pin: file=crates/manifest/src/maps.rs item=executable_file_keys hash=d0eba627feb7c0c2e144d3461444fa3f3166a0bb4fa7669cda9a67e731f29737
    // (key shape only: mount_id is always 0).
    pub fn executable_file_keys(entries: &[MapEntry]) -> BTreeSet<(u64, u64, u64)> {
        entries
            .iter()
            .filter(|entry| entry.permissions[2] == b'x' && entry.inode != 0)
            .map(|entry| (entry.device.major, entry.device.minor, entry.inode))
            .collect()
    }

    fn parse_line(mut line: &[u8]) -> Result<MapEntry, String> {
        let range = field(&mut line, "address range")?;
        let permissions: [u8; 4] = field(&mut line, "permissions")?
            .try_into()
            .map_err(|_| "permissions must contain four bytes".to_string())?;
        if !matches!(permissions[0], b'r' | b'-')
            || !matches!(permissions[1], b'w' | b'-')
            || !matches!(permissions[2], b'x' | b'-')
            || !matches!(permissions[3], b'p' | b's')
        {
            return Err("invalid permissions".into());
        }
        let file_offset = parse_hex(field(&mut line, "file offset")?, "file offset")?;
        let device = field(&mut line, "device")?;
        let inode = parse_decimal(field(&mut line, "inode")?, "inode")?;

        let (start, end) = split_once(range, b'-', "address range")?;
        let start = parse_hex(start, "mapping start")?;
        let end = parse_hex(end, "mapping end")?;
        if start >= end {
            return Err("mapping start must be less than end".into());
        }
        let (major, minor) = split_once(device, b':', "device")?;
        let device = Device {
            major: parse_hex(major, "device major")?,
            minor: parse_hex(minor, "device minor")?,
        };
        let raw_path = line.trim_ascii_start();

        Ok(MapEntry {
            start,
            end,
            file_offset,
            permissions,
            device,
            inode,
            raw_path: (!raw_path.is_empty()).then(|| raw_path.to_vec()),
        })
    }

    fn field<'a>(input: &mut &'a [u8], name: &str) -> Result<&'a [u8], String> {
        *input = input.trim_ascii_start();
        let end = input
            .iter()
            .position(|byte| byte.is_ascii_whitespace())
            .unwrap_or(input.len());
        if end == 0 {
            return Err(format!("missing {name}"));
        }
        let (value, rest) = input.split_at(end);
        *input = rest;
        Ok(value)
    }

    fn split_once<'a>(
        bytes: &'a [u8],
        delimiter: u8,
        name: &str,
    ) -> Result<(&'a [u8], &'a [u8]), String> {
        let mut parts = bytes.split(|byte| *byte == delimiter);
        let left = parts.next().unwrap_or_default();
        let right = parts.next().unwrap_or_default();
        if left.is_empty() || right.is_empty() || parts.next().is_some() {
            return Err(format!("invalid {name}"));
        }
        Ok((left, right))
    }

    fn parse_hex(bytes: &[u8], name: &str) -> Result<u64, String> {
        let value = std::str::from_utf8(bytes).map_err(|_| format!("invalid {name}"))?;
        u64::from_str_radix(value, 16).map_err(|_| format!("invalid {name}"))
    }

    fn parse_decimal(bytes: &[u8], name: &str) -> Result<u64, String> {
        let value = std::str::from_utf8(bytes).map_err(|_| format!("invalid {name}"))?;
        value.parse().map_err(|_| format!("invalid {name}"))
    }

    // oracle-pin: file=crates/manifest/src/maps.rs item=mapped_path hash=9f99c949abbf83af4851b9b9268d30bb01d36651e9f44515ed5963c7f129d62b
    pub fn mapped_path(raw: &[u8]) -> MappedPath {
        let unusable = if raw.windows(4).any(|window| window == b"\\012") {
            Some("ambiguous \\012 pathname")
        } else if raw.ends_with(b" (deleted)") {
            Some("deleted mapping")
        } else {
            None
        };
        if let Some(reason) = unusable {
            return MappedPath::Unusable {
                reason: reason.into(),
            };
        }
        match std::str::from_utf8(raw) {
            Ok(path) => MappedPath::Usable(PathBuf::from(path)),
            Err(_) => MappedPath::Unusable {
                reason: "non-UTF-8 pathname".into(),
            },
        }
    }

    // oracle-pin: file=src/discovery/scan/acquire.rs item=MapsReadBudget hash=c434fa0cb973f0d052a21463ef83d957e6928dd798c1e6a502081f5d613fb48d, file=src/discovery/scan/acquire.rs item=read_maps_bytes_with_buffers hash=cdf168ecd00cd6918f6a50bd3eca5235a1a00613ebfad3efa0c0e8e373edbcc5, file=src/discovery/scan/acquire.rs item=read_maps_with_limits hash=3228db623364ebc250ba0f76bbf38e515ea90e985bccd38f38619fa90ac1b80c, file=src/discovery/scan/acquire.rs item=read_maps_checked hash=c27fd6b96ddaf073015520af253270391e8a16d5885e070779aad84097902e5d
    // with CaptureWorkBudget replaced by the same trait the port uses
    // (names and signatures verbatim).
    pub trait MapsReadBudget {
        fn has_deadline(&self) -> bool;
        fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str>;
        fn allowed_capture_io(&mut self, wanted: usize) -> usize;
        fn record_io(&mut self, bytes: usize);
        fn take_scan_stop_reason(&mut self) -> Option<&'static str>;
    }

    // oracle-pin: file=src/discovery/scan/acquire.rs item=MAPS_CEILING_REASON hash=6c7f6fc527bd62808eea173423b9fa4ae3e6f4472fd9f48a6b32901799c5a485
    pub const MAPS_CEILING_REASON: &str =
        "capture /proc maps byte ceiling reached; remaining mappings were not read";
    // oracle-pin: file=src/discovery/scan/acquire.rs item=MAPS_ENTRY_CEILING_REASON hash=52b706b8261c2852bb3358cdbabcbb00bbc9e5b9a776b84888590a2461caa711
    pub const MAPS_ENTRY_CEILING_REASON: &str =
        "capture /proc maps entry ceiling reached; remaining mappings were not read";
    pub const IO_CEILING_REASON: &str =
        "capture attempted-I/O ceiling reached; remaining provider bytes were not read";

    pub struct Buffers {
        pub bytes: Vec<u8>,
        pub chunk: Vec<u8>,
    }

    impl Buffers {
        pub fn fresh() -> Self {
            Self {
                bytes: Vec::new(),
                chunk: Vec::new(),
            }
        }
    }

    pub fn read_maps_with_limits<R: Read, F: FnMut() -> Option<u64>, B: MapsReadBudget + ?Sized>(
        reader: R,
        budget: &mut B,
        max_bytes: u64,
        max_entries: usize,
        chunk_size: usize,
        now: F,
    ) -> std::io::Result<(Vec<u8>, Vec<&'static str>)> {
        let mut bufs = Buffers::fresh();
        let reasons = read_maps_bytes_with_buffers(
            reader,
            budget,
            max_bytes,
            max_entries,
            chunk_size,
            now,
            &mut bufs,
        )?;
        Ok((std::mem::take(&mut bufs.bytes), reasons))
    }

    pub fn read_maps_bytes_with_buffers<
        R: Read,
        F: FnMut() -> Option<u64>,
        B: MapsReadBudget + ?Sized,
    >(
        mut reader: R,
        budget: &mut B,
        max_bytes: u64,
        max_entries: usize,
        chunk_size: usize,
        mut now: F,
        bufs: &mut Buffers,
    ) -> std::io::Result<Vec<&'static str>> {
        let chunk_size = chunk_size.max(1);
        let bytes = &mut bufs.bytes;
        bytes.clear();
        let chunk = &mut bufs.chunk;
        if chunk.len() < chunk_size {
            chunk.resize(chunk_size, 0);
        }
        let mut newline_count = 0usize;
        let mut byte_ceiling = false;
        let mut entry_ceiling = false;
        let mut io_ceiling = false;
        let mut deadline_stop = false;

        loop {
            if budget.has_deadline() && budget.check_deadline(now()).is_some() {
                deadline_stop = true;
                break;
            }
            let read_so_far = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            let Some(left) = max_bytes.checked_sub(read_so_far) else {
                byte_ceiling = true;
                break;
            };
            let requested = left.saturating_add(1).min(chunk_size as u64);
            let requested = usize::try_from(requested).unwrap_or(chunk_size);
            let allowed = budget.allowed_capture_io(requested);
            if allowed == 0 {
                io_ceiling = true;
                break;
            }
            let read = reader.read(&mut chunk[..allowed])?;
            let read = read.min(allowed);
            if read == 0 {
                break;
            }
            budget.record_io(read);
            newline_count = newline_count
                .saturating_add(chunk[..read].iter().filter(|byte| **byte == b'\n').count());
            bytes.extend_from_slice(&chunk[..read]);
            byte_ceiling = u64::try_from(bytes.len()).is_ok_and(|len| len > max_bytes);
            entry_ceiling = newline_count > max_entries;
            if byte_ceiling || entry_ceiling {
                break;
            }
        }

        let mut reasons = Vec::new();
        let original_len = bytes.len();
        let mut end = original_len;
        if byte_ceiling {
            reasons.push(MAPS_CEILING_REASON);
            end = end.min(usize::try_from(max_bytes).unwrap_or(usize::MAX));
        }
        if entry_ceiling {
            reasons.push(MAPS_ENTRY_CEILING_REASON);
            end = end.min(if max_entries == 0 {
                0
            } else {
                bytes
                    .iter()
                    .enumerate()
                    .filter(|(_, byte)| **byte == b'\n')
                    .nth(max_entries - 1)
                    .map_or(0, |(index, _)| index + 1)
            });
        }
        if io_ceiling {
            reasons.push(IO_CEILING_REASON);
        }
        if deadline_stop && let Some(reason) = budget.take_scan_stop_reason() {
            reasons.push(reason);
        }
        if byte_ceiling || io_ceiling || deadline_stop {
            end = bytes[..end]
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(0, |index| index + 1);
        }
        bytes.truncate(end);
        Ok(reasons)
    }

    // oracle-pin: file=crates/manifest/src/identity/mapping.rs item=parse_probed_maps_line hash=6c20c700e672e3e7aa32c256e8f52f2109ddaa311aea12c06e67f566c4603f9a, file=crates/manifest/src/identity/mapping.rs item=split_field hash=efde014b8e2fd191b38665a21ba3ca34de853f3522632558bd335ced2093143f, file=crates/manifest/src/identity/mapping.rs item=parse_hex_field hash=b900cf32acebf8c6df9c67d6ef9775b4bfa0e9e261b764558663ec22749400bd, file=crates/manifest/src/identity/mapping.rs item=parse_decimal_field hash=a9d1595de25d1da7bec34e0f0361d2c9859f61a47f12e385f8bd4914ce391bfc
    // (with the 771/777/787 helpers).
    pub fn parse_probed_maps_line(line: &[u8], addr: u64) -> Result<Option<ObjectKey>, ()> {
        let mut fields = line
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        let range = fields.next().ok_or(())?;
        fields.next().ok_or(())?;
        fields.next().ok_or(())?;
        let device = fields.next().ok_or(())?;
        let inode = fields.next().ok_or(())?;
        let (start, end) = split_field(range, b'-').ok_or(())?;
        let (major, minor) = split_field(device, b':').ok_or(())?;
        let start = parse_hex_field(start).ok_or(())?;
        let end = parse_hex_field(end).ok_or(())?;
        if start >= end {
            return Err(());
        }
        let major = parse_hex_field(major).ok_or(())?;
        let minor = parse_hex_field(minor).ok_or(())?;
        let inode = parse_decimal_field(inode).ok_or(())?;
        if start <= addr && addr < end {
            Ok(Some(ObjectKey {
                device: Device { major, minor },
                inode,
            }))
        } else {
            Ok(None)
        }
    }

    fn split_field(field: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
        let position = field.iter().position(|byte| *byte == separator)?;
        Some((&field[..position], &field[position + 1..]))
    }

    fn parse_hex_field(field: &[u8]) -> Option<u64> {
        if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        std::str::from_utf8(field)
            .ok()
            .and_then(|text| u64::from_str_radix(text, 16).ok())
    }

    fn parse_decimal_field(field: &[u8]) -> Option<u64> {
        if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(field)
            .ok()
            .and_then(|text| text.parse().ok())
    }
}

// ---------------------------------------------------------------------------
// Scripted budget + readers.
// ---------------------------------------------------------------------------

/// One scripted budget implementing both the oracle trait and the port
/// trait, so both sides run under identical decisions.
#[derive(Clone)]
struct Script {
    io_left: u64,
    deadline_at_loop: Option<u64>,
    stop: Option<&'static str>,
    stop_reported: bool,
    now: Option<u64>,
    recorded: u64,
}

impl Script {
    fn unbounded() -> Self {
        Self {
            io_left: u64::MAX,
            deadline_at_loop: None,
            stop: None,
            stop_reported: false,
            now: None,
            recorded: 0,
        }
    }
}

impl oracle::MapsReadBudget for Script {
    fn has_deadline(&self) -> bool {
        self.deadline_at_loop.is_some()
    }
    fn check_deadline(&mut self, _now: Option<u64>) -> Option<&'static str> {
        match self.deadline_at_loop {
            Some(0) => Some("scripted deadline"),
            Some(n) => {
                self.deadline_at_loop = Some(n - 1);
                None
            }
            None => None,
        }
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        (wanted as u64).min(self.io_left) as usize
    }
    fn record_io(&mut self, bytes: usize) {
        self.io_left = self.io_left.saturating_sub(bytes as u64);
        self.recorded += bytes as u64;
    }
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        if self.stop_reported {
            None
        } else {
            self.stop_reported = true;
            self.stop
        }
    }
}

impl reads::MapsReadBudget for Script {
    fn has_deadline(&self) -> bool {
        oracle::MapsReadBudget::has_deadline(self)
    }
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str> {
        oracle::MapsReadBudget::check_deadline(self, now)
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        oracle::MapsReadBudget::allowed_capture_io(self, wanted)
    }
    fn record_io(&mut self, bytes: usize) {
        oracle::MapsReadBudget::record_io(self, bytes)
    }
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        oracle::MapsReadBudget::take_scan_stop_reason(self)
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

fn gen_maps_line(rng: &mut Rng) -> Vec<u8> {
    let valid = rng.below(4) != 0;
    let start = rng.next() % 0x7f00_0000_0000;
    let len = 0x1000 * (rng.below(8) + 1) as u64;
    let end = if valid || rng.below(2) == 0 {
        start + len
    } else {
        start.saturating_sub(0x1000)
    };
    let perms = [
        "r-xp", "rw-p", "r--p", "---p", "r-xs", "rwxp", "r-x", "r?xp", "R-XP",
    ][rng.below(9)];
    let offset = format!("{:08x}", (rng.next() % 16) * 0x1000);
    let dev = ["08:01", "00:00", "fd:01", "8:1", "zz:01", "08", "08:01:02"][rng.below(7)];
    let ino = ["0", "173521", "999", "xx", "-1", ""][rng.below(6)];
    let path = [
        "",
        "/usr/bin/x",
        "/opt/with space/lib.so",
        "[stack]",
        "[heap]",
        "/tmp/gone.so (deleted)",
        "/tmp/nonutf8-\u{fffd}.so",
        "/tmp/lit\\012name.so",
    ][rng.below(8)];
    let mut line = format!("{start:x}-{end:x} {perms} {offset} {dev} {ino}");
    if !path.is_empty() {
        line.push(' ');
        line.push_str(path);
    }
    if !valid && rng.below(3) == 0 {
        line = ["", "not a maps line", "00400000 r-xp", "  "][rng.below(4)].to_string();
    }
    let mut bytes = line.into_bytes();
    if rng.below(20) == 0 {
        bytes.push(0xff);
    }
    bytes
}

#[test]
fn parse_maps_matches_the_oracle() {
    let mut inputs: Vec<Vec<u8>> = vec![
        b"00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/dbus-daemon\n7f8a1c000000-7f8a1c021000 rw-p 00000000 00:00 0\n".to_vec(),
        b"".to_vec(),
        b"\n\n".to_vec(),
        b"not a maps line\n".to_vec(),
        b"00400000-00452000 r-xp 00000000 08:02 173521 /ok\nbad\n".to_vec(),
        b"1000-1000 r-xp 0000 08:01 1 /x\n".to_vec(),
        b"2000-1000 r-xp 0000 08:01 1 /x\n".to_vec(),
        b"1000-2000 rxxp 0000 08:01 1 /x\n".to_vec(),
        b"1000-2000 r-x 0000 08:01 1 /x\n".to_vec(),
        b"1000-2000 r-xp zz 08:01 1 /x\n".to_vec(),
        b"1000-2000 r-xp 0000 08 1 /x\n".to_vec(),
        b"1000-2000 r-xp 0000 08:01 xx /x\n".to_vec(),
        b"1000-2000 r-xp 0000 08:01\n".to_vec(),
        b"1000-1000 r-xp 0000 08:01 1 /x\n".to_vec(),
        b"1000-2000 r-xp 0000 08:01 1  /double-space-path\n".to_vec(),
        b"1000-2000 r-xp 0000 08:01 0\n".to_vec(),
    ];
    if let Ok(live) = std::fs::read("/proc/self/maps") {
        inputs.push(live);
    }
    let mut rng = Rng(0xabcd_1234_ef56_7890);
    for _ in 0..1500 {
        let count = rng.below(6);
        let mut table = Vec::new();
        for i in 0..count {
            if i > 0 && rng.below(10) == 0 {
                table.push(b'\n'); // blank line
            }
            table.extend_from_slice(&gen_maps_line(&mut rng));
            table.push(b'\n');
        }
        if rng.below(3) == 0 && !table.is_empty() {
            table.pop(); // missing trailing newline
        }
        inputs.push(table);
    }
    for bytes in &inputs {
        let oracle_out = oracle::parse_maps(bytes);
        let port_out = procfs::parse_maps(bytes);
        match (oracle_out, port_out) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "entries {bytes:?}"),
            (Err(a), Err(b)) => {
                assert_eq!(a, b.to_string(), "message {bytes:?}");
                assert!(b.to_string().contains(&format!("line {}", b.line)));
            }
            (a, b) => panic!("ok/err split on {bytes:?}: {a:?} vs {b:?}"),
        }
    }
}

#[test]
fn executable_keys_match_on_device_and_inode() {
    // An executable mapping with inode 0 is excluded on both sides.
    let table = b"1000-2000 r-xp 0000 08:01 0\n2000-3000 r-xp 0000 08:01 9\n".to_vec();
    let oracle_keys = oracle::executable_file_keys(&oracle::parse_maps(&table).unwrap());
    let port_keys = procfs::executable_keys(&procfs::parse_maps(&table).unwrap());
    assert_eq!(oracle_keys.len(), 1);
    assert_eq!(port_keys.len(), 1);
    let mut rng = Rng(0x0bad_f00d_1234_5678);
    for _ in 0..500 {
        let mut table = Vec::new();
        for _ in 0..rng.below(6) {
            table.extend_from_slice(&gen_maps_line(&mut rng));
            table.push(b'\n');
        }
        let (Ok(oracle_entries), Ok(port_entries)) =
            (oracle::parse_maps(&table), procfs::parse_maps(&table))
        else {
            continue;
        };
        assert_eq!(oracle_entries, port_entries);
        let oracle_keys = oracle::executable_file_keys(&oracle_entries);
        let port_keys = procfs::executable_keys(&port_entries);
        let port_triples: std::collections::BTreeSet<(u64, u64, u64)> = port_keys
            .iter()
            .map(|key| (key.device.major, key.device.minor, key.inode))
            .collect();
        assert_eq!(oracle_keys, port_triples);
    }
}

#[test]
fn mapped_path_matches_the_oracle() {
    let mut inputs = vec![
        b"/usr/bin/x".to_vec(),
        b"/tmp/lit\\012name.so".to_vec(),
        b"/x (deleted)".to_vec(),
        b"\xff\xfe".to_vec(),
        b"".to_vec(),
        b"[stack]".to_vec(),
    ];
    let mut rng = Rng(0x1357_9bdf_2468_acea);
    for _ in 0..2000 {
        let mut raw: Vec<u8> = (0..rng.below(24))
            .map(|_| [b'a', b'/', b'\\', b'0', b'1', b'2', 0xff, b' ', b'(', b')'][rng.below(10)])
            .collect();
        if rng.below(4) == 0 {
            raw.extend_from_slice(b" (deleted)");
        }
        inputs.push(raw);
    }
    for raw in &inputs {
        assert_eq!(
            procfs::mapped_path(raw),
            oracle::mapped_path(raw),
            "{raw:?}"
        );
    }
}

#[test]
fn bounded_readers_match_the_oracle_under_scripts() {
    let line = b"00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/x\n";
    let tables: Vec<Vec<u8>> = vec![
        line.repeat(4),
        line.to_vec(),
        Vec::new(),
        b"partial without newline".to_vec(),
        line.repeat(64),
    ];
    let mut rng = Rng(0xfeed_face_1234_5678);
    let mut cases = 0u32;
    for table in &tables {
        for _ in 0..60 {
            let max_bytes =
                [0, 1, line.len() as u64 - 1, line.len() as u64, u64::MAX][rng.below(5)];
            let max_entries = [0, 1, 2, 4, usize::MAX][rng.below(5)];
            let chunk = [0, 1, 7, 64, 65536][rng.below(5)];
            let mut script = Script::unbounded();
            match rng.below(6) {
                1 => script.io_left = (rng.below(100)) as u64,
                2 => script.io_left = 0,
                3 => script.deadline_at_loop = Some(rng.below(3) as u64),
                4 => {
                    script.deadline_at_loop = Some(0);
                    script.stop = Some("scripted stop");
                }
                _ => {}
            }
            let now_script = script.clone();
            // Trimmed read: bytes + reason strings must match.
            let mut oracle_budget = script.clone();
            let oracle_out = oracle::read_maps_with_limits(
                &table[..],
                &mut oracle_budget,
                max_bytes,
                max_entries,
                chunk,
                {
                    let mut s = now_script.clone();
                    move || {
                        s.now = Some(s.now.unwrap_or(0) + 1);
                        s.now
                    }
                },
            );
            let mut port_budget = script.clone();
            let port_out = reads::read_maps_with_limits(
                &table[..],
                &mut port_budget,
                max_bytes,
                max_entries,
                chunk,
                {
                    let mut s = now_script.clone();
                    move || {
                        s.now = Some(s.now.unwrap_or(0) + 1);
                        s.now
                    }
                },
            );
            match (oracle_out, port_out) {
                (Ok((a_bytes, a_reasons)), Ok((b_bytes, b_stops))) => {
                    assert_eq!(a_bytes, b_bytes, "bytes case {cases}");
                    let b_reasons: Vec<&str> = b_stops.iter().map(|s| s.reason()).collect();
                    assert_eq!(a_reasons, b_reasons, "reasons case {cases}");
                }
                (a, b) => panic!("ok/err split case {cases}: {a:?} vs {b:?}"),
            }
            // Checked read: refusal-or-ok must match (reason text compared).
            // Both buffers arrive reused: each is seeded through a public
            // read of a longer table first, so the compared read must
            // reset rather than append (the F2 killing shape).
            use oracle::MapsReadBudget as _;
            let seed = line.repeat(16);
            let mut oracle_budget = script.clone();
            let mut oracle_bufs = oracle::Buffers::fresh();
            {
                let mut seed_budget = Script::unbounded();
                let _ = oracle::read_maps_bytes_with_buffers(
                    &seed[..],
                    &mut seed_budget,
                    u64::MAX,
                    usize::MAX,
                    65536,
                    || None,
                    &mut oracle_bufs,
                );
            }
            let oracle_checked = (|| {
                if oracle_budget.has_deadline()
                    && let Some(reason) = oracle_budget.check_deadline(None)
                {
                    return Err(reason.to_string());
                }
                let reasons = oracle::read_maps_bytes_with_buffers(
                    &table[..],
                    &mut oracle_budget,
                    max_bytes,
                    max_entries,
                    chunk,
                    || None,
                    &mut oracle_bufs,
                )
                .map_err(|e| e.to_string())?;
                if let Some(reason) = reasons.first() {
                    return Err((*reason).to_string());
                }
                Ok(oracle_bufs.bytes.clone())
            })();
            let mut port_budget = script;
            let mut port_bufs = reads::MapsReadBuffers::default();
            {
                let mut seed_budget = Script::unbounded();
                let _ = reads::read_maps_checked(
                    &seed[..],
                    &mut seed_budget,
                    reads::MapsReadLimits::LIVE,
                    || None,
                    &mut port_bufs,
                );
            }
            let port_checked = reads::read_maps_checked(
                &table[..],
                &mut port_budget,
                reads::MapsReadLimits {
                    max_bytes,
                    max_entries,
                    chunk,
                },
                || None,
                &mut port_bufs,
            )
            .map(|()| port_bufs.bytes().to_vec())
            .map_err(|e| e.to_string());
            assert_eq!(oracle_checked, port_checked, "checked case {cases}");
            cases += 1;
        }
    }
}

#[test]
fn probe_reader_matches_the_line_oracle() {
    // The line parser is private (as in-tree; line-level parity is
    // pinned by the in-module differential); each single-line input
    // goes through the public stop-at-match reader instead, whose
    // outcome must equal the line oracle's (malformed reads as no
    // match through the reader's fail-closed rule).
    let mut inputs: Vec<(Vec<u8>, u64)> = vec![
        (
            b"00400000-00452000 r-xp 00000000 08:02 173521".to_vec(),
            0x401000,
        ),
        (
            b"00400000-00452000 r-xp 00000000 08:02 173521".to_vec(),
            0x1,
        ),
        (b"junk".to_vec(), 0x1),
    ];
    let mut rng = Rng(0xaaaa_bbbb_cccc_dddd);
    for _ in 0..1500 {
        inputs.push((gen_maps_line(&mut rng), rng.next() % 0x7f00_0000_0000));
    }
    for (line, addr) in &inputs {
        let mut table = line.clone();
        table.push(b'\n');
        let mut budget = reads::UnboundedProbeBudget;
        let reader_out = reads::read_self_maps_key_for_reader(*addr, &mut budget, &mut &table[..]);
        let oracle_out = oracle::parse_probed_maps_line(line, *addr).ok().flatten();
        assert_eq!(reader_out, oracle_out, "probe {line:?} @{addr:#x}");
    }
    // The strict parser and the probe parser disagree by design on some
    // inputs (the probe skips perms/offset checks); pin one witness so
    // the two shapes never silently merge.
    let lax = b"00400000-00452000 r??p 00000000 08:02 173521\n";
    assert!(procfs::parse_maps(lax).is_err());
    let mut budget = reads::UnboundedProbeBudget;
    assert!(reads::read_self_maps_key_for_reader(0x401000, &mut budget, &mut &lax[..]).is_some());
}

/// The self-maps reader is sequential, not positional: under an
/// unbounded budget an always-Interrupted reader must stop at the
/// consecutive-interrupt bound instead of spinning forever, while a
/// hundred interrupts still read.
#[test]
fn maps_key_reader_caps_consecutive_interrupts() {
    struct InterruptThenLine {
        faults: u32,
        line: &'static [u8],
        sent: bool,
    }
    impl std::io::Read for InterruptThenLine {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.faults > 0 {
                self.faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let count = self.line.len().min(buf.len());
            buf[..count].copy_from_slice(&self.line[..count]);
            Ok(count)
        }
    }
    const LINE: &[u8] = b"0000000000001000-0000000000002000 r--p 00000000 08:01 1234 /x\n";
    let mut budget = reads::UnboundedProbeBudget;
    let mut storm = InterruptThenLine {
        faults: reads::MAX_CONSECUTIVE_INTERRUPTED_READS + 1,
        line: LINE,
        sent: false,
    };
    assert_eq!(
        reads::read_self_maps_key_for_reader(0x1500, &mut budget, &mut storm),
        None,
        "the hundred-first consecutive interrupt refuses"
    );
    let mut tolerated = InterruptThenLine {
        faults: reads::MAX_CONSECUTIVE_INTERRUPTED_READS,
        line: LINE,
        sent: false,
    };
    assert!(
        reads::read_self_maps_key_for_reader(0x1500, &mut budget, &mut tolerated).is_some(),
        "a hundred interrupts still read"
    );
}

#[test]
fn maps_key_reader_clamps_an_over_reporting_reader() {
    struct OverReport {
        line: &'static [u8],
        sent: bool,
    }
    impl std::io::Read for OverReport {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let count = self.line.len().min(buf.len());
            buf[..count].copy_from_slice(&self.line[..count]);
            Ok(buf.len() + 10)
        }
    }
    const LINE: &[u8] = b"0000000000001000-0000000000002000 r--p 00000000 08:01 1234 /x\n";
    let mut budget = reads::UnboundedProbeBudget;
    let mut lying = OverReport {
        line: LINE,
        sent: false,
    };
    assert!(
        reads::read_self_maps_key_for_reader(0x1500, &mut budget, &mut lying).is_some(),
        "an over-reported count clamps instead of panicking"
    );
}

/// The bounded maps-bytes reader clamps an over-reporting reader to
/// its offer on both sides: identical bytes, reasons, and recorded
/// charge, never a slice panic.
#[test]
fn maps_bytes_reader_clamps_an_over_reporting_reader() {
    struct OverReport {
        data: Vec<u8>,
        sent: bool,
    }
    impl std::io::Read for OverReport {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let n = self.data.len().min(buf.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            Ok(buf.len() + 10)
        }
    }
    let line = b"00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/x\n";
    let table = line.repeat(4);
    let mut oracle_budget = Script::unbounded();
    let (oracle_bytes, oracle_reasons) = oracle::read_maps_with_limits(
        OverReport {
            data: table.clone(),
            sent: false,
        },
        &mut oracle_budget,
        u64::MAX,
        usize::MAX,
        64,
        || None,
    )
    .unwrap();
    let mut port_budget = Script::unbounded();
    let (port_bytes, port_stops) = reads::read_maps_with_limits(
        OverReport {
            data: table,
            sent: false,
        },
        &mut port_budget,
        u64::MAX,
        usize::MAX,
        64,
        || None,
    )
    .unwrap();
    let port_reasons: Vec<&str> = port_stops.iter().map(|s| s.reason()).collect();
    assert_eq!(oracle_bytes, port_bytes);
    assert_eq!(oracle_reasons, port_reasons);
    assert_eq!(oracle_budget.recorded, port_budget.recorded);
    assert_eq!(port_budget.recorded, 64, "clamped to the offered chunk");
}
