//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Differential tests: `scopekit_procfs::mountinfo` against frozen
//! copies of the in-tree logic at base `656260c35` (`scan/acquire.rs`
//! and `scan/witness.rs` table readers, overlay resolution, the
//! `identity/file_proofs_mounts.rs` super-option
//! lookups, and the `fanotify.rs` mount-identity pair).

use scopekit_procfs::mountinfo as procfs;
use std::io::Read;

// ---------------------------------------------------------------------------
// Frozen oracles: pure functions (verbatim at 656260c35,
// except two M1 rewrap commas and four pre-existing derive gaps).
// ---------------------------------------------------------------------------

mod oracle_pure {
    // oracle-pin: file=src/discovery/scan/witness.rs item=unescape_mountinfo_field hash=99c09f25823c8dede7d71a4868d26b569cbfac33b1fe9d80a7475d68d4e7aaa1
    pub fn unescape_mountinfo_field(field: &str) -> String {
        field
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    }

    // oracle-pin: file=src/fanotify.rs item=unescape_mountinfo hash=4177def7cc1456393df2f301d2f6e9bb54ef81ed95f0b8fa20bd005ddea55d65
    pub fn unescape_mountinfo(field: &str) -> std::path::PathBuf {
        use std::os::unix::ffi::OsStringExt;
        let mut out = Vec::with_capacity(field.len());
        let bytes = field.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'\\'
                && index + 3 < bytes.len()
                && bytes[index + 1].is_ascii_digit()
                && bytes[index + 2].is_ascii_digit()
                && bytes[index + 3].is_ascii_digit()
            {
                let value = (bytes[index + 1] - b'0') * 64
                    + (bytes[index + 2] - b'0') * 8
                    + (bytes[index + 3] - b'0');
                out.push(value);
                index += 4;
            } else {
                out.push(bytes[index]);
                index += 1;
            }
        }
        std::path::PathBuf::from(std::ffi::OsString::from_vec(out))
    }

    // oracle-pin: file=src/discovery/identity/file_proofs_mounts.rs item=mount_super_options hash=ec64c82f58b22df253d3b77b0e66bf7f9cf1358a1b61234a7ee453ff4ddd7ba3
    pub fn mount_super_options(mountinfo: &str, mnt_id: u64) -> Option<&str> {
        let want = mnt_id.to_string();
        mountinfo.lines().find_map(|line| {
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            if fields.first() != Some(&want.as_str()) {
                return None;
            }
            let separator = fields.iter().position(|field| *field == "-")?;
            let after = &fields[separator + 1..];
            (after.len() == 3).then_some(after[2])
        })
    }

    // oracle-pin: file=src/discovery/identity/file_proofs_mounts.rs item=tmpfs_row_super_options_for_device hash=1646e1c7335b000cb83340c776622c19408136001a00dd6683e16bc9c2813131
    fn tmpfs_row_super_options_for_device(row: &str, major: u64, minor: u64) -> Option<&str> {
        let fields: Vec<&str> = row.split_ascii_whitespace().collect();
        let (row_major, row_minor) = fields.get(2)?.split_once(':')?;
        if row_major.parse::<u64>().ok() != Some(major)
            || row_minor.parse::<u64>().ok() != Some(minor)
        {
            return None;
        }
        let separator = fields.iter().position(|field| *field == "-")?;
        let after = &fields[separator + 1..];
        if after.len() != 3 || after[0] != "tmpfs" {
            return None;
        }
        Some(after[2])
    }

    // oracle-pin: file=src/discovery/identity/file_proofs_mounts.rs item=mount_super_options_for_tmpfs_device hash=554fbd316b9b155804bac57671d9f358336234f0b34f5ac6767a17cf4389cf8d
    pub fn mount_super_options_for_tmpfs_device(
        mountinfo: &str,
        major: u64,
        minor: u64,
    ) -> Option<&str> {
        mountinfo
            .lines()
            .find_map(|line| tmpfs_row_super_options_for_device(line, major, minor))
    }

    // oracle-pin: file=src/fanotify.rs item=parse_mount_identity hash=6da0b5710e3a3f24bc430529af08ff5aa81790d4549e96a014d746aee9c71f07
    pub fn parse_mount_identity(mount_id: &str, dev: &str) -> Option<(u64, u32, u32)> {
        let (major, minor) = dev.split_once(':')?;
        Some((
            mount_id.parse().ok()?,
            major.parse().ok()?,
            minor.parse().ok()?,
        ))
    }

    // oracle-pin: file=src/discovery/scan/witness.rs item=overlay_row_for hash=aeccbdf71652b92df32c8344f14523b643745783fe439d35056cdc3312447694
    pub fn overlay_row_for(mountinfo: &str, merged: &std::path::Path) -> Option<(String, String)> {
        let merged_str = merged.to_string_lossy();
        let mut best: Option<(usize, String, String)> = None;
        for line in mountinfo.lines() {
            let Some((pre, post)) = line.split_once(" - ") else {
                continue;
            };
            let pre_fields: Vec<&str> = pre.split_whitespace().collect();
            let post_fields: Vec<&str> = post.split_whitespace().collect();
            let (Some(mountpoint), Some(fstype)) = (pre_fields.get(4), post_fields.first()) else {
                continue;
            };
            if *fstype != "overlay" {
                continue;
            }
            let mountpoint = unescape_mountinfo_field(mountpoint);
            let rest = match merged_str.strip_prefix(mountpoint.as_str()) {
                Some(rest) => rest,
                None => continue,
            };
            let rel = if rest.is_empty() {
                ""
            } else if let Some(rel) = rest.strip_prefix('/') {
                rel
            } else if mountpoint.ends_with('/') {
                rest
            } else {
                continue;
            };
            if std::path::Path::new(rel)
                .components()
                .any(|component| component == std::path::Component::ParentDir)
            {
                continue;
            }
            let super_opts = post_fields.get(2).unwrap_or(&"");
            let len = mountpoint.len();
            if best
                .as_ref()
                .is_some_and(|(best_len, _, _)| *best_len > len)
            {
                continue;
            }
            best = Some((len, (*super_opts).to_string(), rel.to_string()));
        }
        best.map(|(_, opts, rel)| (opts, rel))
    }

    // oracle-pin: file=src/discovery/scan/witness.rs item=overlay_upperdir hash=f8d7bc892b58c8f5eaaaa75ef320d3c2d0684bea4b40055cb0def4349d059a0a
    pub fn overlay_upperdir(super_opts: &str) -> Option<String> {
        super_opts
            .split(',')
            .find_map(|opt| opt.strip_prefix("upperdir="))
            .filter(|dir| !dir.is_empty())
            .map(unescape_mountinfo_field)
    }

    // oracle-pin: file=src/discovery/scan/witness.rs item=overlay_lowerdirs hash=857e536559d504b1ec8b780293e6b162cbcfb167d9c5369c1d8925ae6c64018a
    pub fn overlay_lowerdirs(super_opts: &str) -> Option<Vec<String>> {
        let mut lowers = Vec::new();
        for opt in super_opts.split(',') {
            if opt.starts_with("datadir") {
                return None;
            }
            if let Some(stack) = opt.strip_prefix("lowerdir=") {
                let layers: Vec<&str> = stack.split(':').collect();
                let data_only_gap = layers.iter().enumerate().any(|(at, layer)| {
                    layer.is_empty()
                        && layers[..at].iter().any(|peer| !peer.is_empty())
                        && layers[at + 1..].iter().any(|peer| !peer.is_empty())
                });
                if data_only_gap {
                    return None;
                }
                lowers.extend(
                    layers
                        .iter()
                        .filter(|layer| !layer.is_empty())
                        .map(|layer| unescape_mountinfo_field(layer)),
                );
            } else if let Some(dir) = opt.strip_prefix("lowerdir+=") {
                // fsconfig mounts print one lowerdir+= per layer, in kernel
                // order: each entry is one layer, never a colon stack.
                if !dir.is_empty() {
                    lowers.push(unescape_mountinfo_field(dir));
                }
            }
        }
        Some(lowers)
    }

    // oracle-pin: file=src/discovery/scan/witness.rs item=lower_rooted_candidates_from_mountinfo hash=f628ecbc5c0862fe0419911cb755708a3bd1985f5389362e2d9c395198e05b6f
    pub fn lower_rooted_candidates_from_mountinfo(
        mountinfo: &str,
        merged: &std::path::Path,
    ) -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
        let Some((super_opts, rel)) = overlay_row_for(mountinfo, merged) else {
            return Vec::new();
        };
        let Some(lowers) = overlay_lowerdirs(&super_opts) else {
            return Vec::new();
        };
        if lowers.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for lower in lowers {
            let root = std::path::PathBuf::from(&lower);
            let candidate = root.join(&rel);
            if !out
                .iter()
                .any(|(_, known): &(std::path::PathBuf, std::path::PathBuf)| *known == candidate)
            {
                out.push((root, candidate));
            }
        }
        out
    }

    // oracle-pin: file=src/discovery/scan/witness.rs item=lower_candidates_from_mountinfo hash=8e00e82a375965566c77c0c2f0bf53c456730f579e393836952b5d7b17251fc0
    pub fn lower_candidates_from_mountinfo(
        mountinfo: &str,
        merged: &std::path::Path,
    ) -> Vec<std::path::PathBuf> {
        lower_rooted_candidates_from_mountinfo(mountinfo, merged)
            .into_iter()
            .map(|(_, candidate)| candidate)
            .collect()
    }

    // oracle-pin: file=src/discovery/scan/witness.rs item=upper_rooted_candidate_from_mountinfo hash=c67e7f0a29f67fa0a0c7058b530d7e3009318aff77f1fd39271a688465f62893
    pub fn upper_rooted_candidate_from_mountinfo(
        mountinfo: &str,
        merged: &std::path::Path,
    ) -> Option<(std::path::PathBuf, std::path::PathBuf)> {
        let (super_opts, rel) = overlay_row_for(mountinfo, merged)?;
        let upper = overlay_upperdir(&super_opts)?;
        let root = std::path::PathBuf::from(&upper);
        let candidate = root.join(&rel);
        Some((root, candidate))
    }
}

// ---------------------------------------------------------------------------
// oracle-pin: file=src/discovery/scan/acquire.rs item=read_mountinfo_pass hash=d5a665c0b58977b4f9f597c4955540d25252e76a19135892a51ab776e7fcd661, file=src/discovery/scan/acquire.rs item=scan_mountinfo_segment hash=f8133da1dbc6ed2caea931a050e9c6ac2aa891fb20a9dd7a4bd250786ff492b3, file=src/discovery/scan/acquire.rs item=drain_mountinfo_segment hash=1a4b90d39c5cf73e88158310b9bdae882c36dfc686b40eb65bda56510ecab9ff
// Frozen oracle: the resumable pass loop (logic verbatim;
// CaptureWorkBudget replaced by a scripted fake with the same method names).
// ---------------------------------------------------------------------------

mod oracle_read {
    use std::io::Read;

    // oracle-pin: file=src/discovery/scan/acquire.rs item=MAX_MOUNTINFO_BYTES hash=70f9ff880b86455d9fc0eb2444f78edb7c3eee62b70537e34c24decdfab398d4
    pub const MAX_MOUNTINFO_BYTES: u64 = 64 * 1024 * 1024;
    // oracle-pin: file=src/discovery/scan/acquire.rs item=MAX_MOUNTINFO_ENTRIES hash=a4fea00ce52a79739c67aab732534822916920f61c780f1165a2421ca79cb30e
    pub const MAX_MOUNTINFO_ENTRIES: usize = 1_048_576;
    // oracle-pin: file=src/discovery/scan/acquire.rs item=MOUNTINFO_STRIDE hash=36efe6bd3d091d63ffecbbd7347580d78b03ee83176a8e2af337116c7b6a322a
    pub const MOUNTINFO_STRIDE: usize = 64;
    // oracle-pin: file=src/discovery/scan/acquire.rs item=MOUNTINFO_BYTE_STRIDE hash=87ce4d7531e57c203bcb0a3e008b5510df940822c4b278cf397ff474131f489e
    pub const MOUNTINFO_BYTE_STRIDE: usize = 8 * 1024;
    pub const READ_CHUNK: usize = 1024 * 1024;
    // In-tree io_capped bound, value-identical (the oracle file has
    // no io_capped module to import it from).
    pub const MAX_CONSECUTIVE_INTERRUPTED_READS: u32 = 100;
    // oracle-pin: file=src/discovery/scan/acquire.rs item=MOUNTINFO_CEILING_REASON hash=5637360e31e33189c259abbcb870e960ce635900fa1c34c71364588db28f3525
    pub const MOUNTINFO_CEILING_REASON: &str =
        "capture mountinfo byte ceiling reached; the incomplete mount table was refused";
    // oracle-pin: file=src/discovery/scan/acquire.rs item=MOUNTINFO_ENTRY_CEILING_REASON hash=ae6014c565319ce583857e5b536686aef77afb21637682b2be60860f9abbce19
    pub const MOUNTINFO_ENTRY_CEILING_REASON: &str =
        "capture mountinfo entry ceiling reached; the incomplete mount table was refused";
    pub const SCAN_DEADLINE_REASON: &str =
        "capture discovery deadline reached; remaining provider bytes were not scanned";
    pub const IO_CEILING_REASON: &str =
        "capture attempted-I/O ceiling reached; remaining provider bytes were not read";
    pub const WORK_CEILING_REASON: &str =
        "capture discovery work ceiling reached; remaining provider bytes were not scanned";

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Policy {
        Inventory,
        Other,
    }

    /// Scripted stand-in for the capture budget: the same methods the
    /// pass loop calls, driven by a script plus spendable units.
    #[derive(Clone)]
    pub struct FakeBudget {
        pub units_left: u64,
        pub spend_reason: &'static str,
        pub stop: Option<&'static str>,
        pub window_left: u64,
        pub window_err: bool,
        pub leg: u64,
        pub policy: Policy,
        pub scan_stop: Option<&'static str>,
        pub recorded: u64,
        pub spent: u64,
    }

    pub struct ScanLimits {
        pub per_object_bytes: u64,
    }

    pub struct PassOwner<'a> {
        pub scan_stop: &'a mut Option<&'static str>,
    }

    impl PassOwner<'_> {
        pub fn set_scan_stop(&mut self, reason: &'static str) {
            *self.scan_stop = Some(reason);
        }
    }

    impl FakeBudget {
        pub fn spend(&mut self, units: u64) -> Result<(), &'static str> {
            if let Some(stop) = self.stop {
                return Err(stop);
            }
            if units > self.units_left {
                return Err(self.spend_reason);
            }
            self.units_left -= units;
            self.spent += units;
            Ok(())
        }

        pub fn stopped_reason(&self) -> Option<&'static str> {
            self.stop
        }

        pub fn record_io(&mut self, bytes: usize) {
            self.recorded += bytes as u64;
        }

        pub fn remaining_window_io(&self) -> Result<u64, String> {
            if self.window_err {
                return Err("scripted window error".to_string());
            }
            Ok(self.window_left)
        }

        pub fn limits(&self) -> ScanLimits {
            ScanLimits {
                per_object_bytes: self.leg,
            }
        }

        pub fn policy(&self) -> Policy {
            self.policy
        }

        pub fn pass_owner(&mut self) -> PassOwner<'_> {
            PassOwner {
                scan_stop: &mut self.scan_stop,
            }
        }
    }

    // oracle-pin: file=src/discovery/scan/acquire.rs item=MountinfoUtf8 hash=bb0de4b71bf945f80a116f31ca0193ecb7bab92a401cf51c6783f4b9cf35a928
    #[derive(Debug, Default, Clone, Copy)]
    pub struct MountinfoUtf8 {
        remaining: u8,
        lo: u8,
        hi: u8,
    }

    impl MountinfoUtf8 {
        fn next(&mut self, byte: u8) -> bool {
            if self.remaining == 0 {
                if byte < 0x80 {
                    return true;
                }
                let (remaining, lo, hi) = match byte {
                    0xC2..=0xDF => (1, 0x80, 0xBF),
                    0xE0 => (2, 0xA0, 0xBF),
                    0xE1..=0xEC | 0xEE..=0xEF => (2, 0x80, 0xBF),
                    0xED => (2, 0x80, 0x9F),
                    0xF0 => (3, 0x90, 0xBF),
                    0xF1..=0xF3 => (3, 0x80, 0xBF),
                    0xF4 => (3, 0x80, 0x8F),
                    _ => return false,
                };
                self.remaining = remaining;
                self.lo = lo;
                self.hi = hi;
                true
            } else if self.lo <= byte && byte <= self.hi {
                self.remaining -= 1;
                self.lo = 0x80;
                self.hi = 0xBF;
                true
            } else {
                false
            }
        }

        fn complete(&self) -> bool {
            self.remaining == 0
        }
    }

    // oracle-pin: file=src/discovery/scan/acquire.rs item=MountinfoProgress hash=a272b51b43ccb25853b4cafb7121ec938a9fc3520dd593d5d36858251e3bf0e5
    #[derive(Debug, Default)]
    pub struct MountinfoProgress {
        pub table: Vec<u8>,
        pub observed_lines: usize,
        pub newline_count: usize,
        pub encoding: MountinfoUtf8,
        pub scanned: usize,
        pub pending_lines: usize,
        pub byte_stride_used: usize,
        pub lines_charged: usize,
        pub chunk_newlines: usize,
    }

    impl MountinfoProgress {
        pub fn bytes_read(&self) -> u64 {
            u64::try_from(self.table.len()).unwrap_or(u64::MAX)
        }

        pub fn held_bytes(&self) -> usize {
            self.table.capacity()
        }
    }

    // oracle-pin: file=src/discovery/scan/acquire.rs item=MountinfoStep hash=f162e8e1349487f96ca4ef515edddb7376ba0f4721907cab27a302d1d0bd678d
    #[derive(Debug, PartialEq, Eq)]
    pub enum MountinfoStep {
        Complete(String),
        LegReached,
        Stopped(String),
    }

    // oracle-pin: file=src/discovery/scan/acquire.rs item=MountinfoBound hash=78e73a92c4758f4dc277f35c7b9d4c532f875bb603b058cd0255dec062d361dd
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MountinfoBound {
        OneShot,
        Resumable,
    }

    // oracle-pin: file=src/discovery/scan/acquire.rs item=mountinfo_stop_parks hash=8de0343486f840245b5c3e3e0d04510ab89146b9a89dd1c4e28914a5558e38ce
    fn mountinfo_stop_parks(reason: &str) -> bool {
        matches!(
            reason,
            SCAN_DEADLINE_REASON | IO_CEILING_REASON | WORK_CEILING_REASON
        )
    }

    pub fn read_mountinfo_with<R: Read>(
        reader: R,
        budget: &mut FakeBudget,
        chunk_size: usize,
        deadline: impl FnMut(&mut FakeBudget) -> Option<&'static str>,
    ) -> Result<String, String> {
        let mut progress = MountinfoProgress::default();
        match read_mountinfo_pass(
            reader,
            budget,
            chunk_size,
            deadline,
            &mut progress,
            MountinfoBound::OneShot,
        )? {
            MountinfoStep::Complete(text) => Ok(text),
            MountinfoStep::LegReached => Err(MOUNTINFO_CEILING_REASON.into()),
            MountinfoStep::Stopped(reason) => Err(reason),
        }
    }

    pub fn read_mountinfo_resumable_with<R: Read>(
        reader: R,
        budget: &mut FakeBudget,
        chunk_size: usize,
        deadline: impl FnMut(&mut FakeBudget) -> Option<&'static str>,
        progress: &mut MountinfoProgress,
    ) -> Result<MountinfoStep, String> {
        read_mountinfo_pass(
            reader,
            budget,
            chunk_size,
            deadline,
            progress,
            MountinfoBound::Resumable,
        )
    }

    fn scan_mountinfo_segment(
        progress: &mut MountinfoProgress,
        budget: &mut FakeBudget,
        deadline: &mut impl FnMut(&mut FakeBudget) -> Option<&'static str>,
        stop: &impl Fn(&str) -> Result<MountinfoStep, String>,
    ) -> std::ops::ControlFlow<Result<MountinfoStep, String>> {
        use std::ops::ControlFlow::{Break, Continue};
        let mut first_newline_free =
            progress.observed_lines > progress.newline_count && progress.chunk_newlines == 0;
        while progress.scanned < progress.table.len() {
            let at = progress.scanned;
            let byte = progress.table[at];
            let mut probe = progress.encoding;
            if !probe.next(byte) {
                return Break(Err(format!(
                    "mount table is not valid UTF-8: invalid sequence at byte {at}"
                )));
            }
            if progress.pending_lines == MOUNTINFO_STRIDE {
                if progress
                    .observed_lines
                    .checked_add(progress.lines_charged)
                    .and_then(|lines| lines.checked_add(MOUNTINFO_STRIDE))
                    .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
                {
                    return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
                }
                if let Err(reason) =
                    budget.spend(u64::try_from(MOUNTINFO_STRIDE).unwrap_or(u64::MAX))
                {
                    return Break(stop(reason));
                }
                progress.lines_charged += MOUNTINFO_STRIDE;
                progress.pending_lines = 0;
                progress.byte_stride_used = 0;
                if let Some(reason) = deadline(budget) {
                    return Break(stop(reason));
                }
            }
            if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE {
                if let Err(reason) = budget.spend(1) {
                    return Break(stop(reason));
                }
                progress.byte_stride_used = 0;
                if let Some(reason) = deadline(budget) {
                    return Break(stop(reason));
                }
            }
            progress.encoding = probe;
            progress.byte_stride_used += 1;
            progress.scanned += 1;
            if byte == b'\n' {
                progress.chunk_newlines += 1;
                if first_newline_free {
                    first_newline_free = false;
                } else {
                    progress.pending_lines += 1;
                }
            }
        }
        Continue(())
    }

    fn drain_mountinfo_segment(
        progress: &mut MountinfoProgress,
        budget: &mut FakeBudget,
        stop: &impl Fn(&str) -> Result<MountinfoStep, String>,
        bound: MountinfoBound,
        leg: u64,
        pass_start: usize,
        table_cap: u64,
    ) -> std::ops::ControlFlow<Result<MountinfoStep, String>> {
        use std::ops::ControlFlow::{Break, Continue};
        let prev_partial = progress.observed_lines > progress.newline_count;
        let trailing_new = progress.table.last().is_some_and(|last| *last != b'\n')
            && (progress.chunk_newlines > 0 || !prev_partial);
        let Some(next_newline_count) = progress.newline_count.checked_add(progress.chunk_newlines)
        else {
            return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
        };
        let fold_for_stop = |progress: &mut MountinfoProgress| -> Option<()> {
            progress.newline_count = next_newline_count;
            progress.observed_lines = progress
                .observed_lines
                .checked_add(progress.lines_charged)?;
            progress.lines_charged = 0;
            progress.chunk_newlines = 0;
            Some(())
        };
        let park_on_spend_stop = |progress: &mut MountinfoProgress, reason: &'static str| {
            if fold_for_stop(progress).is_none() {
                Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()))
            } else {
                Break(stop(reason))
            }
        };
        while progress.pending_lines > 0 {
            let stride = progress.pending_lines.min(MOUNTINFO_STRIDE);
            if progress
                .observed_lines
                .checked_add(progress.lines_charged)
                .and_then(|lines| lines.checked_add(stride))
                .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
            {
                return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
            }
            if let Err(reason) = budget.spend(u64::try_from(stride).unwrap_or(u64::MAX)) {
                return park_on_spend_stop(progress, reason);
            }
            progress.lines_charged += stride;
            progress.pending_lines -= stride;
        }
        if trailing_new {
            if progress
                .observed_lines
                .checked_add(progress.lines_charged)
                .and_then(|lines| lines.checked_add(1))
                .is_none_or(|lines| lines > MAX_MOUNTINFO_ENTRIES)
            {
                return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
            }
            if let Err(reason) = budget.spend(1) {
                return park_on_spend_stop(progress, reason);
            }
            progress.lines_charged += 1;
        }
        if progress.byte_stride_used == MOUNTINFO_BYTE_STRIDE
            && let Err(reason) = budget.spend(1)
        {
            return park_on_spend_stop(progress, reason);
        }
        if u64::try_from(progress.table.len()).unwrap_or(u64::MAX) > table_cap {
            return Break(Err(MOUNTINFO_CEILING_REASON.into()));
        }
        let Some(next_lines) = progress.observed_lines.checked_add(progress.lines_charged) else {
            return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
        };
        if next_lines > MAX_MOUNTINFO_ENTRIES {
            return Break(Err(MOUNTINFO_ENTRY_CEILING_REASON.into()));
        }
        progress.newline_count = next_newline_count;
        progress.observed_lines = next_lines;
        progress.pending_lines = 0;
        progress.byte_stride_used = 0;
        progress.lines_charged = 0;
        progress.chunk_newlines = 0;
        if bound == MountinfoBound::Resumable
            && u64::try_from(progress.table.len().saturating_sub(pass_start)).unwrap_or(u64::MAX)
                > leg
        {
            return Break(Ok(MountinfoStep::LegReached));
        }
        Continue(())
    }

    fn read_mountinfo_pass<R: Read>(
        mut reader: R,
        budget: &mut FakeBudget,
        chunk_size: usize,
        mut deadline: impl FnMut(&mut FakeBudget) -> Option<&'static str>,
        progress: &mut MountinfoProgress,
        bound: MountinfoBound,
    ) -> Result<MountinfoStep, String> {
        let leg = budget.limits().per_object_bytes;
        if leg.min(MAX_MOUNTINFO_BYTES) == 0 {
            return Err(MOUNTINFO_CEILING_REASON.into());
        }
        let table_cap = match bound {
            MountinfoBound::OneShot => leg.min(MAX_MOUNTINFO_BYTES),
            MountinfoBound::Resumable => MAX_MOUNTINFO_BYTES,
        };
        let pass_start = progress.table.len();
        let stop = |reason: &str| match bound {
            MountinfoBound::OneShot => Err(reason.to_string()),
            MountinfoBound::Resumable if mountinfo_stop_parks(reason) => {
                Ok(MountinfoStep::Stopped(reason.to_string()))
            }
            MountinfoBound::Resumable => Err(reason.to_string()),
        };

        use std::ops::ControlFlow::Break;
        let mut chunk = vec![0; chunk_size.max(1)];
        let mut interrupted = 0u32;
        loop {
            if progress.scanned < progress.table.len() {
                if let Break(outcome) =
                    scan_mountinfo_segment(progress, budget, &mut deadline, &stop)
                {
                    return outcome;
                }
                if let Break(outcome) = drain_mountinfo_segment(
                    progress, budget, &stop, bound, leg, pass_start, table_cap,
                ) {
                    return outcome;
                }
            }
            if let Some(reason) = budget.stopped_reason() {
                return stop(reason);
            }
            if let Some(reason) = deadline(budget) {
                return stop(reason);
            }

            let capture_left = budget.remaining_window_io().unwrap_or(0);
            if capture_left == 0 {
                if matches!(budget.policy(), Policy::Inventory) {
                    budget.pass_owner().set_scan_stop(IO_CEILING_REASON);
                }
                return stop(IO_CEILING_REASON);
            }
            let table_bytes = u64::try_from(progress.table.len()).unwrap_or(u64::MAX);
            let table_left = table_cap.saturating_sub(table_bytes);
            let mut wanted = u64::try_from(chunk.len())
                .unwrap_or(u64::MAX)
                .min(capture_left)
                .min(table_left.saturating_add(1));
            if bound == MountinfoBound::Resumable {
                let pass_bytes =
                    u64::try_from(progress.table.len() - pass_start).unwrap_or(u64::MAX);
                wanted = wanted.min(leg.saturating_sub(pass_bytes).saturating_add(1));
            }
            let wanted = usize::try_from(wanted).unwrap_or(chunk.len());
            if wanted == 0 {
                return Err(MOUNTINFO_CEILING_REASON.into());
            }
            if let Err(reason) = budget.spend(1) {
                return stop(reason);
            }

            let read = match reader.read(&mut chunk[..wanted]) {
                Ok(read) => {
                    interrupted = 0;
                    read
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                        return Err(format!("cannot read mount table: {error}"));
                    }
                    continue;
                }
                Err(error) => return Err(format!("cannot read mount table: {error}")),
            };
            let read = read.min(wanted);
            budget.record_io(read);
            if read == 0 {
                if let Some(reason) = deadline(budget) {
                    return stop(reason);
                }
                if !progress.encoding.complete() {
                    return Err(
                        "mount table is not valid UTF-8: incomplete sequence at end of table"
                            .into(),
                    );
                }
                let lines = progress
                    .newline_count
                    .saturating_add(progress.chunk_newlines)
                    .saturating_add(usize::from(
                        progress.table.last().is_some_and(|byte| *byte != b'\n'),
                    ));
                let owed = lines.saturating_sub(progress.observed_lines);
                if owed > 0 {
                    if let Err(reason) = budget.spend(u64::try_from(owed).unwrap_or(u64::MAX)) {
                        return stop(reason);
                    }
                    progress.observed_lines = lines;
                }
                return String::from_utf8(std::mem::take(&mut progress.table))
                    .map(MountinfoStep::Complete)
                    .map_err(|error| format!("mount table is not valid UTF-8: {error}"));
            }

            progress
                .table
                .len()
                .checked_add(read)
                .ok_or_else(|| MOUNTINFO_CEILING_REASON.to_string())?;
            progress.table.extend_from_slice(&chunk[..read]);
            if let Break(outcome) = scan_mountinfo_segment(progress, budget, &mut deadline, &stop) {
                return outcome;
            }
            if let Break(outcome) =
                drain_mountinfo_segment(progress, budget, &stop, bound, leg, pass_start, table_cap)
            {
                return outcome;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Port-side adapter: the same script behind the port trait.
// ---------------------------------------------------------------------------

struct Adapter {
    inner: oracle_read::FakeBudget,
    deadline_after: Option<u64>,
    deadline_reason: &'static str,
}

impl Adapter {
    fn deadline(&mut self) -> Option<&'static str> {
        match self.deadline_after {
            Some(0) => Some(self.deadline_reason),
            Some(n) => {
                self.deadline_after = Some(n - 1);
                None
            }
            None => None,
        }
    }
}

impl procfs::MountTableBudget for Adapter {
    fn spend(&mut self, units: u64) -> Result<(), &'static str> {
        self.inner.spend(units)
    }
    fn stopped_reason(&self) -> Option<&'static str> {
        self.inner.stopped_reason()
    }
    fn record_io(&mut self, bytes: usize) {
        self.inner.record_io(bytes)
    }
    fn remaining_window_io(&self) -> u64 {
        // The in-tree pass folds `Err` to 0 via `unwrap_or(0)`.
        self.inner.remaining_window_io().unwrap_or(0)
    }
    fn per_object_bytes(&self) -> u64 {
        self.inner.leg
    }
    fn note_io_stop(&mut self) {
        // The in-tree pass latches the scan stop on inventory policy.
        if matches!(self.inner.policy, oracle_read::Policy::Inventory) {
            self.inner.scan_stop = Some(oracle_read::IO_CEILING_REASON);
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

fn gen_mountinfo_line(rng: &mut Rng) -> String {
    let id = rng.next() % 200;
    let parent = rng.next() % 60;
    let dev = ["8:1", "0:38", "0:26", "253:0"][rng.below(4)];
    let point = ["/", "/run", "/mnt/ovl", "/sys", "/mnt/a\\040b"][rng.below(5)];
    let tail = match rng.below(5) {
        0 => "rw,relatime - overlay overlay rw,lowerdir=/lo/a:/lo/b,upperdir=/up/upper,workdir=/w"
            .to_string(),
        1 => "rw - tmpfs tmpfs rw,nosuid".to_string(),
        2 => "rw - ext4 /dev/sda1 rw".to_string(),
        3 => "garbage without separator".to_string(),
        _ => format!("rw - overlay overlay rw,lowerdir+=/l{}", rng.next() % 3),
    };
    format!("{id} {parent} {dev} / {point} {tail}\n")
}

/// A reader that can interrupt, truncate reads, or fail on script.
struct ScriptReader {
    data: Vec<u8>,
    at: usize,
    mode: u8,
    calls: usize,
}

impl ScriptReader {
    fn new(data: &[u8], mode: u8) -> Self {
        Self {
            data: data.to_vec(),
            at: 0,
            mode,
            calls: 0,
        }
    }
}

impl Read for ScriptReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        self.calls += 1;
        match self.mode {
            // Interrupt on odd calls, then deliver one byte.
            1 if self.calls % 2 == 1 => Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "scripted",
            )),
            // Fail hard on the second call.
            2 if self.calls == 2 => Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "x")),
            _ => {
                if self.at >= self.data.len() {
                    return Ok(0);
                }
                let n = 1.min(out.len()).min(self.data.len() - self.at);
                out[..n].copy_from_slice(&self.data[self.at..self.at + n]);
                self.at += n;
                Ok(n)
            }
        }
    }
}

fn gen_script(rng: &mut Rng) -> oracle_read::FakeBudget {
    oracle_read::FakeBudget {
        units_left: [u64::MAX, 0, 1, 5, 64, 1000][rng.below(6)],
        spend_reason: [
            oracle_read::WORK_CEILING_REASON,
            oracle_read::SCAN_DEADLINE_REASON,
            "scripted terminal stop",
        ][rng.below(3)],
        stop: [
            None,
            Some(oracle_read::WORK_CEILING_REASON),
            Some("terminal"),
        ][rng.below(3)],
        window_left: [u64::MAX, 0, 3, 100][rng.below(4)],
        window_err: rng.below(10) == 0,
        leg: [0, 1, 4, 64, u64::MAX][rng.below(5)],
        policy: if rng.below(2) == 0 {
            oracle_read::Policy::Inventory
        } else {
            oracle_read::Policy::Other
        },
        scan_stop: None,
        recorded: 0,
        spent: 0,
    }
}

fn step_text(step: &procfs::MountinfoStep) -> String {
    match step {
        procfs::MountinfoStep::Complete(text) => format!("complete:{text:?}"),
        procfs::MountinfoStep::LegReached => "leg".to_string(),
        procfs::MountinfoStep::Stopped(reason) => format!("stopped:{reason}"),
    }
}

fn oracle_step_text(step: &oracle_read::MountinfoStep) -> String {
    match step {
        oracle_read::MountinfoStep::Complete(text) => format!("complete:{text:?}"),
        oracle_read::MountinfoStep::LegReached => "leg".to_string(),
        oracle_read::MountinfoStep::Stopped(reason) => format!("stopped:{reason}"),
    }
}

#[test]
fn pure_lookups_match_the_oracle() {
    let tables = vec![
        "20 1 8:1 / / rw - ext4 /dev/sda rw\n21 1 8:2 / /data rw - ext4 /dev/sdb ro\n".to_string(),
        String::new(),
        "garbage\n".to_string(),
        "21 1 8:2 / /data rw - ext4 /dev/sdb\n".to_string(),
        "30 1 0:26 / /run rw - tmpfs tmpfs rw,nosuid\n".to_string(),
        "42 23 0:38 / /mnt/ovl rw,relatime - overlay overlay rw,lowerdir=/a:/b,upperdir=/u,workdir=/w\n".to_string(),
    ];
    let mut rng = Rng(0x51ab_51ab_51ab_51ab);
    let merged_paths = ["/mnt/ovl/sub/file", "/", "/etc", "/mnt/ovl/../x", "/nope"];
    for table in &tables {
        for mnt in [0, 20, 21, 23, 30, 42, 99, u64::MAX] {
            // Finding F1: short matching rows panic identically on both
            // sides (eager `then_some`); compare panic-or-value.
            let oracle_out =
                std::panic::catch_unwind(|| oracle_pure::mount_super_options(table, mnt));
            let port_out = std::panic::catch_unwind(|| procfs::mount_super_options(table, mnt));
            match (oracle_out, port_out) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "super {mnt} in {table:?}"),
                (Err(_), Err(_)) => {}
                (a, b) => panic!("super panic split {mnt} in {table:?}: {a:?} vs {b:?}"),
            }
        }
        for (major, minor) in [(0, 26), (8, 1), (0, 38), (99, 99)] {
            assert_eq!(
                procfs::mount_super_options_for_tmpfs_device(table, major, minor),
                oracle_pure::mount_super_options_for_tmpfs_device(table, major, minor),
                "tmpfs {major}:{minor} in {table:?}"
            );
        }
        for merged in &merged_paths {
            let merged = std::path::Path::new(merged);
            // (The covering-row core is private; the candidate fns below
            // exercise it on every input.)
            assert_eq!(
                procfs::lower_candidates_from_mountinfo(table, merged),
                oracle_pure::lower_candidates_from_mountinfo(table, merged),
                "lowers {merged:?} in {table:?}"
            );
            assert_eq!(
                procfs::lower_rooted_candidates_from_mountinfo(table, merged),
                oracle_pure::lower_rooted_candidates_from_mountinfo(table, merged),
                "rooted {merged:?} in {table:?}"
            );
            assert_eq!(
                procfs::upper_rooted_candidate_from_mountinfo(table, merged),
                oracle_pure::upper_rooted_candidate_from_mountinfo(table, merged),
                "upper {merged:?} in {table:?}"
            );
        }
    }
    // Generated tables × paths.
    for _ in 0..800 {
        let mut table = String::new();
        for _ in 0..rng.below(5) {
            table.push_str(&gen_mountinfo_line(&mut rng));
        }
        if rng.below(4) == 0 {
            table.push_str("not a mountinfo row\n");
        }
        let merged = match rng.below(5) {
            0 => "/mnt/ovl/a/b".to_string(),
            1 => "/".to_string(),
            2 => format!("/mnt/ovl/{}", rng.next() % 7),
            3 => "/mnt/ovl/../escape".to_string(),
            _ => "/elsewhere".to_string(),
        };
        let merged = std::path::Path::new(&merged);
        let mnt = rng.next() % 250;
        let oracle_out = std::panic::catch_unwind(|| oracle_pure::mount_super_options(&table, mnt));
        let port_out = std::panic::catch_unwind(|| procfs::mount_super_options(&table, mnt));
        match (oracle_out, port_out) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "gen super {mnt} in {table:?}"),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("gen super panic split {mnt} in {table:?}: {a:?} vs {b:?}"),
        }
        assert_eq!(
            procfs::lower_candidates_from_mountinfo(&table, merged),
            oracle_pure::lower_candidates_from_mountinfo(&table, merged),
            "gen lowers {merged:?} in {table:?}"
        );
        assert_eq!(
            procfs::upper_rooted_candidate_from_mountinfo(&table, merged),
            oracle_pure::upper_rooted_candidate_from_mountinfo(&table, merged),
            "gen upper {merged:?} in {table:?}"
        );
    }
    // Super-option stacks through the public candidate fns (the
    // layer-stack core is private; embedding each stack in a table row
    // exercises it identically on both sides).
    for _ in 0..800 {
        let opts = match rng.below(6) {
            0 => "rw,lowerdir=/a:/b,upperdir=/u".to_string(),
            1 => format!("rw,lowerdir+=/l{},lowerdir+=/m", rng.next() % 3),
            2 => "rw,datadir=/d,lowerdir=/a".to_string(),
            3 => "rw,lowerdir=/a::/b".to_string(),
            4 => "rw".to_string(),
            _ => format!("upperdir=,lowerdir=:{}:", rng.next() % 2),
        };
        let table = format!("42 23 0:38 / /m rw - overlay overlay {opts}\n");
        let merged = std::path::Path::new("/m/f");
        assert_eq!(
            procfs::lower_rooted_candidates_from_mountinfo(&table, merged),
            oracle_pure::lower_rooted_candidates_from_mountinfo(&table, merged),
            "lowers {opts:?}"
        );
        assert_eq!(
            procfs::upper_rooted_candidate_from_mountinfo(&table, merged),
            oracle_pure::upper_rooted_candidate_from_mountinfo(&table, merged),
            "upper {opts:?}"
        );
    }
    // Identity pairs.
    for (id, dev) in [
        ("23", "8:1"),
        ("xx", "8:1"),
        ("23", "8"),
        ("23", "x:1"),
        ("", ""),
        ("18446744073709551615", "4294967295:4294967295"),
        ("23", "8:4294967296"),
    ] {
        assert_eq!(
            procfs::mount_identity_pair(id, dev).map(|pair| (
                pair.mount_id,
                pair.dev_major,
                pair.dev_minor
            )),
            oracle_pure::parse_mount_identity(id, dev),
            "pair {id:?} {dev:?}"
        );
    }
}

#[test]
fn unescape_shapes_match_including_the_overflow_edge() {
    let mut inputs = vec![
        "a\\040b".to_string(),
        "a\\011b".to_string(),
        "a\\012b".to_string(),
        "a\\134b".to_string(),
        "\\055".to_string(),
        "a\\1b".to_string(),
        "\\".to_string(),
        "\\12".to_string(),
        "\\1234".to_string(),
        "/plain".to_string(),
        "\\134040".to_string(),
        "\\040\\040".to_string(),
        // Finding F2: triplets at/above \400 overflow the u8
        // accumulator (debug panic / release wrap) on both sides.
        "\\400".to_string(),
        "\\777".to_string(),
        "\\888".to_string(),
    ];
    let mut rng = Rng(0x2468_1357_9bdf_acea);
    for _ in 0..3000 {
        let mut field = String::new();
        for _ in 0..rng.below(12) {
            field.push(['\\', '0', '1', '4', '7', '8', '/', 'a', ' '][rng.below(9)]);
        }
        inputs.push(field);
    }
    for field in &inputs {
        assert_eq!(
            procfs::unescape_field(field),
            oracle_pure::unescape_mountinfo_field(field),
            "field {field:?}"
        );
        // The octal shape shares the u8-overflow edge: triplets at/above
        // \400 panic in debug builds on both sides identically.
        let oracle_out = std::panic::catch_unwind(|| oracle_pure::unescape_mountinfo(field));
        let port_out = std::panic::catch_unwind(|| procfs::unescape_octal(field));
        match (oracle_out, port_out) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "octal {field:?}"),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("panic split on {field:?}: {a:?} vs {b:?}"),
        }
    }
}

#[test]
fn resumable_reads_match_the_oracle_pass_by_pass() {
    let row = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    let mut tables: Vec<Vec<u8>> = vec![
        row.as_bytes().repeat(3),
        row.as_bytes().to_vec(),
        Vec::new(),
        b"partial without newline".to_vec(),
        row.as_bytes().repeat(200),
        // Multi-byte sequences (some split across chunk edges below).
        "23 1 8:1 / /mnt/caf\u{e9} rw - ext4 /dev/sda rw\n"
            .as_bytes()
            .repeat(70),
        vec![0xFF, b'\n'],
        vec![0xE2, 0x82],
    ];
    if let Ok(live) = std::fs::read("/proc/self/mountinfo") {
        tables.push(live);
    }
    let mut rng = Rng(0x3c3c_3c3c_3c3c_3c3c);
    let mut cases = 0u32;
    for table in &tables {
        for _ in 0..40 {
            let chunk = [0, 1, 7, 64, 1024 * 1024][rng.below(5)];
            let script = gen_script(&mut rng);
            let deadline_after = [None, Some(0), Some(1), Some(5)][rng.below(4)];
            let deadline_reason = [
                oracle_read::SCAN_DEADLINE_REASON,
                "scripted terminal deadline",
            ][rng.below(2)];

            // One-shot.
            let mut oracle_budget = script.clone();
            let mut oracle_deadline_after = deadline_after;
            let oracle_out = oracle_read::read_mountinfo_with(
                &table[..],
                &mut oracle_budget,
                chunk,
                |_: &mut oracle_read::FakeBudget| match oracle_deadline_after {
                    Some(0) => Some(deadline_reason),
                    Some(n) => {
                        oracle_deadline_after = Some(n - 1);
                        None
                    }
                    None => None,
                },
            );
            let mut port_budget = Adapter {
                inner: script.clone(),
                deadline_after,
                deadline_reason,
            };
            let port_out =
                procfs::read_mountinfo_with(&table[..], &mut port_budget, chunk, Adapter::deadline);
            match (oracle_out, port_out) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "oneshot bytes case {cases}"),
                (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "oneshot err case {cases}"),
                (a, b) => panic!("oneshot split case {cases}: {a:?} vs {b:?}"),
            }
            assert_eq!(
                oracle_budget.spent, port_budget.inner.spent,
                "oneshot spend {cases}"
            );
            assert_eq!(
                oracle_budget.recorded, port_budget.inner.recorded,
                "oneshot io {cases}"
            );
            assert_eq!(
                oracle_budget.scan_stop, port_budget.inner.scan_stop,
                "oneshot stop latch {cases}"
            );

            // Resumable, up to three passes over a continued reader.
            let mut oracle_progress = oracle_read::MountinfoProgress::default();
            let mut port_progress = procfs::MountinfoProgress::default();
            let mut oracle_reader: &[u8] = &table[..];
            let mut port_reader: &[u8] = &table[..];
            for pass in 0..3 {
                let pass_script = if pass == 0 {
                    script.clone()
                } else {
                    gen_script(&mut rng)
                };
                let mut oracle_budget = pass_script.clone();
                let mut oracle_deadline_after = deadline_after;
                let oracle_out = oracle_read::read_mountinfo_resumable_with(
                    &mut oracle_reader,
                    &mut oracle_budget,
                    chunk,
                    |_: &mut oracle_read::FakeBudget| match oracle_deadline_after {
                        Some(0) => Some(deadline_reason),
                        Some(n) => {
                            oracle_deadline_after = Some(n - 1);
                            None
                        }
                        None => None,
                    },
                    &mut oracle_progress,
                );
                let mut port_budget = Adapter {
                    inner: pass_script,
                    deadline_after,
                    deadline_reason,
                };
                let port_out = procfs::read_mountinfo_resumable_with(
                    &mut port_reader,
                    &mut port_budget,
                    chunk,
                    Adapter::deadline,
                    &mut port_progress,
                );
                match (oracle_out, port_out) {
                    (Ok(a), Ok(b)) => assert_eq!(
                        oracle_step_text(&a),
                        step_text(&b),
                        "resume step case {cases} pass {pass}"
                    ),
                    (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "resume err {cases}/{pass}"),
                    (a, b) => panic!("resume split {cases}/{pass}: {a:?} vs {b:?}"),
                }
                assert_eq!(
                    oracle_budget.spent, port_budget.inner.spent,
                    "resume spend {cases}/{pass}"
                );
                assert_eq!(
                    oracle_progress.bytes_read(),
                    port_progress.bytes_read(),
                    "resume bytes {cases}/{pass}"
                );
                assert_eq!(
                    oracle_progress.held_bytes(),
                    port_progress.held_bytes(),
                    "resume held {cases}/{pass}"
                );
                // All three passes always run: after a Complete both
                // sides just re-complete over the exhausted reader, and
                // after an error both sides fail the same way again, so
                // every pass outcome stays comparable.
            }
            cases += 1;
        }
    }
}

#[test]
fn shared_constants_match() {
    assert_eq!(oracle_read::READ_CHUNK, procfs::MOUNTINFO_READ_CHUNK);
    assert_eq!(
        oracle_read::MAX_MOUNTINFO_BYTES,
        procfs::MAX_MOUNTINFO_BYTES
    );
    assert_eq!(
        oracle_read::MAX_MOUNTINFO_ENTRIES,
        procfs::MAX_MOUNTINFO_ENTRIES
    );
    assert_eq!(oracle_read::MOUNTINFO_STRIDE, procfs::MOUNTINFO_STRIDE);
    assert_eq!(
        oracle_read::MOUNTINFO_BYTE_STRIDE,
        procfs::MOUNTINFO_BYTE_STRIDE
    );
    assert_eq!(
        oracle_read::MOUNTINFO_CEILING_REASON,
        procfs::MOUNTINFO_CEILING_REASON
    );
    assert_eq!(
        oracle_read::MOUNTINFO_ENTRY_CEILING_REASON,
        procfs::MOUNTINFO_ENTRY_CEILING_REASON
    );
    assert_eq!(
        oracle_read::SCAN_DEADLINE_REASON,
        procfs::MOUNTINFO_DEADLINE_STOP
    );
    assert_eq!(oracle_read::IO_CEILING_REASON, procfs::MOUNTINFO_IO_STOP);
    assert_eq!(
        oracle_read::WORK_CEILING_REASON,
        procfs::MOUNTINFO_WORK_STOP
    );
}

#[test]
fn interrupt_and_error_readers_match() {
    let row = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n".as_bytes().repeat(5);
    for mode in [0u8, 1, 2] {
        let script = oracle_read::FakeBudget {
            units_left: u64::MAX,
            spend_reason: oracle_read::WORK_CEILING_REASON,
            stop: None,
            window_left: u64::MAX,
            window_err: false,
            leg: u64::MAX,
            policy: oracle_read::Policy::Inventory,
            scan_stop: None,
            recorded: 0,
            spent: 0,
        };
        let mut oracle_budget = script.clone();
        let oracle_out = oracle_read::read_mountinfo_with(
            ScriptReader::new(&row, mode),
            &mut oracle_budget,
            64,
            |_: &mut oracle_read::FakeBudget| None,
        );
        let mut port_budget = Adapter {
            inner: script,
            deadline_after: None,
            deadline_reason: "",
        };
        let port_out = procfs::read_mountinfo_with(
            ScriptReader::new(&row, mode),
            &mut port_budget,
            64,
            Adapter::deadline,
        );
        match (oracle_out, port_out) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "mode {mode}"),
            (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "mode {mode}"),
            (a, b) => panic!("mode {mode} split: {a:?} vs {b:?}"),
        }
    }
}

/// A reader that only interrupts: the bounded pass must stop at the
/// consecutive-interrupt cap on both sides instead of spinning, and
/// an over-reporting reader must clamp to its offer on both sides.
#[test]
fn interrupt_storm_and_overreport_readers_match() {
    // End-of-file waits behind the storm: without the cap the
    // read would reach it and complete empty, so the refusal
    // below is the cap's own doing, not a hang.
    struct InterruptThenData {
        faults: u32,
        at: usize,
        data: Vec<u8>,
    }
    impl Read for InterruptThenData {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.faults > 0 {
                self.faults -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hostile",
                ));
            }
            let n = (self.data.len() - self.at).min(out.len());
            out[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }
    struct OverReport {
        data: Vec<u8>,
        sent: bool,
    }
    impl Read for OverReport {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.sent {
                return Ok(0);
            }
            self.sent = true;
            let n = self.data.len().min(out.len());
            out[..n].copy_from_slice(&self.data[..n]);
            Ok(out.len() + 10)
        }
    }
    fn script() -> oracle_read::FakeBudget {
        oracle_read::FakeBudget {
            units_left: u64::MAX,
            spend_reason: oracle_read::WORK_CEILING_REASON,
            stop: None,
            window_left: u64::MAX,
            window_err: false,
            leg: u64::MAX,
            policy: oracle_read::Policy::Inventory,
            scan_stop: None,
            recorded: 0,
            spent: 0,
        }
    }

    // Storm: both sides refuse at the cap with the same text and
    // spend (one unit per attempted read, cap + 1 attempts).
    let mut oracle_budget = script();
    let oracle_out = oracle_read::read_mountinfo_with(
        InterruptThenData {
            faults: 101,
            at: 0,
            data: Vec::new(),
        },
        &mut oracle_budget,
        64,
        |_: &mut oracle_read::FakeBudget| None,
    );
    let mut port_budget = Adapter {
        inner: script(),
        deadline_after: None,
        deadline_reason: "",
    };
    let port_out = procfs::read_mountinfo_with(
        InterruptThenData {
            faults: 101,
            at: 0,
            data: Vec::new(),
        },
        &mut port_budget,
        64,
        Adapter::deadline,
    );
    assert_eq!(
        oracle_out,
        Err("cannot read mount table: hostile".to_string())
    );
    assert_eq!(
        port_out.unwrap_err().to_string(),
        "cannot read mount table: hostile"
    );
    assert_eq!(oracle_budget.spent, 101, "oracle attempts to the cap");
    assert_eq!(port_budget.inner.spent, 101, "port attempts to the cap");

    // Over-report: both sides clamp to the 1024-byte offer, record
    // exactly that, and agree on the outcome.
    let row = "23 1 8:1 / / rw - ext4 /dev/sda1 rw\n".as_bytes().repeat(5);
    let mut oracle_budget = script();
    let oracle_out = oracle_read::read_mountinfo_with(
        OverReport {
            data: row.clone(),
            sent: false,
        },
        &mut oracle_budget,
        1024,
        |_: &mut oracle_read::FakeBudget| None,
    );
    let mut port_budget = Adapter {
        inner: script(),
        deadline_after: None,
        deadline_reason: "",
    };
    let port_out = procfs::read_mountinfo_with(
        OverReport {
            data: row,
            sent: false,
        },
        &mut port_budget,
        1024,
        Adapter::deadline,
    );
    match (oracle_out, port_out) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "over-report bytes"),
        (Err(a), Err(b)) => assert_eq!(a, b.to_string(), "over-report err"),
        (a, b) => panic!("over-report split: {a:?} vs {b:?}"),
    }
    assert_eq!(oracle_budget.recorded, 1024, "oracle clamped record");
    assert_eq!(port_budget.inner.recorded, 1024, "port clamped record");
}
