//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs
//! Absence-seal tests: provider-free brackets, candidate
//! confirmation and the post-confirmation re-bracket.
use super::scan_tests::{Script, domain, script};
use super::*;
use std::collections::VecDeque;
fn absence_entry(
    start: u64,
    end: u64,
    major: u64,
    minor: u64,
    inode: u64,
) -> scopekit_procfs::maps::MapEntry {
    scopekit_procfs::maps::MapEntry {
        start,
        end,
        file_offset: 0,
        permissions: *b"r-xp",
        device: scopekit_procfs::maps::Device { major, minor },
        inode,
        raw_path: None,
    }
}
fn absence_free_entries() -> Vec<scopekit_procfs::maps::MapEntry> {
    // A complete process enumeration with no watched-provider
    // mapping: exe/libc/stack-style entries under unrelated
    // identities.
    vec![
        absence_entry(0x400000, 0x401000, 8, 2, 1001),
        absence_entry(0x7f00_0000, 0x7f00_1000, 8, 2, 2002),
        absence_entry(0x7fff_0000, 0x7fff_1000, 0, 0, 0),
    ]
}
fn watched_key() -> scopekit_procfs::maps::ObjectKey {
    scopekit_procfs::maps::ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 999,
    }
}
fn watched_identity() -> crate::discovery::instances::MappedFileIdentity {
    crate::discovery::instances::MappedFileIdentity {
        dev: 0x801,
        ino: 999,
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfirmMode {
    Match,
    Mismatch,
    Error,
}
struct AbsenceScript {
    script: Script,
    keys: Vec<scopekit_procfs::maps::ObjectKey>,
    identity: crate::discovery::instances::MappedFileIdentity,
    entries: Vec<scopekit_procfs::maps::MapEntry>,
    attach: u64,
    confirm_mode: ConfirmMode,
    confirms: usize,
}
impl ScanSource for AbsenceScript {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        self.script.budget()
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        self.script.audit()
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        self.script.query()
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        self.script.epochs()
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        Ok(Vec::new())
    }
    fn fence(&self, original: u64) -> bool {
        self.script.fence(original)
    }
}
impl AbsenceScanSource for AbsenceScript {
    fn watched_keys(&self) -> Vec<scopekit_procfs::maps::ObjectKey> {
        self.keys.clone()
    }
    fn watched_identities(&self) -> Vec<crate::discovery::instances::MappedFileIdentity> {
        vec![self.identity]
    }
    fn entries(&mut self) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal> {
        Ok(self.entries.clone())
    }
    fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal> {
        Ok(self.attach)
    }
    fn confirm(
        &mut self,
        _start: u64,
        _end: u64,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal> {
        self.confirms += 1;
        match self.confirm_mode {
            ConfirmMode::Match => Ok(self.identity),
            ConfirmMode::Mismatch => Ok(crate::discovery::instances::MappedFileIdentity {
                dev: 0x802,
                ino: 1001,
            }),
            ConfirmMode::Error => Err(ImageQueryRefusal::Custody),
        }
    }
}
fn absence_script() -> AbsenceScript {
    AbsenceScript {
        script: script(0),
        keys: vec![watched_key()],
        identity: watched_identity(),
        entries: absence_free_entries(),
        attach: 7,
        confirm_mode: ConfirmMode::Match,
        confirms: 0,
    }
}

#[test]
fn absence_seal_requires_provider_free_complete_enumeration() {
    // C1a(b): a complete enumeration with zero watched mappings
    // seals, carrying the bracketed attach cell; the seal
    // consulted no candidate at all.
    let owner = domain();
    let mut source = absence_script();
    let proof = prove_absence_with(&mut source, owner, 3, 4).unwrap();
    assert_eq!(proof.domain(), owner);
    assert_eq!(
        proof.image(),
        ImageIdentity {
            task_cookie: 7,
            exec_id: 0
        }
    );
    assert_eq!(proof.file_slot(), 3);
    assert!(proof.epochs() == source.script.epoch);
    assert_eq!(proof.attach_generation(), 7);
    assert_eq!(proof.total_entries(), 3);
    assert_eq!(proof.fence(), 4);
    assert_eq!(source.confirms, 0, "no candidate consulted");
    // Three audits per sealed attempt: opening, closing, and the
    // post-confirmation bracket (N14).
    assert_eq!(source.script.audits, 3);
}

/// A closing audit that raised the fault era (new hook misses) ends
/// the bracket: its epochs were read before the raise, so the seal
/// retries instead of carrying the pre-raise fault value.
#[test]
fn a_raising_closing_audit_retries_both_seals() {
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    let raise_at = |at: usize| {
        let mut calls = 0;
        Some(Box::new(move || {
            calls += 1;
            Ok(calls == at)
        })
            as Box<dyn FnMut() -> Result<bool, ImageQueryRefusal>>)
    };
    let mut positive = script(0);
    positive.images = VecDeque::from(vec![image; 4]);
    positive.audit_reader = raise_at(2);
    assert!(scan_with(&mut positive, domain(), 0, 4).is_ok());
    assert_eq!(positive.audits, 4, "the raised attempt is retried");
    // Raised at the closing audit (2): that attempt stops before its
    // verification audit; raised at the verification audit (3): the
    // whole attempt reruns. Three audits per sealed attempt.
    for (at, audits) in [(2, 5), (3, 6)] {
        let mut absence = absence_script();
        absence.script.images = VecDeque::from(vec![image; 6]);
        absence.script.audit_reader = raise_at(at);
        assert!(prove_absence_with(&mut absence, domain(), 3, 4).is_ok());
        assert_eq!(
            absence.script.audits, audits,
            "audit {at} raised: the attempt is retried"
        );
    }
}

/// The process changes its program while it is read, and the hook that would
/// mark its image record is skipped: the kernel still answers with the old
/// program, while the memory is already that of the new one, without the
/// provider. Nothing of that is proved about the old program.
#[test]
fn a_skipped_program_change_does_not_prove_the_old_program_free_of_a_provider() {
    let [old, new] = [0, 1].map(|exec_id| ImageIdentity {
        task_cookie: 7,
        exec_id,
    });
    for hook in ["p11_image_exec_release", "p11_image_mmap_release"] {
        let mut source = absence_script();
        source.script.images = VecDeque::from([old, old, new, new, new]);
        let (mut audits, mut baseline) = (0, std::collections::BTreeMap::new());
        source.script.audit_reader = Some(Box::new(move || {
            audits += 1;
            let skipped = [(hook, u64::from(audits > 1))].into();
            Ok(crate::attach::audit_skips_for_test(&skipped, &mut baseline, || ()).unwrap())
        }));
        let proof = prove_absence_with(&mut source, domain(), 3, 4).unwrap();
        assert_eq!(proof.image(), new, "{hook}");
    }
}

#[test]
fn absence_seal_refuses_moved_mapping_by_identity() {
    // C1a(b): the mremap shape — the SAME file-backed watched
    // mapping moved to disjoint addresses — refuses with Present.
    // Identity decides, never addresses: the moved range confirms
    // as the watched file.
    let mut source = absence_script();
    source
        .entries
        .push(absence_entry(0x9000_0000, 0x9000_1000, 8, 1, 999));
    assert!(matches!(
        prove_absence_with(&mut source, domain(), 3, 4),
        Err(ImageQueryRefusal::Present)
    ));
    assert_eq!(source.confirms, 1, "the moved range was confirmed");
}

#[test]
fn absence_seal_drops_collisions_but_refuses_unreadable() {
    // C1a(b): the positive path's exact confirmation rule — a
    // colliding file's ranges drop (absence still seals), while an
    // unreadable identity refuses the whole seal.
    let mut dropped = absence_script();
    dropped
        .entries
        .push(absence_entry(0xa000_0000, 0xa000_1000, 8, 1, 999));
    dropped.confirm_mode = ConfirmMode::Mismatch;
    let proof = prove_absence_with(&mut dropped, domain(), 3, 4).unwrap();
    assert_eq!(proof.total_entries(), 4);
    assert_eq!(dropped.confirms, 1, "the collision was confirmed away");
    let mut unreadable = absence_script();
    unreadable
        .entries
        .push(absence_entry(0xa000_0000, 0xa000_1000, 8, 1, 999));
    unreadable.confirm_mode = ConfirmMode::Error;
    assert!(matches!(
        prove_absence_with(&mut unreadable, domain(), 3, 4),
        Err(ImageQueryRefusal::Custody)
    ));
}

#[test]
fn absence_seal_finds_calibration_keyed_provider_present() {
    // Pre-6.8 overlay: without the calibration key the absence path
    // found no candidates under a mapped provider and would have
    // sealed a provider-free interval — fail-open. The helper's
    // keys select the backing-keyed entry and confirmation reports
    // Present; raw-only keys still seal (the old hole, shown so
    // the positive half cannot pass vacuously).
    let raw = scopekit_procfs::maps::ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 0,
            minor: 66,
        },
        inode: 11,
    };
    let keys = super::super::instance::maps_keys_for_watch(
        vec![raw],
        p11scope_ebpf_common::InstanceFileKey { dev: 52, ino: 11 },
    );
    let mut source = absence_script();
    source.keys = keys;
    source
        .entries
        .push(absence_entry(0xb000_0000, 0xb000_1000, 0, 52, 11));
    source.confirm_mode = ConfirmMode::Match;
    assert!(matches!(
        prove_absence_with(&mut source, domain(), 3, 4),
        Err(ImageQueryRefusal::Present)
    ));
    assert_eq!(source.confirms, 1, "the backing-keyed range was confirmed");
    let mut raw_only = absence_script();
    raw_only.keys = vec![raw];
    raw_only
        .entries
        .push(absence_entry(0xb000_0000, 0xb000_1000, 0, 52, 11));
    raw_only.confirm_mode = ConfirmMode::Match;
    let proof = prove_absence_with(&mut raw_only, domain(), 3, 4).unwrap();
    assert_eq!(proof.total_entries(), 4);
    assert_eq!(raw_only.confirms, 0, "raw-only keys consult no candidate");
}

#[test]
fn parse_absence_maps_refuses_truncated_listing() {
    // A listing without its final newline is a truncated read:
    // the shared parser would accept the last unterminated line,
    // so the absence path refuses it as Stream itself.
    let complete = b"7f000000-7f001000 r--p 00000000 00:00 0\n";
    let truncated = &complete[..complete.len() - 1];
    assert_eq!(
        parse_absence_maps(truncated, ABSENCE_MAPS_ROWS).err(),
        Some(ImageQueryRefusal::Stream)
    );
    assert_eq!(
        parse_absence_maps(complete, ABSENCE_MAPS_ROWS)
            .map(|entries| entries.len())
            .ok(),
        Some(1),
        "newline-terminated twin parses"
    );
}

#[test]
fn absence_seal_rejects_empty_unstable_and_fence() {
    // C1a(b): the negative seal keeps every bracket — an empty
    // listing is a corrupt read (never a witness), moved epochs
    // refuse, and a changed fence refuses the entire seal.
    let mut empty = absence_script();
    empty.entries.clear();
    assert!(matches!(
        prove_absence_with(&mut empty, domain(), 3, 4),
        Err(ImageQueryRefusal::Stream)
    ));
    let mut moved = absence_script();
    moved.script.images = VecDeque::from(vec![moved.script.images[0]; 6]);
    let mut changed = moved.script.epoch;
    changed.global = 1;
    moved.script.epoch_changes = VecDeque::from([moved.script.epoch, changed].repeat(3));
    assert!(matches!(
        prove_absence_with(&mut moved, domain(), 3, 4),
        Err(ImageQueryRefusal::Unstable)
    ));
    assert!(prove_absence_with(&mut absence_script(), domain(), 3, 9).is_err());
    let mut sticky = absence_script();
    sticky.script.epoch.sticky = 1;
    assert!(matches!(
        prove_absence_with(&mut sticky, domain(), 3, 4),
        Err(ImageQueryRefusal::Coverage)
    ));
}

/// N14: the move-and-replace race DURING confirmation. The first
/// `confirm` advances the epoch cell (the watched mapping moved
/// and its old address now maps a foreign file) and reports the
/// old candidate as foreign; enumerations offered on later
/// attempts carry the moved watched mapping at its new address.
/// A seal that closes its brackets before confirmation seals the
/// stale epoch; the fixed seal re-checks after every identity
/// confirmation and refuses.
struct ConfirmRace {
    image: ImageIdentity,
    epoch: CompleteEpochs,
    before: Vec<scopekit_procfs::maps::MapEntry>,
    after: Vec<scopekit_procfs::maps::MapEntry>,
    attach: u64,
    keys: Vec<scopekit_procfs::maps::ObjectKey>,
    identity: crate::discovery::instances::MappedFileIdentity,
    foreign: crate::discovery::instances::MappedFileIdentity,
    advance_epoch: bool,
    flip_fence: bool,
    fence_cell: u64,
    raced: bool,
    confirms: usize,
}
impl ScanSource for ConfirmRace {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        Ok(())
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        Ok(false)
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        Ok((self.image, false))
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        Ok(self.epoch)
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        Ok(Vec::new())
    }
    fn fence(&self, original: u64) -> bool {
        original == self.fence_cell
    }
}
impl AbsenceScanSource for ConfirmRace {
    fn watched_keys(&self) -> Vec<scopekit_procfs::maps::ObjectKey> {
        self.keys.clone()
    }
    fn watched_identities(&self) -> Vec<crate::discovery::instances::MappedFileIdentity> {
        vec![self.identity]
    }
    fn entries(&mut self) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal> {
        Ok(if self.raced {
            self.after.clone()
        } else {
            self.before.clone()
        })
    }
    fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal> {
        Ok(self.attach)
    }
    fn confirm(
        &mut self,
        _start: u64,
        _end: u64,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal> {
        self.confirms += 1;
        if !self.raced {
            self.raced = true;
            if self.advance_epoch {
                self.epoch.global = 1;
            }
            if self.flip_fence {
                self.fence_cell = 9;
            }
            return Ok(self.foreign);
        }
        Ok(self.identity)
    }
}
fn confirm_race(advance_epoch: bool, flip_fence: bool) -> ConfirmRace {
    let mut before = absence_free_entries();
    before.push(absence_entry(0x7000_0000, 0x7000_1000, 8, 1, 999));
    let mut after = absence_free_entries();
    after.push(absence_entry(0x9000_0000, 0x9000_1000, 8, 1, 999));
    ConfirmRace {
        image: ImageIdentity {
            task_cookie: 7,
            exec_id: 0,
        },
        epoch: CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        before,
        after,
        attach: 7,
        keys: vec![watched_key()],
        identity: watched_identity(),
        foreign: crate::discovery::instances::MappedFileIdentity {
            dev: 0x802,
            ino: 1001,
        },
        advance_epoch,
        flip_fence,
        fence_cell: 4,
        raced: false,
        confirms: 0,
    }
}

#[test]
fn absence_seal_refuses_move_and_replace_during_confirmation() {
    // N14: the old candidate drops as foreign DURING confirmation
    // while the epoch advances (the watched mapping moved and its
    // old address was replaced). The first attempt's brackets are
    // stale; the retry re-enumerates, confirms the moved mapping
    // by identity, and refuses Present. Sealing the stale epoch
    // here is the defect.
    let mut source = confirm_race(true, false);
    let result = prove_absence_with(&mut source, domain(), 3, 4);
    assert!(
        matches!(result, Err(ImageQueryRefusal::Present)),
        "move-and-replace during confirmation sealed: {:?}",
        result
            .as_ref()
            .map(|proof| (proof.epochs().global, proof.total_entries()))
    );
    assert!(source.raced, "the race hook never fired");
    assert_eq!(source.confirms, 2, "old candidate plus moved mapping");
}

#[test]
fn absence_seal_checks_fence_after_confirmation() {
    // N14: the fence half of the post-confirmation bracket — a
    // fence that moves during confirmation refuses the whole seal
    // even though the dropped candidate looks foreign.
    let mut source = confirm_race(false, true);
    assert!(matches!(
        prove_absence_with(&mut source, domain(), 3, 4),
        Err(ImageQueryRefusal::Fence)
    ));
    assert!(source.raced, "the race hook never fired");
    assert_eq!(source.confirms, 1, "fence refuses before any retry");
}

fn live_race_identity(fd: i32) -> crate::discovery::instances::MappedFileIdentity {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(fd, &mut stat) }, 0);
    crate::discovery::instances::MappedFileIdentity {
        dev: stat.st_dev as u64,
        ino: stat.st_ino as u64,
    }
}

fn live_race_maps() -> Vec<scopekit_procfs::maps::MapEntry> {
    let bytes = std::fs::read("/proc/self/maps").expect("read own maps");
    scopekit_procfs::maps::parse_maps(&bytes).expect("parse own maps")
}

/// N14 with real mappings: the reviewer's probe shape — a watched
/// memfd mapped in this process, a complete LIVE /proc/self/maps
/// listing on every enumeration read, and a REAL mremap plus a
/// foreign replacement mapping performed DURING the first
/// confirmation. Identity comes from each VMA's own file
/// (resolved through its map_files link, fstat'd by fd because
/// Yama denies stat on the link itself). Only the
/// epoch/audit/image source is injected: stable except for the
/// raced advance; the fence never moves.
struct LiveConfirmRace {
    image: ImageIdentity,
    epoch: CompleteEpochs,
    attach: u64,
    keys: Vec<scopekit_procfs::maps::ObjectKey>,
    identity: crate::discovery::instances::MappedFileIdentity,
    watched_fd: i32,
    replacement_fd: i32,
    old: u64,
    moved: u64,
    raced: bool,
    first_was_foreign: bool,
    confirms: usize,
    /// N17: rendezvous with the racing unhinted allocation. The
    /// confirm hook waits after the move (competitor allocates and
    /// writes its sentinel), waits again (sentinel written), then
    /// replaces the old address and waits a third time (competitor
    /// reads its byte back). Three waits each side, same order.
    barrier: std::sync::Arc<std::sync::Barrier>,
}
impl ScanSource for LiveConfirmRace {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        Ok(())
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        Ok(false)
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        Ok((self.image, false))
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        Ok(self.epoch)
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        Ok(Vec::new())
    }
    fn fence(&self, original: u64) -> bool {
        original == 4
    }
}
impl AbsenceScanSource for LiveConfirmRace {
    fn watched_keys(&self) -> Vec<scopekit_procfs::maps::ObjectKey> {
        self.keys.clone()
    }
    fn watched_identities(&self) -> Vec<crate::discovery::instances::MappedFileIdentity> {
        vec![self.identity]
    }
    fn entries(&mut self) -> Result<Vec<scopekit_procfs::maps::MapEntry>, ImageQueryRefusal> {
        Ok(live_race_maps())
    }
    fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal> {
        Ok(self.attach)
    }
    fn confirm(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal> {
        self.confirms += 1;
        // The VMA's own file, resolved through its map_files link.
        let link = format!("/proc/self/map_files/{start:x}-{end:x}");
        if !self.raced {
            self.raced = true;
            // Move the watched mapping elsewhere, replace its old
            // address with the foreign file, and advance the epoch
            // — all between the enumeration and its stat.
            let target = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(target, libc::MAP_FAILED, "reserve the move target");
            // MREMAP_FIXED over the HELD reservation plus
            // DONTUNMAP: the old address stays owned by this
            // fixture until the MAP_FIXED replacement below, so
            // no racing allocation in this shared test process
            // can land there in between (N17). The observable
            // race is unchanged: afterwards the old address
            // holds the foreign file and the moved address the
            // watched one.
            let moved = unsafe {
                libc::mremap(
                    self.old as *mut libc::c_void,
                    4096,
                    4096,
                    libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED | libc::MREMAP_DONTUNMAP,
                    target,
                )
            };
            assert_ne!(moved, libc::MAP_FAILED, "move the watched mapping");
            assert_eq!(moved, target, "the move must really relocate");
            // N17: let a racing unhinted allocation land in the
            // move/replacement window; it must take another
            // address and its sentinel must survive below.
            self.barrier.wait();
            self.barrier.wait();
            let replaced = unsafe {
                libc::mmap(
                    self.old as *mut libc::c_void,
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_FIXED,
                    self.replacement_fd,
                    0,
                )
            };
            assert_eq!(
                replaced, self.old as *mut libc::c_void,
                "replace the old address"
            );
            self.barrier.wait();
            self.moved = target as u64;
            self.epoch.global = 1;
            let target_name =
                std::fs::read_link(&link).expect("the replaced VMA keeps a map_files link");
            assert!(
                target_name.to_string_lossy().contains("n14-repl"),
                "the kernel must agree the old address is replaced: {target_name:?}"
            );
            let identity = live_race_identity(self.replacement_fd);
            self.first_was_foreign = identity != self.identity;
            return Ok(identity);
        }
        let target_name = std::fs::read_link(&link).map_err(|_| ImageQueryRefusal::Custody)?;
        if target_name.to_string_lossy().contains("n14-watched") {
            Ok(live_race_identity(self.watched_fd))
        } else if target_name.to_string_lossy().contains("n14-repl") {
            Ok(live_race_identity(self.replacement_fd))
        } else {
            Err(ImageQueryRefusal::Custody)
        }
    }
}

#[test]
fn absence_seal_refuses_move_and_replace_during_confirmation_live_maps() {
    // N14, reviewer probe shape with real mappings (see above).
    // Pre-fix this seals the stale epoch while the watched
    // provider stays mapped; post-fix the retry confirms the
    // moved mapping by identity and refuses Present.
    fn memfd(name: &std::ffi::CStr) -> i32 {
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        assert_ne!(fd, -1, "create {name:?}");
        assert_eq!(unsafe { libc::ftruncate(fd, 4096) }, 0);
        fd
    }
    let watched = memfd(c"n14-watched");
    let replacement = memfd(c"n14-repl");
    let old = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            watched,
            0,
        )
    };
    assert_ne!(old, libc::MAP_FAILED, "map the watched file");
    let old_addr = old as u64;
    let watched_key = live_race_maps()
        .into_iter()
        .find(|entry| entry.start <= old_addr && old_addr < entry.end)
        .map(|entry| scopekit_procfs::maps::ObjectKey {
            device: entry.device,
            inode: entry.inode,
        })
        .expect("the watched mapping is listed");
    assert_ne!(watched_key.inode, 0, "the watched key must select");
    // N17 competing-allocation control: a thread racing an
    // ordinary unhinted mmap plus sentinel byte 165 into the
    // move/replacement window (the reviewer's probe shape). The
    // rendezvous is barrier-deterministic, not timing luck.
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let competitor_addr = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let competitor_byte = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
    let competitor = std::thread::spawn({
        let barrier = std::sync::Arc::clone(&barrier);
        let competitor_addr = std::sync::Arc::clone(&competitor_addr);
        let competitor_byte = std::sync::Arc::clone(&competitor_byte);
        move || {
            barrier.wait();
            let raced = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(raced, libc::MAP_FAILED, "competitor maps");
            competitor_addr.store(raced as u64, std::sync::atomic::Ordering::SeqCst);
            unsafe { std::ptr::write_bytes(raced, 165, 1) };
            barrier.wait();
            barrier.wait();
            let back = unsafe { std::ptr::read(raced as *const u8) };
            competitor_byte.store(back, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let mut source = LiveConfirmRace {
        image: ImageIdentity {
            task_cookie: 7,
            exec_id: 0,
        },
        epoch: CompleteEpochs {
            local: 0,
            global: 0,
            fault: 0,
            sticky: 0,
            record_flags: 0,
        },
        attach: 7,
        keys: vec![watched_key],
        identity: live_race_identity(watched),
        watched_fd: watched,
        replacement_fd: replacement,
        old: old_addr,
        moved: 0,
        raced: false,
        first_was_foreign: false,
        confirms: 0,
        barrier,
    };
    let result = prove_absence_with(&mut source, domain(), 3, 4);
    // The watched provider never stopped being mapped (the
    // reviewer's `watched_still_mapped` control), checked before
    // teardown unmaps anything.
    let still_mapped = source.moved != 0
        && std::fs::read_link(format!(
            "/proc/self/map_files/{:x}-{:x}",
            source.moved,
            source.moved + 4096
        ))
        .is_ok_and(|target| target.to_string_lossy().contains("n14-watched"));
    unsafe {
        if source.moved != 0 {
            libc::munmap(source.moved as *mut libc::c_void, 4096);
        }
        libc::munmap(old, 4096);
        libc::close(watched);
        libc::close(replacement);
    }
    competitor.join().expect("the competitor thread finishes");
    let landed = competitor_addr.load(std::sync::atomic::Ordering::SeqCst);
    let survived = competitor_byte.load(std::sync::atomic::Ordering::SeqCst);
    if landed != 0 && landed != old_addr {
        unsafe {
            libc::munmap(landed as *mut libc::c_void, 4096);
        }
    }
    assert!(source.raced, "the race hook never fired");
    assert_ne!(
        landed, old_addr,
        "the racing allocation must not take the fixture's address"
    );
    assert_eq!(
        survived, 165,
        "the racing allocation's sentinel must survive the replacement"
    );
    assert!(
        source.first_was_foreign,
        "the old candidate must drop as foreign during the race"
    );
    assert!(still_mapped, "the watched provider must stay mapped");
    assert!(
        matches!(result, Err(ImageQueryRefusal::Present)),
        "move-and-replace during confirmation sealed: {:?}",
        result
            .as_ref()
            .map(|proof| (proof.epochs().global, proof.total_entries()))
    );
    assert_eq!(source.confirms, 2, "old candidate plus moved mapping");
}

/// A main-bracket query raised: the attempt stops at its closing
/// audit and the whole seal reruns with a fresh enumeration.
#[test]
fn a_raising_main_query_retries_the_absence_seal() {
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    for (case, raised) in [
        (
            "first",
            VecDeque::from([true, false, false, false, false, false]),
        ),
        (
            "second",
            VecDeque::from([false, true, false, false, false, false]),
        ),
    ] {
        let mut source = absence_script();
        source.script.images = VecDeque::from(vec![image; 6]);
        source.script.query_raised = raised;
        assert!(
            prove_absence_with(&mut source, domain(), 3, 4).is_ok(),
            "{case} raised query seals after retry"
        );
        assert_eq!(
            source.script.audits, 5,
            "{case}: the raised attempt is retried"
        );
    }
}

/// N14's verify query raised: the verified epochs predate the raise,
/// so the whole attempt reruns with a fresh enumeration instead of
/// sealing the pre-raise fault value.
#[test]
fn a_raising_verify_query_retries_the_absence_seal() {
    let image = ImageIdentity {
        task_cookie: 7,
        exec_id: 0,
    };
    let mut source = absence_script();
    source.script.images = VecDeque::from(vec![image; 6]);
    source.script.query_raised = VecDeque::from([false, false, true, false, false, false]);
    assert!(prove_absence_with(&mut source, domain(), 3, 4).is_ok());
    assert_eq!(source.script.audits, 6, "the raised attempt is retried");
}
