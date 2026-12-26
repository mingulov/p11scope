/// `late READY TRIGGER FIRST|- LATE|- MAPPINGS`: loads FIRST and makes
/// MAPPINGS small mappings, then waits for TRIGGER to load LATE, or without
/// one to map more memory.
const LATE_C: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
typedef unsigned long (*getter)(void **);
static void load(const char *path) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL), *t = 0;
    if (!h) { fprintf(stderr, "%s\n", dlerror()); exit(3); }
    getter g = (getter)dlsym(h, "C_GetFunctionList");
    if (!g || g(&t)) exit(4);
}
static void more(int protection) {
    if (mmap(0, 4096, protection, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED) exit(5);
}
static void touch(const char *path) { close(open(path, O_CREAT | O_WRONLY, 0644)); }
int main(int argc, char **argv) {
    char done[4096];
    if (argc != 6) return 2;
    if (strcmp(argv[3], "-")) load(argv[3]);
    for (long i = 0; i < atol(argv[5]); i++) more(i % 2 ? PROT_READ : PROT_READ | PROT_WRITE);
    touch(argv[1]);
    while (access(argv[2], F_OK)) usleep(1000);
    if (strcmp(argv[4], "-")) load(argv[4]); else more(PROT_READ | PROT_EXEC);
    snprintf(done, sizeof done, "%s.done", argv[2]);
    touch(done);
    for (;;) pause();
}
"#;

/// [`OwnCopies`] with further programs whose last copy is loaded by nobody at
/// first (`late`).
struct LateLibrary {
    scene: OwnCopies,
    late: PathBuf,
    extra: Vec<(ChildReaper, PathBuf)>,
}

impl LateLibrary {
    fn new(programs: usize, limit: usize) -> Self {
        let mut scene = OwnCopies::new(programs + 1);
        scene.scan_limit = limit;
        let dir = scene.dir.path().to_path_buf();
        std::fs::write(dir.join("late.c"), LATE_C).unwrap();
        gcc(&dir, "late", &dir.join("late.c"), &["-O1"], &["-ldl"]);
        let late = scene.copies[programs].clone();
        Self {
            scene,
            late,
            extra: Vec::new(),
        }
    }

    fn spawn(&mut self, first: Option<usize>, loads_late: bool, mappings: usize) -> u32 {
        let dir = self.scene.dir.path();
        let n = self.extra.len();
        let (ready, trigger) = (dir.join(format!("r-{n}")), dir.join(format!("t-{n}")));
        let none = PathBuf::from("-");
        let child = std::process::Command::new(dir.join("late"))
            .args([&ready, &trigger])
            .arg(first.map_or(&none, |index| &self.scene.copies[index]))
            .arg(if loads_late { &self.late } else { &none })
            .arg(mappings.to_string())
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        self.extra.push((ChildReaper(child), trigger));
        wait_ready(&ready);
        pid
    }

    fn trigger(&self, n: usize) {
        let trigger = &self.extra[n].1;
        std::fs::write(trigger, "").unwrap();
        wait_ready(&PathBuf::from(format!("{}.done", trigger.display())));
    }

    /// The cgroup holds the first `programs` programs and `extra`.
    fn list(&self, programs: usize, extra: &[u32]) {
        let text: String = (self.scene.children[..programs]
            .iter()
            .map(|child| child.id()))
        .chain(extra.iter().copied())
        .map(|pid| format!("{pid}\n"))
        .collect();
        std::fs::write(self.scene.dir.path().join("cgroup.procs"), text).unwrap();
    }

    /// Passes until the late library has hooks; the pass, counted from 1.
    fn passes_until_late(&mut self, at_most: usize) -> Option<usize> {
        (1..=at_most).find(|_| {
            self.scene.pass();
            self.late_is_hooked()
        })
    }

    fn late_is_hooked(&self) -> bool {
        self.scene.hooked().contains(&(self.scene.copies.len() - 1))
    }

    fn losses(&self) -> Vec<String> {
        let registry = &self.scene.coordinator.registry;
        (registry.gaps().iter().zip(registry.gap_classes()))
            .filter(|(_, class)| **class == crate::discovery::caller_registry::GapClass::Loss)
            .map(|(gap, _)| format!("{:?} {}: {}", gap.pid, gap.subject, gap.reason))
            .collect()
    }

    fn losses_about(&self, words: &str) -> Vec<String> {
        let mut losses = self.losses();
        losses.retain(|row| row.contains(words));
        losses
    }
}

#[test]
fn each_program_is_scanned_again_beside_one_with_a_replaced_library() {
    let mut scene = LateLibrary::new(4, 2);
    let loader = scene.spawn(Some(3), true, 0);
    // A package update: the first program still maps the old file.
    let (library, update) = (
        &scene.scene.copies[0],
        scene.scene.dir.path().join("new.so"),
    );
    std::fs::copy(library, &update).unwrap();
    std::fs::rename(&update, library).unwrap();
    scene.list(3, &[loader]);
    assert_eq!(scene.passes_until_late(6), None);
    scene.trigger(0);
    assert!(
        scene.passes_until_late(8).is_some(),
        "{:#?}",
        scene.losses()
    );
}

#[test]
fn each_program_is_scanned_again_beside_two_equal_ones_without_a_provider() {
    let mut scene = LateLibrary::new(4, 2);
    let loader = scene.spawn(Some(3), true, 0);
    let plain = [scene.spawn(None, false, 0), scene.spawn(None, false, 0)];
    scene.list(3, &[loader, plain[0], plain[1]]);
    assert_eq!(scene.passes_until_late(8), None);
    scene.trigger(0);
    assert!(
        scene.passes_until_late(8).is_some(),
        "{:#?}",
        scene.losses()
    );
}

/// While a cgroup fits the limit no map is remembered. What was looked at then
/// is not known to be unchanged when the cgroup outgrows the limit.
#[test]
fn a_library_loaded_while_the_cgroup_outgrows_the_limit_is_waited_for() {
    let mut scene = LateLibrary::new(5, 2);
    let loader = scene.spawn(Some(4), true, 0);
    scene.list(1, &[loader]);
    scene.scene.pass();
    scene.trigger(0);
    scene.list(4, &[loader]);
    for pass in 2..=12 {
        let rows = scene.scene.pass();
        if scene.late_is_hooked() {
            return;
        }
        assert!(
            rows.iter()
                .all(|row| !row.starts_with("attribution complete")),
            "pass {pass}: {rows:?}"
        );
        assert!(
            !scene
                .losses_about(&format!("Some({loader}) maps attribution"))
                .is_empty(),
            "pass {pass} does not name it: {:#?}",
            scene.losses()
        );
    }
    panic!("not found: {:#?}", scene.losses());
}

#[test]
fn more_memory_alone_does_not_make_a_program_unlooked() {
    let mut scene = LateLibrary::new(4, 2);
    let grower = scene.spawn(Some(3), false, 0);
    scene.list(3, &[grower]);
    scene.scene.pass();
    scene.scene.pass();
    assert_eq!(scene.scene.hooked(), [0, 1, 2, 3]);
    scene.trigger(0);
    scene.scene.pass();
    let mut rows = scene.losses_about("looked at yet");
    rows.extend(scene.losses_about("no deep scan examined"));
    assert!(rows.is_empty(), "{rows:#?}");
}

#[test]
fn the_row_about_a_cut_walk_goes_after_a_whole_walk() {
    let mut scene = OwnCopies::new(3);
    scene.coordinator.cgroup_pass.count_resumable_walk();
    assert!(scene.coordinator.live_walk_incomplete_gap().is_some());
    scene.pass();
    let row = scene.coordinator.live_walk_incomplete_gap();
    assert!(row.is_none(), "{:?}", row.map(|row| row.reason));
}

#[test]
fn cgroup_passes_without_a_provider_add_no_rows() {
    let mut scene = LateLibrary::new(1, 1);
    let plain = scene.spawn(None, false, 0);
    scene.list(1, &[plain]);
    for _ in 0..8 {
        scene.scene.pass();
    }
    let rows = scene.losses_about("transient pass");
    assert!(rows.is_empty(), "{rows:#?}");
}

#[test]
fn a_cgroup_looked_at_completely_has_a_note_and_no_gap() {
    use crate::discovery::caller_registry::{GapClass, NoteKind};
    let mut scene = LateLibrary::new(2, 1);
    scene.list(2, &[]);
    for _ in 0..4 {
        scene.scene.pass();
    }
    let gaps = scene.losses_about("discovery capped");
    assert!(gaps.is_empty(), "{gaps:#?}");
    let classes = scene.scene.coordinator.registry.gap_classes();
    assert!(
        classes.contains(&GapClass::Note(NoteKind::AttributionComplete)),
        "{classes:?}"
    );
}

#[test]
fn the_memory_maps_of_many_programs_do_not_use_up_every_pass() {
    let mut scene = LateLibrary::new(2, 2);
    scene.scene.work_units = 1 << 17;
    let many: Vec<u32> = (0..40).map(|_| scene.spawn(None, false, 300)).collect();
    scene.list(2, &many);
    for _ in 0..24 {
        scene.scene.pass();
        if scene.scene.hooked() == [0, 1] {
            return;
        }
    }
    panic!("{:?}: {:#?}", scene.scene.hooked(), scene.losses());
}

#[test]
fn a_program_too_large_for_a_pass_is_named_and_does_not_stop_the_others() {
    let mut scene = LateLibrary::new(5, 2);
    scene.scene.work_units = 1 << 16;
    let large = scene.spawn(None, false, 12_000);
    scene.list(4, &[large]);
    let mut hooked = Vec::new();
    for _ in 0..12 {
        scene.scene.pass();
        hooked.push(scene.scene.hooked().len());
    }
    assert_eq!(hooked[11], 4, "{hooked:?} {:#?}", scene.losses());
    let named = scene.losses_about(&format!("Some({large}) process too large for one pass"));
    assert_eq!(named.len(), 1, "{:#?}", scene.losses());
    // One that joins later gets its hooks too.
    scene.list(5, &[large]);
    for _ in 0..12 {
        scene.scene.pass();
    }
    assert_eq!(
        scene.scene.hooked(),
        [0, 1, 2, 3, 4],
        "{:#?}",
        scene.losses()
    );
}

/// The selection queue: a program that was scanned and waits for its next scan
/// does not go before one that no pass has scanned.
#[test]
fn a_program_scanned_before_is_never_overdue() {
    let mut scene = OwnCopies::new(6);
    scene.list(0..3);
    let mut scanned = BTreeSet::new();
    for pass in 1..=14 {
        let tiers = scene.coordinator.tiers_for_selection();
        let wrong: Vec<_> = tiers
            .overdue
            .keys()
            .filter(|pid| scanned.contains(*pid))
            .collect();
        assert!(wrong.is_empty(), "pass {pass}: {wrong:?}");
        scene.pass();
        scanned.extend(
            scene
                .hooked()
                .iter()
                .map(|index| scene.children[*index].id()),
        );
    }
    assert_eq!(scanned.len(), 3);
}

/// `--system`: processes that can never be read fill the scan limit.
#[test]
fn processes_that_cannot_be_read_do_not_displace_those_that_can() {
    use crate::discovery::engine::{ScanPreference, select_scan_candidates};
    use crate::discovery::scan_pass::{MemberOutcome, ResumeCursor};
    use scopekit_procfs::maps::{Device, MapEntry};
    let provider = |pid: u32| {
        let entry = MapEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode: u64::from(pid),
            raw_path: Some(format!("/opt/p11-{pid}.so").into_bytes()),
        };
        (pid, vec![entry])
    };
    let mut cursor = ResumeCursor::default();
    let mut sweep: Vec<_> = (1..=2).map(provider).collect();
    sweep.extend((10..=14).map(|pid| (pid, Vec::new())));
    let mut passes = Vec::new();
    for _ in 0..12 {
        let tiers = cursor.tiers_for_selection(|_| Some(1));
        let selected = select_scan_candidates(&sweep, 3, ScanPreference::Tiers(&tiers));
        let outcomes: Vec<_> = (sweep.iter())
            .map(|(pid, _)| match (selected.contains(pid), *pid < 10) {
                (true, true) => ((*pid, Some(1)), MemberOutcome::Decoded, 1),
                (true, false) => ((*pid, None), MemberOutcome::Unreadable, 0),
                (false, _) => ((*pid, None), MemberOutcome::Unattempted, 0),
            })
            .collect();
        cursor.note_member_outcomes(&outcomes);
        passes.push(selected);
    }
    assert!(
        passes[6..]
            .iter()
            .all(|pass| pass.contains(&1) && pass.contains(&2)),
        "{passes:?}"
    );
}
