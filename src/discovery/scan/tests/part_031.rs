/// One mapped file that is read through a held handle where the product reads
/// the mapping, which needs root. Counts how often a scan opens it.
struct PlainFileFixture {
    inner: ElfExportFactsFixture,
    /// The file that the process maps, whatever its path names meanwhile.
    mapped: File,
    /// A second mapping with the same key, of this other file.
    second: Option<File>,
    fs_magic: u64,
    opens: usize,
}

impl PlainFileFixture {
    fn new(inner: ElfExportFactsFixture) -> Self {
        let mut fixture = Self {
            mapped: File::open(&inner.path).unwrap(),
            inner,
            second: None,
            fs_magic: 0xEF53,
            opens: 0,
        };
        // The key in the maps names the file on most filesystems. Where it
        // does not, these tests run on btrfs.
        let named = MappedFile {
            identity: Self::identity(&fixture.mapped.metadata().unwrap()),
            fs_magic: Some(fixture.fs_magic),
        };
        if !named.key_is_identity(p11scope_manifest::identity::maps_file_key(fixture.key())) {
            fixture.fs_magic = scopekit_identity::file::allowlist::BTRFS_SUPER_MAGIC;
        }
        fixture
    }

    /// The key that the kernel shows for a mapping of the mapped file.
    fn key(&self) -> ObjectKey {
        let view = ProcessView::open(ProcessViewId(71), std::process::id()).unwrap();
        crate::discovery::identity::retained_object_key(
            &view,
            &self.mapped,
            &mut CaptureWorkBudget::default(),
        )
        .unwrap()
    }

    fn identity(file: &std::fs::Metadata) -> StatFileId {
        use std::os::unix::fs::MetadataExt as _;
        StatFileId::from_word(file.dev(), file.ino())
    }

    fn behind(&self, start: u64) -> &File {
        match &self.second {
            Some(file) if start != 0x1000 => file,
            _ => &self.mapped,
        }
    }

    /// Lets the process map what the path names now.
    fn remap(&mut self) {
        self.mapped = File::open(&self.inner.path).unwrap();
        let key = self.key();
        self.inner.maps = format!(
            "1000-2000 r-xp 00000000 {:x}:{:x} {} {}\n",
            key.device.major,
            key.device.minor,
            key.inode,
            self.inner.path.display(),
        );
    }

    /// Waits until the mapped file's next change is sure to be seen.
    fn settle(&self) {
        while !pin_of(&self.mapped)
            .unwrap()
            .is_settled(std::time::SystemTime::now())
        {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    /// Scans the file once more; returns how often it was opened, and whether
    /// the scan names it as an examined file or as a provider.
    fn scan(
        &mut self,
        hints: &[PathBuf],
        budget: &mut CaptureWorkBudget,
    ) -> (usize, &'static str) {
        let view = ProcessView::open(ProcessViewId(71), std::process::id()).unwrap();
        let hooks = HookRegistry::builtin();
        let request = ScanRequest {
            pid: view.pid(),
            hints,
            hooks: &hooks,
        };
        let before = self.opens;
        let (outcome, examined, _, _) =
            bracket::scan_view_examined_mode(&request, &view, budget, self, true, None).unwrap();
        let file = self.mapped.metadata().unwrap();
        let named = examined
            .iter()
            .any(|object| object.identity == Self::identity(&file));
        let what = match (named, outcome.modules().is_empty()) {
            (true, true) => "plain",
            (false, false) => "provider",
            (false, true) => "neither",
            (true, false) => "both",
        };
        (self.opens - before, what)
    }
}

impl ScanIo for PlainFileFixture {
    type Memory = File;
    fn open_maps(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<Box<dyn Read>> {
        self.inner.open_maps(view, budget)
    }
    fn open_mem(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::io::Result<File> {
        self.inner.open_mem(view, budget)
    }
    fn final_generation(
        &mut self,
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        self.inner.final_generation(view, budget)
    }
    fn open_mapped_object(
        &mut self,
        _: &ProcessView,
        _: &str,
        _: &mut CaptureWorkBudget,
    ) -> Result<File, MappedOpenError> {
        use std::os::fd::AsRawFd as _;
        self.opens += 1;
        let mapped = format!("/proc/self/fd/{}", self.mapped.as_raw_fd());
        Ok(File::open(mapped).unwrap())
    }
    fn held_identity(&mut self, file: &File) -> Option<MappedFile> {
        Some(MappedFile {
            identity: Self::identity(&file.metadata().unwrap()),
            fs_magic: Some(self.fs_magic),
        })
    }
    fn range_identity(
        &mut self,
        _: &ProcessView,
        start: u64,
        _: u64,
        _: &mut CaptureWorkBudget,
    ) -> Result<std::io::Result<StatFileId>, String> {
        let file = self.behind(start);
        Ok(file.metadata().map(|file| Self::identity(&file)))
    }
    fn mapped_files(
        &mut self,
        _: &ProcessView,
        ranges: &[(u64, u64)],
        _: &mut CaptureWorkBudget,
    ) -> Vec<Option<RangeFile>> {
        use std::os::unix::fs::MetadataExt as _;
        ranges
            .iter()
            .map(|(start, _)| {
                let file = self.behind(*start).metadata().unwrap();
                let pin = scopekit_identity::file::change::pin_from_metadata(&file);
                Some((Self::identity(&file), pin, file.dev()))
            })
            .collect()
    }
}

/// A process that maps no provider costs its maps and one `stat` for each file
/// once the files are known. A hint and a getter object are opened as before.
#[test]
fn a_file_known_to_be_no_provider_is_not_opened_again() {
    let mut fixture = PlainFileFixture::new(ElfExportFactsFixture::new());
    let mut budget = CaptureWorkBudget::default();
    // It could still change unseen: opened every time.
    assert_eq!(fixture.scan(&[], &mut budget), (1, "plain"), "young");
    if !pin_of(&fixture.mapped)
        .unwrap()
        .is_settled(std::time::SystemTime::now())
    {
        assert_eq!(fixture.scan(&[], &mut budget), (1, "plain"), "young still");
    }
    fixture.settle();
    assert_eq!(fixture.scan(&[], &mut budget), (1, "plain"), "settled");
    assert_eq!(fixture.scan(&[], &mut budget), (0, "plain"), "known");

    let hint = [fixture.inner.path.clone()];
    assert_eq!(fixture.scan(&hint, &mut budget).0, 1, "a hinted file");

    use std::os::unix::fs::MetadataExt as _;
    let meta = fixture.mapped.metadata().unwrap();
    budget.set_getter_objects(vec![(meta.dev(), meta.ino())]);
    assert_eq!(fixture.scan(&[], &mut budget).0, 1, "a getter object");
}

/// A known file that becomes a provider is found: written over in place with
/// the same size, or replaced by another file under the same path.
#[test]
fn a_known_file_that_becomes_a_provider_is_found() {
    use std::os::unix::fs::FileExt as _;
    let provider = ElfExportFactsFixture::new_provider();
    let provider = std::fs::read(&provider.path).unwrap();
    for in_place in [true, false] {
        let mut fixture = PlainFileFixture::new(ElfExportFactsFixture::new());
        let mut budget = CaptureWorkBudget::default();
        fixture.settle();
        fixture.scan(&[], &mut budget);
        assert_eq!(fixture.scan(&[], &mut budget), (0, "plain"), "known");

        let size = fixture.mapped.metadata().unwrap().len();
        let mut bytes = provider.clone();
        assert!(bytes.len() as u64 <= size, "the provider fits");
        bytes.resize(usize::try_from(size).unwrap(), 0);
        let path = fixture.inner.path.clone();
        if in_place {
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.write_all_at(&bytes, 0).unwrap();
        } else {
            let other = path.with_extension("new");
            std::fs::write(&other, &bytes).unwrap();
            std::fs::rename(&other, &path).unwrap();
            // A process that still maps the old file maps no provider. Losing
            // its name changed the old file, so it is examined once more.
            assert_eq!(fixture.scan(&[], &mut budget), (1, "plain"), "old file");
            fixture.settle();
            assert_eq!(fixture.scan(&[], &mut budget), (1, "plain"), "settled");
            assert_eq!(fixture.scan(&[], &mut budget), (0, "plain"), "old file, known");
            fixture.remap();
        }
        assert_eq!(
            fixture.scan(&[], &mut budget),
            (1, "provider"),
            "in place: {in_place}"
        );
    }
}

/// Opened by every scan: a provider, a file on overlayfs, where the key of a
/// mapping does not name one file, and a file that could not be examined.
#[test]
fn a_provider_an_overlay_file_and_a_refused_one_are_opened_by_every_scan() {
    let mut provider = PlainFileFixture::new(ElfExportFactsFixture::new_provider());
    let mut overlay = PlainFileFixture::new(ElfExportFactsFixture::new());
    overlay.fs_magic = scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC;
    let broken = ElfExportFactsFixture::new();
    std::fs::write(&broken.path, vec![0x7f; 4096]).unwrap();
    let mut broken = PlainFileFixture::new(broken);
    let mut budget = CaptureWorkBudget::default();
    provider.settle();
    overlay.settle();
    broken.settle();
    for round in 0..3 {
        assert_eq!(provider.scan(&[], &mut budget), (1, "provider"), "{round}");
        assert_eq!(overlay.scan(&[], &mut budget).0, 1, "overlay, {round}");
        assert_eq!(broken.scan(&[], &mut budget), (1, "neither"), "{round}");
    }
}

/// A full cache costs work and gives no wrong answer: a file whose facts were
/// refused or dropped is not known, and facts read again are not marked until
/// a scan proves the file again.
#[test]
fn a_full_cache_forgets_known_files() {
    let pin = pin_of(&File::open("/bin/sh").unwrap()).unwrap();
    let key = |inode| InspectedFileKey {
        device: Device { major: 8, minor: 1 },
        inode,
        pin,
        fd_dev: 7,
    };
    let facts = elf_export_facts(ElfAbi::Lp64, Vec::new());
    let limits = || tight_export_limits(export_cache_bytes(&key(1), &facts) * 2);
    let known = |budget: &mut CaptureWorkBudget| {
        [1, 2, 3].map(|inode| budget.plain_file_facts_for(&key(inode)).is_some())
    };

    let mut first = CaptureWorkBudget::for_inventory(limits());
    let window = first.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = first.checkpoint(window.clone()).unwrap();
    for (inode, kept) in [(1, true), (2, true), (3, false)] {
        assert_eq!(
            first.note_elf_export_facts(key(inode), facts.clone()),
            kept,
            "file {inode}"
        );
        first.note_plain_file(&key(inode), Plain::ByKey);
    }
    assert_eq!(known(&mut first), [true, true, false], "no room for the third");
    first.finish_scan(scan).unwrap();
    first.finish_window(window).unwrap();
    let carried = first.take_retained_file_facts();

    let mut second = CaptureWorkBudget::for_inventory(limits()).with_retained_file_facts(carried);
    let window = second.begin_window(WindowId::new(1), u64::MAX).unwrap();
    let scan = second.checkpoint(window.clone()).unwrap();
    assert!(second.plain_file_facts_for(&key(1)).is_some(), "in use");
    assert!(second.note_elf_export_facts(key(3), facts.clone()));
    assert_eq!(
        known(&mut second),
        [true, false, false],
        "the third took the place of the second and is not proven yet"
    );
    second.finish_scan(scan).unwrap();
    second.finish_window(window).unwrap();
}

/// On btrfs the files of two subvolumes can share the key of their mappings.
/// A known file there answers for the mappings that are its own.
#[test]
fn a_known_btrfs_file_answers_only_for_its_own_mappings() {
    let mut fixture = PlainFileFixture::new(ElfExportFactsFixture::new());
    fixture.fs_magic = scopekit_identity::file::allowlist::BTRFS_SUPER_MAGIC;
    let maps = fixture.inner.maps.clone();
    let line = maps.replace("1000-2000", "2000-3000").replace("r-xp", "r--p");
    fixture.inner.maps = maps + &line;
    fixture.settle();
    let mut budget = CaptureWorkBudget::default();
    fixture.scan(&[], &mut budget);
    assert_eq!(fixture.scan(&[], &mut budget), (0, "plain"), "known");

    let other = fixture.inner.path.with_extension("other");
    std::fs::copy("/bin/sh", &other).unwrap();
    fixture.second = Some(File::open(&other).unwrap());
    assert_eq!(fixture.scan(&[], &mut budget).0, 1, "another file, same key");
}
