//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Recorded parity corpus: the same inputs the beside-build
//! differentials ran through the in-tree `p11scope-manifest` code,
//! now asserting this crate against tables of the old outcomes. The
//! tables were printed from this crate after the beside-build
//! differential proved old == crate on every one of these inputs
//! (green at the switchover base), so each row equals the old
//! outcome; Ok rows additionally prove the opened inode against
//! kernel metadata, and read rows prove bytes and digests against
//! ground truth, so no row trusts the crate alone.
//!
//! Set `SCOPEKIT_HELDFILE_RECORD=1` (with `-- --nocapture`) to print
//! fresh rows for pasting after an intentional behavior change, and
//! review the diff: every changed row is a behavior change.

use scopekit_heldfile as held;
use std::cell::Cell;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

fn lane_tempdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "scopekit-heldfile-differential-{}-{name}",
        std::process::id()
    ));
    // Fresh start: a stale same-name dir (pid reuse, previous
    // run) must never poison fixtures or block on a stale FIFO.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Deterministic filler so the suite needs no RNG dependency.
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % 251) as u8
        })
        .collect()
}

fn write_fixture(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// The open corpus: every shape the existing unit tests plus the call
/// sites exercise — missing, directory, regular, symlinks (file, dir,
/// dangling), FIFO, device node, proc files, and real objects. Named so
/// each entry zips with its [`OPEN_RECORDS`] row in order.
fn open_corpus(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut paths = vec![
        (
            "missing",
            PathBuf::from("/private/definitely-missing-scopekit-heldfile.so"),
        ),
        ("tempdir", std::env::temp_dir()),
        ("bin-sh", PathBuf::from("/bin/sh")),
        ("dev-null", PathBuf::from("/dev/null")),
        ("proc-version", PathBuf::from("/proc/version")),
    ];
    let target = write_fixture(dir, "target.txt", b"target bytes");
    let link = dir.join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    paths.push(("link", link));
    let dir_link = dir.join("dir-link");
    std::os::unix::fs::symlink(dir, &dir_link).unwrap();
    paths.push(("dir-link", dir_link));
    let dangling = dir.join("dangling");
    std::os::unix::fs::symlink(dir.join("nowhere"), &dangling).unwrap();
    paths.push(("dangling", dangling));
    let fifo = dir.join("pipe");
    assert_eq!(
        unsafe {
            libc::mkfifo(
                std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())
                    .unwrap()
                    .as_ptr(),
                0o644,
            )
        },
        0
    );
    paths.push(("fifo", fifo));
    paths.push(("empty", write_fixture(dir, "empty.txt", b"")));
    paths.push(("small", write_fixture(dir, "small.bin", &pattern(999, 7))));
    // Unreadable regular file: EACCES for unprivileged runners, Ok for
    // root. The record below is the unprivileged outcome; root asserts
    // the absolute Ok instead (see `check_open_outcome`).
    let locked = write_fixture(dir, "locked.bin", b"locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    paths.push(("locked", locked));
    // Non-UTF-8 name, present and absent.
    let weird = dir.join(std::ffi::OsStr::from_bytes(b"weird-\xff.bin"));
    std::fs::write(&weird, b"weird").unwrap();
    paths.push(("weird", weird));
    paths.push((
        "absent-weird",
        dir.join(std::ffi::OsStr::from_bytes(b"absent-\xff.bin")),
    ));
    paths
}

/// One recorded open outcome: the corpus name, whether the open
/// succeeds, and on refusal the exact reason and errno. `reason` is
/// empty on Ok rows.
struct OpenRecord {
    name: &'static str,
    ok: bool,
    reason: &'static str,
    errno: Option<i32>,
}

/// Recorded in-tree outcomes for [`open_corpus`] in order. The object
/// entry appends [`HUGE_RECORD`].
const OPEN_RECORDS: &[OpenRecord] = &[
    OpenRecord {
        name: "missing",
        ok: false,
        reason: "open failed: No such file or directory (os error 2)",
        errno: Some(libc::ENOENT),
    },
    OpenRecord {
        name: "tempdir",
        ok: false,
        reason: "not a regular file",
        errno: None,
    },
    OpenRecord {
        name: "bin-sh",
        ok: true,
        reason: "",
        errno: None,
    },
    OpenRecord {
        name: "dev-null",
        ok: false,
        reason: "not a regular file",
        errno: None,
    },
    OpenRecord {
        name: "proc-version",
        ok: true,
        reason: "",
        errno: None,
    },
    OpenRecord {
        name: "link",
        ok: true,
        reason: "",
        errno: None,
    },
    OpenRecord {
        name: "dir-link",
        ok: false,
        reason: "not a regular file",
        errno: None,
    },
    OpenRecord {
        name: "dangling",
        ok: false,
        reason: "open failed: No such file or directory (os error 2)",
        errno: Some(libc::ENOENT),
    },
    OpenRecord {
        name: "fifo",
        ok: false,
        reason: "not a regular file",
        errno: None,
    },
    OpenRecord {
        name: "empty",
        ok: true,
        reason: "",
        errno: None,
    },
    OpenRecord {
        name: "small",
        ok: true,
        reason: "",
        errno: None,
    },
    OpenRecord {
        name: "locked",
        ok: false,
        reason: "opening pinned regular file failed: Permission denied (os error 13)",
        errno: Some(libc::EACCES),
    },
    OpenRecord {
        name: "weird",
        ok: true,
        reason: "",
        errno: None,
    },
    OpenRecord {
        name: "absent-weird",
        ok: false,
        reason: "open failed: No such file or directory (os error 2)",
        errno: Some(libc::ENOENT),
    },
];

/// The object-only sparse 2 GiB open: opening stats only.
const HUGE_RECORD: OpenRecord = OpenRecord {
    name: "huge",
    ok: true,
    reason: "",
    errno: None,
};

fn recording() -> bool {
    std::env::var("SCOPEKIT_HELDFILE_RECORD").is_ok()
}

/// Asserts one open outcome against its record. Ok rows additionally
/// prove the opened inode against kernel metadata (following the same
/// single symlink the open follows), so the row trusts no oracle.
/// `check_display` keeps the historical Display pin on the regular
/// entry. Under root the `locked` row asserts the absolute Ok instead
/// of the recorded unprivileged refusal.
fn check_open_outcome(
    record: &OpenRecord,
    path: &Path,
    outcome: Result<std::fs::File, held::HeldError>,
    check_display: bool,
) {
    use std::os::unix::fs::MetadataExt as _;

    if recording() {
        match &outcome {
            Ok(_) => println!(
                "    OpenRecord {{ name: {:?}, ok: true, reason: \"\", errno: None }},",
                record.name
            ),
            Err(error) => println!(
                "    OpenRecord {{ name: {:?}, ok: false, reason: {:?}, errno: {:?} }},",
                record.name,
                error.reason(),
                error.errno()
            ),
        }
        return;
    }
    if record.name == "locked" && unsafe { libc::geteuid() } == 0 {
        let file = outcome
            .unwrap_or_else(|error| panic!("root opens its own 0o000 file: {}", error.reason()));
        let (opened, truth) = (file.metadata().unwrap(), std::fs::metadata(path).unwrap());
        assert_eq!((opened.dev(), opened.ino()), (truth.dev(), truth.ino()));
        return;
    }
    match outcome {
        Ok(file) => {
            assert!(record.ok, "{}: expected refusal, opened", record.name);
            let (opened, truth) = (file.metadata().unwrap(), std::fs::metadata(path).unwrap());
            assert_eq!(
                (opened.dev(), opened.ino()),
                (truth.dev(), truth.ino()),
                "{}: opened inode",
                record.name
            );
        }
        Err(error) => {
            assert!(
                !record.ok,
                "{}: expected open: {}",
                record.name,
                error.reason()
            );
            assert_eq!(error.reason(), record.reason, "{}: reason", record.name);
            assert_eq!(error.errno(), record.errno, "{}: errno", record.name);
            if check_display {
                assert_eq!(
                    format!("{error}"),
                    record.reason,
                    "{}: Display",
                    record.name
                );
            }
        }
    }
}

#[test]
fn corpus_open_regular_matches_recorded_outcomes() {
    let dir = lane_tempdir("open-regular");
    let corpus = open_corpus(&dir);
    assert_eq!(
        corpus.len(),
        OPEN_RECORDS.len(),
        "corpus and table stay zipped"
    );
    for ((name, path), record) in corpus.iter().zip(OPEN_RECORDS.iter()) {
        assert_eq!(*name, record.name, "corpus and table stay zipped");
        check_open_outcome(record, path, held::open_regular(path), true);
    }
}

#[test]
fn corpus_open_object_matches_recorded_outcomes() {
    let dir = lane_tempdir("open-object");
    // The sparse 2 GiB v0.8.0 case: opening stats only.
    let huge = dir.join("huge.bin");
    std::fs::File::create(&huge)
        .unwrap()
        .set_len(2 * 1024 * 1024 * 1024)
        .unwrap();
    let mut corpus = open_corpus(&dir);
    corpus.push(("huge", huge));
    assert_eq!(
        corpus.len(),
        OPEN_RECORDS.len() + 1,
        "corpus and table stay zipped"
    );
    for ((name, path), record) in corpus
        .iter()
        .zip(OPEN_RECORDS.iter().chain(std::iter::once(&HUGE_RECORD)))
    {
        assert_eq!(*name, record.name, "corpus and table stay zipped");
        check_open_outcome(record, path, held::open_object(path), false);
    }
}

#[test]
fn corpus_open_agrees_on_generated_names() {
    use std::os::unix::fs::MetadataExt as _;

    // Generated presence/absence matrix over awkward names. Present
    // entries open onto their inode; absent entries refuse with the
    // recorded missing-path outcome, the same row the `missing`
    // corpus entry pins.
    let dir = lane_tempdir("open-generated");
    for index in 0..64u64 {
        let name = format!("gen-{index:02}-{}.bin", "x".repeat((index % 17) as usize));
        let path = dir.join(&name);
        if index % 3 == 0 {
            std::fs::write(&path, pattern((index % 205) as usize, index)).unwrap();
        }
        match held::open_regular(&path) {
            Ok(file) => {
                assert_eq!(index % 3, 0, "generated name {name} unexpectedly opens");
                let (opened, truth) = (file.metadata().unwrap(), std::fs::metadata(&path).unwrap());
                assert_eq!((opened.dev(), opened.ino()), (truth.dev(), truth.ino()));
            }
            Err(error) => {
                assert_ne!(index % 3, 0, "generated name {name} unexpectedly refuses");
                assert_eq!(
                    error.reason(),
                    "open failed: No such file or directory (os error 2)",
                    "generated name {name}"
                );
                assert_eq!(error.errno(), Some(libc::ENOENT), "generated name {name}");
            }
        }
    }
}

/// Recorded hex renderings: (input name, exact lowercase hex).
const HEX_RECORDS: &[(&str, &str)] = &[
    ("empty", ""),
    ("zero", "00"),
    ("ab01f0", "ab01f0"),
    (
        "all-bytes",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    ),
    ("pattern-1", "70"),
    ("pattern-2", "70b3"),
    ("pattern-3", "cba84d"),
    (
        "pattern-31",
        "cba84d9f550585311e80b95220e24b9b4006239dc44b7c9d4908a47c5a2af0",
    ),
    (
        "pattern-32",
        "2b9b2c37f5cd4d5bcc5ad7ce7659e6b4b935f937202ef34131d84003a2c3813b",
    ),
    (
        "pattern-33",
        "2b9b2c37f5cd4d5bcc5ad7ce7659e6b4b935f937202ef34131d84003a2c3813b7d",
    ),
    (
        "pattern-64",
        "8654a5d744653a848b0b7076a5dff22c36d8ea9996bf75f9a6b8dc7b84e1cc190891dd25e84d5dabf90ab0112142809861577c4c0c5036101666a21d339fdad6",
    ),
    (
        "pattern-255",
        "8654a5d744653a848b0b7076a5dff22c36d8ea9996bf75f9a6b8dc7b84e1cc190891dd25e84d5dabf90ab0112142809861577c4c0c5036101666a21d339fdad6a86fb047d345ce21baeddab723b7bdae337903a38fed9771a6c47476203dadb446f0a196bdb5b4c5948b302391dc2d0c3ab0cdc3e18327b0d671ecde271d5deb42a8ab441419b256073176dc54aa8a7681d7787c331c94264479169fc3df15659b1fbe3c04173540adaac2da9fcef2f4334587b6c9b1ccb6ebe232440413c15ac6d76d10a587757c37df5e87e8d5e7231e93f08599f7412058a6944482af4843944e5de79d8fb11c46b4f3d2c01c7f14533f94e9d6b4abd416b4835e7f1cb8",
    ),
    (
        "pattern-4096",
        "0fafb68429b776ec2191693f1b49e6a34c78ba401dd6be383d34a20803cac0defa0d83f597eecdac1ac9243b58e1476ec0ae9d798e42855a371422f709ada23f73ae281e518d32e0a9b1daabcfafb935926f2731c371c1f5bde5ed2bb08c356930fa9dbaea39a781964067b1027e1f37d2071f8a3be6cfcd22783a0f723477c53ae8460b88c24db7b7f6f9e0020e39389c74bfadd5cc43508c23c983986e56d5de0d6389b5537c55e6789c0d0767d6c22b0352389a0633cc0fac83b921ad31e2116f1a42526395f603381b58f43b98cfdca8239a797a564787986f2ce7c763eaa32ecb258a9e6a9297721764520288a207d92791eadd564baa5a5357e13810add7eb3cd5f8e299b92cbe33ae8e2bceaed6946c76ede75ee57b8cee7e7674d334d702b1e3d3b37d1cb7936da2543717f4cb2db17bd1822b8ccea340a5d94108b7a64b4237422a8e69ea6ca24015420eca100a09c8f529061d214a94ba796ba13b20a2192b8f844c47b96e788ad2d13f7b8fc852352db63aad8a1b6d1ef683bab8b129136448c6e50c8a20ca150e2e7d36f00474dbf171394233e9910fd74aa23b86803f71d959aac5a84128ce2fbe3b078f3c36b1abfa5bdfc1b4c0ed0bb66f99c644cc28c6b76dd18419739674160fec6de1141f1f93cb7e5302700061df0a1c5d8821c5eb5265655f25c270123edd32a01e61ae2b9426f898117d2a3487661e810f97a8a6bf382fcde8b3b971d5a8451c3c954f60421fd713bceb039e4ad61fe785d9dab958a388bc66bc6fa1a163839a4c17de5489ca7cb9aed9287936d3b07a3df14296562037e86aab7aa200d5ee5cce34bf390f35b0d08de560cf60abafc90ac41b15966f2aeb5848f01e981e2871dea99d1f3a661ba9a2834f5eb153006e4e256231af34a066da4f870f887e494d4ccfb022b243877ef0ee967a8074b6342a1a21f95d11107fe3358b82d7c61277cb5e93d7f72f493a468d726b80236179c39081e4e80bac7ed416093cd4150aeb36236dec13648a3b78bc898e12a8385a9ae25a04af8b0bf84cbfefb962b508c442f991a25b0c202334eeb234a0b5774306a7683651d58988d1f2e66f05652b8249b6ac51381c7ff266c1b23af06634e341e55bd4ab252f272c712bc1e53d31cc38d9da0dd5a62d26c6669127880faef1b4d17d433d691844c0968789e126de8fd2107853a89fa441efa6b0878181123ef496df65b6772e12c26b7fb4301b6326c3c3808771455b14271838cec3d42d24c8ef079d9daa05c7ca20c008c8d1e6f4078fe8ac28c54694aba4a993a8ec48337b5587f7790ebb09455229c98a6a7a21a834d92ade459fe01bdb2e6023b51ea56cc75da2468417e14cc97c31572fb109b931186922985746f99a304ec79989c06633676fb4b4080d9be61e3e555926c9eef01b4cbf3000aeecefee5725e2661db925acb659b7603cdb775b98a0d37fc1860a39d4c4aec058de702ad969cb22d10ccb2a959abd3081a8177946384ef18c20b27c33df1bee22b716f0ece3b959314b01e8de5fc17113aaf632d840c14975e9e2ce94b103055252392050d9dc7c4145b871523a2d7c7f897fce6011f2bba94339b24686ae6bc46cf2603a842810d6f62a6a471b90a2cb4bab0c4ee477ab3a8c80808b505e41ad6236f9498c7f849154c1db4b8f03dab2dc0aa0b1ef1932074cf0cc0b5b592a7fa385cef95c7f720f325eb21dcd62bf20d279e338915dde88f00e433eb3193e74cf2bb3091de999515e0976934247f00877f7df435ae3deabcb7e8a0a4f81afdc6116baa373221a58e7866cd81e5e4be3d4163f4ea2a6656a3e1ba173c28e97a5778cc8773547d7d7cc583a62cf9b35f83da3c92e615f553f561536d67ad304f6da80edd0776153e02c82f18763d55955a697c570af20631937cdef7c1433b5ebf5add9c672efdeb31bc3de6f0872024450583ace5e7c775c62571ba694e89072a486f0b432f32d5c3ee1df9a8c81480590d4be4ee28bac911dcbdb8ab764031c1ac7f15c24d0ea7d492f7df8e198199aa5d4e03ab010735af785c6a5886fbadd18540d0f9cbc98c9c8d59aefcb2bdc08f36d2c6aa644047f27e7bcd5a2eed6da2ba2c83ae81a7998548aa0a6b784190a076629b4baad502618e3d2dbb8a23290f8d4330cc06fd69a38030b72c0ea074a5c461ad268871d24d64ae6934cdc50e11bf567c5cf0a476737d12b3fa7dccc8c1e8a0df9d219af2bebbcd5bf33a69af7e1b085e345c6d883e315d1989866d0f314a07d5414ef3aaa90382ad2402ecbc4995ed685366f7f3f607a6b56cda9290c2709762899f0b0124c4944647a2556aad07d98e647445f9b7ab6bedac750ee20286af07bd3f07eba66e2779d758801e4984f2e0773b8d146f5f4bfc48e9ab66bd2c00bdbf248a9e1de46c1da60a13af38c07a0e84910e33593463a7cdc584aef85a55a6ca014cfa2f9000049654691839ca1175b101d982cf482178ec2ba82ecee3f991ec5c9bbf9f45ee248ecb33ed54e8df5e6021e15dd2db0f9f0dfd04676c50b09209f49e20056bfc23e538a722585b776204aa08194bc75aaeadc8b09064a40ce77dc3d453b7c7ee88ab5b23676b733b5ede0b7cc186ec1d78216621d8246f0fa3e4263142e3b90afe5e69a763dc1a4009921dc67b7d173ce2971c11eeeb76be5f81b4dea6bdd00ce152591e47838bf8fb05cb6220319e6e937ab8eba37276bee6a60470ef99536cd17091fea366de303a10b2a17dcf3a599da1c797818e41059dde18962511cf08d31a7bb85f0f4c9a12742a92ccd535df98a3eaf63786f65d10c0beb0cb4251976be49fa5b3ac9c58c58a8ac71110d1f8684faca35412293238501bec8361f073b1e1001958c122668701ff950bdf343c94412432f9c0aae679087223894b00dac0be31d74644af29dbcecec772a30a24722782a0ffaca7c278eb717d577c66174eea96e13cc896e5533491045a268ad04ef8468cd982fc2bc7868da84f60c42a661e13031775836c6288d81a5e1392136f1461bb5d83bf685ee0ca14031595e4a228692634d2a45f3df582ac6ae8bb35f982a1ef742784273e055a5862f4688d33b004c8d7112ef3de0dddca8ed05004a517c7e1ba5298769b10eeee9c3ef82115c036a88527c33818e8027dcf56cc147dc4577f2e088a4171b52f500f24d14812562f925ba105e7b96eb6993a53a8bb4cf22240c09bc6ba30ce51e025ded8e0598b1b228bd0ea77ce63d820612212ade0a6e82f29ebd8ebf6f1f25a104bfd9c7183cd92cad04b43470bba8e185427c47c636e68b57507ff62398b64ed62cd42e4b48c0cf81c2a60fa5f752a40ebc57315343b5681db4d9a01065c4dba1bc31618aa0361152c595badb2a3a520c515f759fb0c51f98ccc7b49304426b2a804be8821cb3f9e10d05b88cf9cd33d4d1f362828af42a3c6f16899677a54b17e12b5c6c37e39810b2e58880178e8f9d695416813548c1043477bbc884f5b696144af79aebce2bca155f0ca36a14cead173d863f0dbe976d844a7b5f40f2af3d447730a34ca49b4f1d8b71de1fc9be5b9594784dae78533df92838bff3d51132aa12e7a113276c9c0511794299f338304d01d54b3235a7a460d9db9841197c36a5c2cd8c064bdd75e4ae0144814376b56ccbc3d846e15a25ee09f423ad5194025bd392cee36c85b535d1cd80ac098cc3608c3b89d474d90146601776f6b6d9d992ef401b7be9971c6a6671274b644390d6a8b6e607d643847a84076c1444a906371322efde1d5852782adf2439b6d8172be31990b2541c9f95a5487d64f660922b096ef02957dc582321038b9b5a80a9c7caf25054738b805aaa7fec651a3fd72a732544a850272fa355911a8dd1722604e39960eebc4a307873de4620df9f8d5724a1d2a550325d7642c29e5b7337cb8c64a1c73085b93d2b90984d6bd2cfb01a8cd5a60c196c56b457c2587f49a1d74b3d0cb6f22f7b724d9b23baf967c063af671196644ce8f2cbb45185573e2836cb3c872e0297993505ea94bca27645b0eae5cb627421257fc84871b155eec70f2fad4d2e2db3aade67f9114c1acf4757f93a0ff83a84243b71c0cc2c018d75d9583a848e39bb9219b505e6473b7e47c7794118c437dbfa91b4062b724944a05e799112dd45334467d029f8c8348a51c2963f87cc31d7f1858c873f3fc6e1c96c96020c2c4a30b1b56d9fe88f07c761cd328e61a57fbb0b7f195caa1b967fc0e71bd0a779627319d98261c70ed31c635189632f138667e538b037eaba080ee63943da0e0a0d317a2cb801eed730707a4e18d91555215787859d951dca4976ca4b68d7eaac5ecfa25c0c78c5db88835f4971adb1dcd2be5787f9b983cbec647039d5b77af895c3d97c08de12147e368c6943573fbf5fa5a5a872b14d5c8faeb9618368931b779da05e5cb693d39cddabf12c8fe52fbaa725d7f69c43726b8cd22c2f77d44b861466bf57db7b9e6fded6ea24ac2bdc1d5b2c4d4d3567798c2727cb342ec9584b17b4c99d49f7538b9ca0a33e3e73ea240c7942080ec66610dcd038dfb73a31c06cc16c03e81a91419e2624a70ce0550ff8be2c14daaa66511867d5a5fab9283cc0c19f1a810df87e881c7af4aca89f99a69e8f2bda42c914084fda55c20934bb3a8022da0e7bc3428d2a92f6752e72fa1cef9c3859cc499e49edc8b5c6b2cb113944f6b47c17eb0de6d0d3ab63cec222562585640398b937deb037a62f7deca9bb6f939a576eb27ce3b3a2eae7debd04ce23911337aa3f418a79709004ec859943c362ac4245a9be03e38be074a004815dbd96ba757c3ca751e212e76acb95767c4146625645c3962e2571bda403c0e52667294c8a040798e1869c3d4053d617afe5679f1c50e3dc88bc5e3f92d2a06581d0686a7e1e8ef2164ec8c3415e95be7cdd99487a01625093c6a17719a84cb63f1baa589e3b6cc7230301ef474bf7cecc99a29ecad25e39a78c6b88ee0097cd907e6ad443bf494b9a46ded7947a586e4d34a97c87f796da941069f94d03e247809d414f7e5827310708ce458a348865bab16a1b660564c8c487b9c5d5b1e82c54eabc46f693d3d5a4049c932c8626f3f647485a547b2307be2ca2ecdd8449a12c8b215a4ef367f7b784045ed59eae3925f5b2a1a13ef3325e2ef18e290d0ba074aab2cdf71dac1cb8b87c78a77c60082a7032401cbc78c36b5479371185e88eefa291619e2dd66b426226e5c879426c0e2879a6d0e892dbbaaa58eced61519f791fe62c8d467e21065cf076207ae7bb4cb2f3c18de49bb633f3ce98e8d2b4d51d5e1c5cba373ac80368080bb1d79390e0bf378945aa848f65a296d75f7fd95eeead9bdfb802d908521f22bfe6f77b2808f6737d16efacb38a0f0ce8c9b1c299f792224b1e7b7d704031c687f69c866ca1aa5bafc5d55de75fda49eccf81c94eb6f886d10dcdb037be68a16380bb9b489667e2502432407463cc23e8b6190849643170ced8ac921a20d497615588cff97f9db6688dac02ddedf4e41aa3557fdfcca2ea4d43a2313cb0afbc9eca4312c6344ac6cf6795ca1e54be3bcde38421ea04524c7ac66484424149f8447da471da2b88dbce014e569e9770c7bb2f32ba0bb5586fea3770f840d4be358a932165c255834e855948be7b524b8e1d9e67f51db8660d6057ace7ee802767d816222f4acee08af3f1b7adac580df4d25a62a18e4e50b6cf53b09e639a55ad1e637c71560cb8f4322075bcb22e1f35cfe7c3884537f0c3c34f059c2a862f",
    ),
];

#[test]
fn corpus_hex_matches_recorded_outcomes() {
    let mut inputs: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("zero", vec![0x00]),
        ("ab01f0", vec![0xab, 0x01, 0xf0]),
        ("all-bytes", (0..=255u32).map(|b| b as u8).collect()),
    ];
    for (index, len) in [1usize, 2, 3, 31, 32, 33, 64, 255, 4096].iter().enumerate() {
        inputs.push((HEX_RECORDS[4 + index].0, pattern(*len, 1000 + index as u64)));
    }
    assert_eq!(inputs.len(), HEX_RECORDS.len(), "inputs stay zipped");
    for ((name, input), record) in inputs.iter().zip(HEX_RECORDS.iter()) {
        assert_eq!(*name, record.0, "inputs stay zipped");
        let rendered = held::hex(input);
        if recording() {
            println!("    ({name:?}, {rendered:?}),");
            continue;
        }
        assert_eq!(rendered, record.1, "hex for {name}");
    }
}

#[test]
fn corpus_unbounded_budget_reports_absolute_values() {
    use scopekit_heldfile::ProbeBudget as Budget;

    // The same fixed operation script the differential ran over both
    // implementations; every return is absolute now.
    let mut budget = held::UnboundedProbeBudget;
    for (operation_bytes, wanted) in [(0u64, 0usize), (0, 4096), (7, 9), (u64::MAX, usize::MAX)] {
        assert!(!budget.probe_expired());
        assert_eq!(
            budget.probe_allowed_io(operation_bytes, wanted),
            wanted,
            "allowance for ({operation_bytes}, {wanted})"
        );
        assert!(budget.probe_spend());
        budget.probe_record_io(wanted);
    }
    assert!(!budget.probe_expired());
    assert!(budget.probe_spend());
}

/// The read-layer expectation for one (script, file length) scenario,
/// derived from the typed script kind — never from matching error text.
/// Both read cores run the same deterministic script over the same fd,
/// so both must hit the same expectation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReadExpectation {
    /// The script reads the whole file: both cores return it whole.
    WholeFile,
    /// A zero read ends the read at `prefix` covered bytes (clamped
    /// to the file length): both cores return that prefix, never a
    /// short-read refusal — a zero read is end-of-file by contract.
    EofPrefix { prefix: u64 },
    /// The script fails the read with exactly this kind and reason on
    /// both sides.
    ReadError {
        kind: held::ReadKind,
        reason: String,
    },
}

impl ReadExpectation {
    /// Bytes the read succeeds with, when it succeeds.
    fn prefix_len(&self, len: u64) -> Option<u64> {
        match self {
            ReadExpectation::WholeFile => Some(len),
            ReadExpectation::EofPrefix { prefix } => Some((*prefix).min(len)),
            ReadExpectation::ReadError { .. } => None,
        }
    }
}

fn read_expectation(kind: ScriptKind, len: u64) -> ReadExpectation {
    // The reader is consulted even on an empty file (the loop runs
    // to its first zero read), so failing scripts fail there too.
    match kind {
        ScriptKind::Passthrough | ScriptKind::OneByte => ReadExpectation::WholeFile,
        ScriptKind::ZeroAlways => ReadExpectation::EofPrefix { prefix: 0 },
        ScriptKind::ZeroAfter(limit) => ReadExpectation::EofPrefix {
            prefix: limit.min(len),
        },
        ScriptKind::ErrorOther => ReadExpectation::ReadError {
            kind: held::ReadKind::Read,
            reason: "read failed: scripted ceiling".into(),
        },
        ScriptKind::ErrorEintr => ReadExpectation::ReadError {
            kind: held::ReadKind::Read,
            reason: format!(
                "read failed: {}",
                std::io::Error::from_raw_os_error(libc::EINTR)
            ),
        },
        ScriptKind::HalfThenZero => ReadExpectation::EofPrefix { prefix: len / 2 },
    }
}

/// One recorded reader call: offset, offered length, and the outcome.
/// Both cores must produce identical traces: same bounds, same sequence.
type ReadTrace = Vec<(u64, usize, Result<usize, String>)>;

fn traced(
    trace: &std::cell::RefCell<ReadTrace>,
    kind: ScriptKind,
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
    covered: &Cell<u64>,
) -> std::io::Result<usize> {
    let ret = run_script(kind, file, bytes, offset, covered);
    trace.borrow_mut().push((
        offset,
        bytes.len(),
        ret.as_ref()
            .map(|read| *read)
            .map_err(|error| error.to_string()),
    ));
    ret
}

/// Bytes one side's trace moved: full coverage proves that side's read
/// converged, independent of what its caller did next (parse or return).
fn trace_coverage(trace: &ReadTrace) -> usize {
    trace
        .iter()
        .map(|(_, _, ret)| ret.as_ref().map(|read| *read).unwrap_or(0))
        .sum()
}

/// Scripted readers shared by both sides: read-layer behaviors the
/// existing unit tests pin, plus hostile shapes.
fn scripted_readers() -> Vec<(&'static str, ScriptKind)> {
    vec![
        ("passthrough", ScriptKind::Passthrough),
        ("zero-always", ScriptKind::ZeroAlways),
        ("one-byte", ScriptKind::OneByte),
        ("zero-after-100", ScriptKind::ZeroAfter(100)),
        ("error-other", ScriptKind::ErrorOther),
        ("error-eintr", ScriptKind::ErrorEintr),
        ("half-then-zero", ScriptKind::HalfThenZero),
    ]
}

#[derive(Clone, Copy)]
enum ScriptKind {
    Passthrough,
    ZeroAlways,
    OneByte,
    ZeroAfter(u64),
    ErrorOther,
    ErrorEintr,
    HalfThenZero,
}

fn run_script(
    kind: ScriptKind,
    file: &std::fs::File,
    bytes: &mut [u8],
    offset: u64,
    covered: &Cell<u64>,
) -> std::io::Result<usize> {
    match kind {
        ScriptKind::Passthrough => file.read_at(bytes, offset),
        ScriptKind::ZeroAlways => Ok(0),
        ScriptKind::OneByte => {
            let width = 1.min(bytes.len());
            file.read_at(&mut bytes[..width], offset)
        }
        ScriptKind::ZeroAfter(limit) => {
            if covered.get() >= limit {
                Ok(0)
            } else {
                let end = ((limit - covered.get()) as usize).min(bytes.len());
                let read = file.read_at(&mut bytes[..end], offset)?;
                covered.set(covered.get() + read as u64);
                Ok(read)
            }
        }
        ScriptKind::ErrorOther => Err(std::io::Error::other("scripted ceiling")),
        ScriptKind::ErrorEintr => Err(std::io::Error::from_raw_os_error(libc::EINTR)),
        ScriptKind::HalfThenZero => {
            let len = file.metadata().unwrap().len();
            if offset >= len / 2 {
                Ok(0)
            } else {
                let end = ((len / 2 - offset) as usize).min(bytes.len());
                file.read_at(&mut bytes[..end], offset)
            }
        }
    }
}

/// The read corpus: edge sizes around the 1 MiB chunk bound, empty, text,
/// real ELF objects (the lane's shell and this test binary), and sparse.
fn read_corpus(dir: &Path) -> Vec<(&'static str, PathBuf)> {
    let mut corpus = vec![
        ("empty", write_fixture(dir, "empty.bin", b"")),
        ("text", write_fixture(dir, "text.bin", b"not an ELF at all")),
        ("one", write_fixture(dir, "one.bin", b"X")),
        (
            "chunk-minus-1",
            write_fixture(dir, "m1.bin", &pattern(held::READ_CHUNK_BYTES - 1, 1)),
        ),
        (
            "chunk",
            write_fixture(dir, "m0.bin", &pattern(held::READ_CHUNK_BYTES, 2)),
        ),
        (
            "chunk-plus-1",
            write_fixture(dir, "p1.bin", &pattern(held::READ_CHUNK_BYTES + 1, 3)),
        ),
        (
            "two-chunks-tail",
            write_fixture(dir, "m2.bin", &pattern(2 * held::READ_CHUNK_BYTES + 3, 4)),
        ),
        ("bin-sh", PathBuf::from("/bin/sh")),
    ];
    if let Ok(exe) = std::env::current_exe() {
        corpus.push(("self-exe", exe));
    }
    let sparse = dir.join("sparse.bin");
    std::fs::File::create(&sparse)
        .unwrap()
        .set_len(3 * 1024 * 1024 + 11)
        .unwrap();
    corpus.push(("sparse", sparse));
    corpus
}

fn new_kind(error: &held::HeldError) -> held::ReadKind {
    match error {
        held::HeldError::Read(error) => error.kind(),
        other => panic!("read kind expected, got {other:?}"),
    }
}

#[test]
fn corpus_read_core_matches_typed_expectations() {
    use sha2::Digest as _;

    let dir = lane_tempdir("read-core");
    let corpus = read_corpus(&dir);
    let mut host_elf_digests = 0u32;
    for (name, path) in &corpus {
        let file = held::open_object(path).unwrap();
        let len = file.metadata().unwrap().len();
        let truth = std::fs::read(path).unwrap();
        let host_elf = matches!(name, &"bin-sh" | &"self-exe");
        if host_elf {
            assert!(
                truth.starts_with(b"\x7fELF"),
                "{name} must be real ELF bytes for the digest path below"
            );
        }
        for (script_name, kind) in scripted_readers() {
            // One byte per call re-zeros a 1 MiB window per step:
            // restrict it to small files, where it still proves
            // convergence.
            if matches!(kind, ScriptKind::OneByte) && len > 64 * 1024 {
                continue;
            }
            let expected = read_expectation(kind, len);
            let trace = std::cell::RefCell::new(Vec::new());
            let covered = Cell::new(0u64);
            let outcome = held::read_object_bytes_with_digest(&file, |file, bytes, offset| {
                traced(&trace, kind, file, bytes, offset, &covered)
            });
            match (&expected, &outcome) {
                (ReadExpectation::ReadError { kind, reason }, Err(error)) => {
                    assert_eq!(new_kind(error), *kind, "kind for {name}/{script_name}");
                    assert_eq!(
                        error.reason(),
                        *reason,
                        "read error for {name}/{script_name}"
                    );
                }
                (expected_ok, Ok((data, digest))) if expected_ok.prefix_len(len).is_some() => {
                    // The byte proof, on every success — ELF or not: exact
                    // prefix bytes (the whole file, or the covered prefix
                    // a zero read ended the read at) and their digest
                    // against ground truth.
                    let prefix_len = usize::try_from(expected_ok.prefix_len(len).unwrap()).unwrap();
                    let expected_bytes = &truth[..prefix_len];
                    assert_eq!(*data, expected_bytes, "bytes for {name}/{script_name}");
                    assert_eq!(
                        *digest,
                        <[u8; 32]>::from(sha2::Sha256::digest(expected_bytes)),
                        "digest for {name}/{script_name}"
                    );
                    // The trace independently proves the read covered
                    // exactly that prefix, so the byte proof above is
                    // mechanically the read layer, not a short
                    // retention that happens to match.
                    assert_eq!(
                        trace_coverage(&trace.borrow()),
                        prefix_len,
                        "coverage for {name}/{script_name}"
                    );
                    if host_elf {
                        host_elf_digests += 1;
                    }
                }
                (expected, outcome) => panic!(
                    "read core disagrees on {name}/{script_name}: expected {expected:?}, got {}",
                    match outcome {
                        Ok(_) => "Ok".to_string(),
                        Err(error) => format!("Err({})", error.reason()),
                    }
                ),
            }
        }
    }
    assert!(
        host_elf_digests > 0,
        "the corpus must prove the digest path on real ELF bytes"
    );
}

#[test]
fn corpus_overreturn_clamps_to_the_offer() {
    // The clamp itself: a reader that fills honestly then reports one
    // past its offer is clamped to what it was offered — identical
    // retained bytes, no panic. The next call reports end-of-file.
    use sha2::Digest as _;

    let dir = lane_tempdir("overreturn-corpus");
    let truth = pattern(4096, 42);
    let path = write_fixture(&dir, "over.bin", &truth);
    let file = held::open_object(&path).unwrap();
    let trace = std::cell::RefCell::new(Vec::new());
    let sent = Cell::new(false);
    let (data, digest) = held::read_object_bytes_with_digest(&file, |file, bytes, offset| {
        let ret = if sent.get() {
            Ok(0)
        } else {
            sent.set(true);
            file.read_at(bytes, offset).map(|_| bytes.len() + 1)
        };
        trace.borrow_mut().push((
            offset,
            bytes.len(),
            ret.as_ref()
                .map(|read| *read)
                .map_err(|error| error.to_string()),
        ));
        ret
    })
    .unwrap();
    // Two calls exactly: the over-reporting fill, then end-of-file.
    assert_eq!(trace.borrow().len(), 2, "trace: {:?}", trace.borrow());
    // The retained bytes are the honest fill, then the zero-filled
    // rest of the clamped first offer (the offered chunk is 1 MiB).
    let mut expected = vec![0u8; held::READ_CHUNK_BYTES];
    expected[..truth.len()].copy_from_slice(&truth);
    assert_eq!(data, expected, "clamped bytes");
    assert_eq!(
        digest,
        <[u8; 32]>::from(sha2::Sha256::digest(&expected)),
        "clamped digest"
    );
}

#[test]
fn corpus_read_bytes_match_ground_truth_on_generated_inputs() {
    use sha2::Digest as _;

    // Generated contents × generated chunk-hostile readers: the digest
    // must equal an independent in-test hash whenever the read
    // converges, and the trace must prove full coverage.
    let dir = lane_tempdir("read-generated");
    for index in 0..32u64 {
        // Narrow widths only on small files: a 1-byte reader re-zeros a
        // 1 MiB window per step, so large files stream wide.
        let (len, width) = match index % 8 {
            0 => (0, 1),
            1 => (1, 1),
            2 => (4096, 2),
            3 => (5000, 3),
            4 => (8191, 5),
            5 => ((index * 7919 % 5000) as usize, 7),
            6 => (held::READ_CHUNK_BYTES - 1, usize::MAX),
            _ => (2 * held::READ_CHUNK_BYTES + 3, 65536),
        };
        let path = write_fixture(
            &dir,
            &format!("gen-{index}.bin"),
            &pattern(len, 500 + index),
        );
        let file = held::open_object(&path).unwrap();
        // Cap each reader call at the generated width: partial chunks
        // must converge to the same whole. The capped reader cannot fail
        // the read, so the typed expectation is always WholeFile.
        let trace = std::cell::RefCell::new(Vec::new());
        let (data, digest) = held::read_object_bytes_with_digest(&file, |file, bytes, offset| {
            let end = width.min(bytes.len());
            let ret = file.read_at(&mut bytes[..end], offset);
            trace.borrow_mut().push((
                offset,
                bytes.len(),
                ret.as_ref()
                    .map(|read| *read)
                    .map_err(|error| error.to_string()),
            ));
            ret
        })
        .unwrap();
        // The byte proof first: exact regenerated bytes, then lengths,
        // then the digest of those bytes — never hashing the output to
        // check itself.
        let expected = pattern(len, 500 + index);
        assert_eq!(data, expected, "bytes for generated input {index}");
        assert_eq!(data.len(), len, "length for generated input {index}");
        assert_eq!(
            digest,
            <[u8; 32]>::from(sha2::Sha256::digest(&expected)),
            "digest for generated input {index}"
        );
        // The trace independently proves the read covered the whole
        // file, so the byte proof above is mechanically the read
        // layer, not a short retention that happens to match.
        assert_eq!(
            trace_coverage(&trace.borrow()),
            len,
            "coverage for generated input {index}"
        );
    }
}
