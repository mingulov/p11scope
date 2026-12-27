
extern crate std;

// Boxed constructors: each fake target is tens of KiB and debug builds keep
// every sequential local alive in the frame, so heap allocation keeps test
// stacks small. The harness itself stays `core`-only.
fn fresh(word_len: u64) -> std::boxed::Box<RefCell<FakeTarget>> {
    std::boxed::Box::new(RefCell::new(FakeTarget::new(word_len)))
}

fn fresh_lp64() -> std::boxed::Box<RefCell<FakeTarget>> {
    fresh(8)
}

fn fresh_ia32() -> std::boxed::Box<RefCell<FakeTarget>> {
    fresh(4)
}

const READ_WORD: u8 = 0;
const READ_BYTES: u8 = 1;

const LOG_MAX: usize = 1024;
const WORDS_MAX: usize = 256;
const BYTES_MAX: usize = 512;
const FAIL_MAX: usize = 32;
const SCRIPT_MAX: usize = 8;

const ERR_FUNCTION_FAILED: u64 = 6;
const ERR_ARGUMENTS_BAD: u64 = 7;

fn fid(name: &str) -> u32 {
    pkcs11_module::FUNCTION_NAMES
        .iter()
        .position(|candidate| *candidate == name)
        .unwrap() as u32
}

/// Fake target memory with an exact read log. Unprogrammed addresses fail:
/// every successful read is explicit test setup, and the log proves which
/// addresses (and byte lengths) the production protocol touched.
struct FakeTarget {
    word_len: u64,
    words: [(u64, u64); WORDS_MAX],
    words_len: usize,
    bytes: [(u64, u8); BYTES_MAX],
    bytes_len: usize,
    failing: [u64; FAIL_MAX],
    failing_len: usize,
    /// Scripted races: on word-read number `at` (0-based among word reads),
    /// `addr` reads as `value` instead of programmed memory.
    script: [(usize, u64, u64); SCRIPT_MAX],
    script_len: usize,
    /// Scripted failures: on word-read number `at`, `addr` fails.
    fail_script: [(usize, u64); SCRIPT_MAX],
    fail_script_len: usize,
    word_read_count: usize,
    log: [(u8, u64, u64); LOG_MAX],
    log_len: usize,
}

impl FakeTarget {
    fn new(word_len: u64) -> Self {
        Self {
            word_len,
            words: [(0, 0); WORDS_MAX],
            words_len: 0,
            bytes: [(0, 0); BYTES_MAX],
            bytes_len: 0,
            failing: [0; FAIL_MAX],
            failing_len: 0,
            script: [(0, 0, 0); SCRIPT_MAX],
            script_len: 0,
            fail_script: [(0, 0); SCRIPT_MAX],
            fail_script_len: 0,
            word_read_count: 0,
            log: [(0, 0, 0); LOG_MAX],
            log_len: 0,
        }
    }

    fn set_word(&mut self, addr: u64, value: u64) {
        assert!(self.words_len < WORDS_MAX, "fake word memory full");
        self.words[self.words_len] = (addr, value);
        self.words_len += 1;
    }

    fn set_bytes(&mut self, addr: u64, data: &[u8]) {
        for (i, byte) in data.iter().enumerate() {
            assert!(self.bytes_len < BYTES_MAX, "fake byte memory full");
            self.bytes[self.bytes_len] = (addr + i as u64, *byte);
            self.bytes_len += 1;
        }
    }

    fn set_fail(&mut self, addr: u64) {
        assert!(self.failing_len < FAIL_MAX, "fake failure list full");
        self.failing[self.failing_len] = addr;
        self.failing_len += 1;
    }

    fn script_word(&mut self, at: usize, addr: u64, value: u64) {
        assert!(self.script_len < SCRIPT_MAX, "fake script full");
        self.script[self.script_len] = (at, addr, value);
        self.script_len += 1;
    }

    fn script_fail(&mut self, at: usize, addr: u64) {
        assert!(self.fail_script_len < SCRIPT_MAX, "fake fail script full");
        self.fail_script[self.fail_script_len] = (at, addr);
        self.fail_script_len += 1;
    }

    fn lookup_word(&self, addr: u64) -> Option<u64> {
        for i in (0..self.words_len).rev() {
            if self.words[i].0 == addr {
                return Some(self.words[i].1);
            }
        }
        None
    }

    fn lookup_byte(&self, addr: u64) -> Option<u8> {
        for i in (0..self.bytes_len).rev() {
            if self.bytes[i].0 == addr {
                return Some(self.bytes[i].1);
            }
        }
        None
    }

    fn read_word(&mut self, addr: u64) -> Result<u64, ()> {
        assert!(self.log_len < LOG_MAX, "read log overflow");
        self.log[self.log_len] = (READ_WORD, addr, self.word_len);
        self.log_len += 1;
        let index = self.word_read_count;
        self.word_read_count += 1;
        for &(at, script_addr, value) in &self.script[..self.script_len] {
            if at == index && script_addr == addr {
                return Ok(value);
            }
        }
        for &(at, script_addr) in &self.fail_script[..self.fail_script_len] {
            if at == index && script_addr == addr {
                return Err(());
            }
        }
        if self.failing[..self.failing_len].contains(&addr) {
            return Err(());
        }
        self.lookup_word(addr).ok_or(())
    }

    fn read_bytes(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), ()> {
        assert!(self.log_len < LOG_MAX, "read log overflow");
        self.log[self.log_len] = (READ_BYTES, addr, buf.len() as u64);
        self.log_len += 1;
        if self.failing[..self.failing_len].contains(&addr) {
            return Err(());
        }
        for (i, slot) in buf.iter_mut().enumerate() {
            let byte_addr = addr.checked_add(i as u64).ok_or(())?;
            *slot = self.lookup_byte(byte_addr).ok_or(())?;
        }
        Ok(())
    }

    fn log(&self) -> &[(u8, u64, u64)] {
        &self.log[..self.log_len]
    }
}

fn word_reader(target: &RefCell<FakeTarget>) -> impl crate::WordReader + '_ {
    crate::FnReader(|addr: u64, _layout: LinuxLayout| target.borrow_mut().read_word(addr))
}

#[allow(clippy::type_complexity)]
fn readers(
    target: &RefCell<FakeTarget>,
) -> (
    impl crate::WordReader + '_,
    impl FnMut(u64, &mut [u8]) -> Result<(), ()> + '_,
) {
    (
        crate::FnReader(|addr: u64, _layout: LinuxLayout| target.borrow_mut().read_word(addr)),
        |addr: u64, buf: &mut [u8]| target.borrow_mut().read_bytes(addr, buf),
    )
}

fn assert_log(target: &RefCell<FakeTarget>, expected: &[(u8, u64, u64)]) {
    assert_eq!(target.borrow().log(), expected);
}

/// The reads of a multi-slot template: each listed one happens, no other
/// does, and at most `most` in all. The in-place protocol keeps no array of
/// headers on the kernel stack, so it reads them again slot by slot; a call
/// pays this once. More reads than today's should turn red.
#[track_caller]
fn assert_reads_within(target: &RefCell<FakeTarget>, most: usize, reads: &[(u8, u64, u64)]) {
    let target = target.borrow();
    let log = target.log();
    assert!(log.len() <= most, "{} reads, at most {most}", log.len());
    for read in log {
        assert!(reads.contains(read), "unlisted read {read:x?}");
    }
    for read in reads {
        assert!(log.contains(read), "missing read {read:x?}");
    }
}

fn assert_no_read_of(target: &RefCell<FakeTarget>, addr: u64) {
    for entry in target.borrow().log() {
        assert_ne!(entry.1, addr, "forbidden read of {addr:#x}");
    }
}

fn assert_no_bytes_reads(target: &RefCell<FakeTarget>) {
    for entry in target.borrow().log() {
        assert_ne!(entry.0, READ_BYTES, "unexpected value-byte read");
    }
}

/// Program one header's `{type, pValue, ulValueLen}` words. Setup
/// convenience only; every oracle below asserts literal addresses.
fn prog_attr(
    target: &RefCell<FakeTarget>,
    base: u64,
    index: u64,
    w: u64,
    selector: u64,
    ptr: u64,
    len: u64,
) {
    let slot = base + index * 3 * w;
    let mut mem = target.borrow_mut();
    mem.set_word(slot, selector);
    mem.set_word(slot + w, ptr);
    mem.set_word(slot + 2 * w, len);
}

const SEL_CLASS: u64 = 0x0000;
const SEL_TOKEN: u64 = 0x0001;
const SEL_KEYTYPE: u64 = 0x0100;
const SEL_MODBITS: u64 = 0x0121;
const SEL_VALUELEN: u64 = 0x0161;
const SEL_ECPARAMS: u64 = 0x0180;
const SEL_PARAMETER_SET: u64 = 0x061d;
const SEL_VALUE: u64 = 0x0011;
const SEL_SEED: u64 = 0x0637;

const EC_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const EC_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const EC_P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
// R2 new-site reviewed encodings: the measured 11-byte X25519 OID
// plus one RFC 8410 5-byte form per family.
const EC_X25519_DRAFT: &[u8] = &[
    0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01,
];
const EC_X25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x6e];
const EC_X448: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x6f];
const EC_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const EC_ED448: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x71];

use attr_kind as ak;
use attr_list_flag as alf;
use attr_status as ast;
use find_flag as ff;
use handle_status as hst;
use object_flag as ofl;

/// Approved named families and their input-handle presence. Cross-checked
/// against the frozen policy below so the table cannot drift silently.
const INPUT_MATRIX: &[(&str, [bool; 2])] = &[
    ("C_CreateObject", [false, false]),
    ("C_CopyObject", [true, false]),
    ("C_GenerateKey", [false, false]),
    ("C_GenerateKeyPair", [false, false]),
    ("C_DeriveKey", [true, false]),
    ("C_UnwrapKey", [true, false]),
    ("C_DestroyObject", [true, false]),
    ("C_GetObjectSize", [true, false]),
    ("C_GetAttributeValue", [true, false]),
    ("C_SetAttributeValue", [true, false]),
    ("C_EncryptInit", [true, false]),
    ("C_DecryptInit", [true, false]),
    ("C_SignInit", [true, false]),
    ("C_SignRecoverInit", [true, false]),
    ("C_VerifyInit", [true, false]),
    ("C_VerifyRecoverInit", [true, false]),
    ("C_MessageEncryptInit", [true, false]),
    ("C_MessageDecryptInit", [true, false]),
    ("C_MessageSignInit", [true, false]),
    ("C_MessageVerifyInit", [true, false]),
    ("C_VerifySignatureInit", [true, false]),
    ("C_DigestKey", [true, false]),
    ("C_WrapKey", [true, true]),
    ("C_SetOperationState", [true, true]),
    ("C_FindObjects", [false, false]),
    ("C_EncapsulateKey", [true, false]),
    ("C_DecapsulateKey", [true, false]),
];

const UNSUPPORTED_NAMES: &[&str] = &[
    "C_UnwrapKeyAuthenticated",
    "C_FindObjectsInit",
    "C_WrapKeyAuthenticated",
    "C_AsyncComplete",
];

const ERROR_RVS: &[u64] = &[
    ERR_FUNCTION_FAILED,
    ERR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    0x8000_0000,
    u64::MAX,
];
