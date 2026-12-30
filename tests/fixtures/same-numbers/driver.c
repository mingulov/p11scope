/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
// A PKCS#11 workload that keeps its own exact record of every call it makes.
// Each event is one line appended to the truth file, so that threads, forked
// children and exec'ed images all add to the same record.
//   driver --module P [--getter SYM] [--scene S] --truth F [--sync DIR]
//          [--initargs STR] [--label L] [--second P2]
// Scenes: setup plain threads fork exec shell late
//         lategone lateload asked (they use a second library, --second)
//         (child, execchild are internal)
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

typedef unsigned long U;
typedef unsigned char B;
typedef struct { U type; void *value; U len; } ATTR;
typedef struct { U mechanism; void *param; U len; } MECH;
typedef struct { void *cm, *dm, *lm, *um; U flags; void *lib_params; void *reserved; } INITARGS;
typedef struct { B desc[64], manuf[32]; U flags; B hw[2], fw[2]; } SLOTINFO;
typedef struct { B label[32], manuf[32], model[16], serial[16]; U flags; B rest[256]; } TOKINFO;

#define FUNCS(X) \
 X(C_Initialize) X(C_Finalize) X(C_GetInfo) X(C_GetFunctionList) X(C_GetSlotList) \
 X(C_GetSlotInfo) X(C_GetTokenInfo) X(C_GetMechanismList) X(C_GetMechanismInfo) \
 X(C_InitToken) X(C_InitPIN) X(C_SetPIN) X(C_OpenSession) X(C_CloseSession) \
 X(C_CloseAllSessions) X(C_GetSessionInfo) X(C_GetOperationState) X(C_SetOperationState) \
 X(C_Login) X(C_Logout) X(C_CreateObject) X(C_CopyObject) X(C_DestroyObject) \
 X(C_GetObjectSize) X(C_GetAttributeValue) X(C_SetAttributeValue) X(C_FindObjectsInit) \
 X(C_FindObjects) X(C_FindObjectsFinal) X(C_EncryptInit) X(C_Encrypt) X(C_EncryptUpdate) \
 X(C_EncryptFinal) X(C_DecryptInit) X(C_Decrypt) X(C_DecryptUpdate) X(C_DecryptFinal) \
 X(C_DigestInit) X(C_Digest) X(C_DigestUpdate) X(C_DigestKey) X(C_DigestFinal) \
 X(C_SignInit) X(C_Sign) X(C_SignUpdate) X(C_SignFinal) X(C_SignRecoverInit) \
 X(C_SignRecover) X(C_VerifyInit) X(C_Verify) X(C_VerifyUpdate) X(C_VerifyFinal) \
 X(C_VerifyRecoverInit) X(C_VerifyRecover) X(C_DigestEncryptUpdate) \
 X(C_DecryptDigestUpdate) X(C_SignEncryptUpdate) X(C_DecryptVerifyUpdate) \
 X(C_GenerateKey) X(C_GenerateKeyPair) X(C_WrapKey) X(C_UnwrapKey) X(C_DeriveKey) \
 X(C_SeedRandom) X(C_GenerateRandom) X(C_GetFunctionStatus) X(C_CancelFunction) \
 X(C_WaitForSlotEvent)
#define IDX(n) I_##n,
enum { FUNCS(IDX) NFUNCS };

static U (*F[NFUNCS])();
typedef struct { B version[2]; void *fn[NFUNCS]; } FLIST;

static const char *module, *getter = "C_GetFunctionList", *truth_path, *sync_dir, *initargs, *label;
static const char *scene = "plain";
static const char *second;
static int truth_fd = -1;
static int before_go;
static void *lib;

static void note(const char *fmt, ...) {
  char buf[256];
  int n = snprintf(buf, sizeof buf, "%s %d %ld ", before_go ? "pre" : "run", getpid(), syscall(SYS_gettid));
  va_list ap;
  va_start(ap, fmt);
  n += vsnprintf(buf + n, sizeof buf - n - 1, fmt, ap);
  va_end(ap);
  buf[n++] = '\n';
  if (write(truth_fd, buf, n) != n) _exit(90);
}
static U rec(const char *name, U rv) { note("call %s 0x%lx", name, rv); return rv; }
#define C(n, ...) rec(#n, F[I_##n](__VA_ARGS__))
// A call that starts an operation with a mechanism (when it succeeds) or
// continues it is noted once more under that mechanism, with its result. A
// call that the library answers with "no operation" belongs to none (NSS ends
// an HMAC at a call whose buffer is too small, SoftHSM keeps it).
static U use(U mech, U rv) {
  if (rv != 0x91) note("use 0x%lx 0x%lx", mech, rv);
  return rv;
}
#define M(mech, n, ...) use((mech), C(n, __VA_ARGS__))

static void die(const char *what) { fprintf(stderr, "driver: %s\n", what); note("died %s", what); exit(3); }

static void load(void) {
  lib = dlopen(module, RTLD_NOW | RTLD_LOCAL);
  if (!lib) die(dlerror());
  U (*gfl)(FLIST **) = (U (*)(FLIST **))dlsym(lib, getter);
  if (!gfl) die("no getter");
  FLIST *fl = NULL;
  if (rec("C_GetFunctionList", gfl(&fl)) != 0 || !fl) die("getter failed");
  for (int i = 0; i < NFUNCS; i++) F[i] = (U (*)())fl->fn[i];
}
// The 3.x getters, when the library exports them.
static void interfaces(void) {
  if (strcmp(getter, "C_GetFunctionList") != 0) return;
  U (*list)(void *, U *) = (U (*)(void *, U *))dlsym(lib, "C_GetInterfaceList");
  U (*one)(B *, void *, void **, U) = (U (*)(B *, void *, void **, U))dlsym(lib, "C_GetInterface");
  U n = 0;
  if (list) rec("C_GetInterfaceList", list(NULL, &n));
  void *itf = NULL;
  if (one) rec("C_GetInterface", one(NULL, NULL, &itf, 0));
}

static U init(void) {
  INITARGS a = {0};
  a.flags = 2; // CKF_OS_LOCKING_OK
  a.lib_params = (void *)initargs;
  return C(C_Initialize, &a);
}

static U find_slot(void) {
  U n = 0, slots[64];
  C(C_GetSlotList, 1, NULL, &n);
  if (n > 64) n = 64;
  if (C(C_GetSlotList, 1, slots, &n) != 0) n = 0;
  for (U i = 0; i < n; i++) {
    TOKINFO t;
    if (C(C_GetTokenInfo, slots[i], &t) != 0) continue;
    if (label ? !memcmp(t.label, label, strlen(label)) : (t.flags & 0xc) == 0xc) return slots[i];
  }
  return (U)-1;
}

static U open_session(U slot) {
  U s = 0;
  if (C(C_OpenSession, slot, 6UL, NULL, NULL, &s) == 0) note("session open");
  return s;
}
static void close_session(U s) {
  if (C(C_CloseSession, s) == 0) note("session close");
}

#define PIN "Test-Pin-1234!"
#define SOPIN "So-Pin-1234567!"

static B T = 1, Fa = 0;
typedef struct { U handle; const char *type; int bits; } KEY;

static void key_use(const char *op, KEY k, U mech) {
  note("key %s %s %d 0x%lx", op, k.type, k.bits, mech);
}
// An operation is started: record the mechanism and, when there is one, the key.
#define START(fn, op, s, mechv, key)                                         \
  do {                                                                       \
    MECH m_ = {(mechv), 0, 0};                                               \
    if (C(fn, s, &m_, (key).handle) == 0) {                                  \
      use((mechv), 0);                                                       \
      key_use(op, key, mechv);                                               \
    }                                                                        \
  } while (0)

static void digests(U s, int rounds) {
  B data[64] = {1}, out[64];
  MECH sha = {0x250, 0, 0};
  for (int r = 0; r < rounds; r++) {
    U n = 0;
    if (C(C_DigestInit, s, &sha) == 0) use(0x250, 0);
    M(0x250, C_Digest, s, data, 64UL, NULL, &n);
    n = sizeof out;
    M(0x250, C_Digest, s, data, 64UL, out, &n);
  }
  if (C(C_DigestInit, s, &sha) == 0) use(0x250, 0);
  for (int i = 0; i < 3; i++) M(0x250, C_DigestUpdate, s, data, 64UL);
  U n = sizeof out;
  M(0x250, C_DigestFinal, s, out, &n);
}

typedef struct { KEY aes, hmac, rpub, rpriv, epub, epriv; } KEYS;

static KEYS make_keys(U s) {
  KEYS k = {{0, "AES", 256}, {0, "GENERIC", 256}, {0, "RSA", 2048}, {0, "RSA", 2048}, {0, "EC", 256}, {0, "EC", 256}};
  U len32 = 32, bits = 2048, secret = 4, aes_t = 0x1f, gen_t = 0x10;
  ATTR aes[] = {{0, &secret, 8}, {0x100, &aes_t, 8}, {0x161, &len32, 8}, {1, &Fa, 1},
                {0x104, &T, 1}, {0x105, &T, 1}, {0x103, &T, 1}, {2, &T, 1}};
  ATTR hm[] = {{0, &secret, 8}, {0x100, &gen_t, 8}, {0x161, &len32, 8}, {1, &Fa, 1},
               {0x108, &T, 1}, {0x10a, &T, 1}, {0x103, &T, 1}, {2, &T, 1}};
  MECH m = {0x1080, 0, 0};
  if (C(C_GenerateKey, s, &m, aes, 8UL, &k.aes.handle) == 0) use(0x1080, 0);
  m.mechanism = 0x350;
  if (C(C_GenerateKey, s, &m, hm, 8UL, &k.hmac.handle) == 0) use(0x350, 0);
  B e[] = {1, 0, 1};
  ATTR pub[] = {{1, &Fa, 1}, {0x121, &bits, 8}, {0x122, e, 3}, {0x10a, &T, 1}};
  ATTR priv[] = {{1, &Fa, 1}, {2, &T, 1}, {0x103, &T, 1}, {0x108, &T, 1}};
  m.mechanism = 0;
  if (C(C_GenerateKeyPair, s, &m, pub, 4UL, priv, 4UL, &k.rpub.handle, &k.rpriv.handle) == 0)
    use(0x0, 0);
  B p256[] = {0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07};
  ATTR epub[] = {{1, &Fa, 1}, {0x180, p256, sizeof p256}, {0x10a, &T, 1}};
  m.mechanism = 0x1040;
  if (C(C_GenerateKeyPair, s, &m, epub, 3UL, priv, 4UL, &k.epub.handle, &k.epriv.handle) == 0)
    use(0x1040, 0);
  return k;
}

static void sign_verify(U s, KEY sk, KEY vk, U mech, int rounds, int multi) {
  B data[32] = {7}, sig[512];
  for (int r = 0; r < rounds; r++) {
    U n = sizeof sig;
    START(C_SignInit, "sign", s, mech, sk);
    M(mech, C_Sign, s, data, 32UL, sig, &n);
    START(C_VerifyInit, "verify", s, mech, vk);
    M(mech, C_Verify, s, data, 32UL, sig, n);
  }
  if (multi) {
    U n = sizeof sig;
    START(C_SignInit, "sign", s, mech, sk);
    M(mech, C_SignUpdate, s, data, 32UL);
    M(mech, C_SignUpdate, s, data, 32UL);
    M(mech, C_SignFinal, s, sig, &n);
    START(C_VerifyInit, "verify", s, mech, vk);
    M(mech, C_VerifyUpdate, s, data, 32UL);
    M(mech, C_VerifyUpdate, s, data, 32UL);
    M(mech, C_VerifyFinal, s, sig, n);
  }
}

static void cipher(U s, KEY k) {
  B iv[16] = {3}, in[64] = {5}, ct[128], pt[128];
  MECH m = {0x1085, iv, 16};
  U n, total = 0;
  if (C(C_EncryptInit, s, &m, k.handle) == 0) { use(0x1085, 0); key_use("encrypt", k, 0x1085); }
  n = sizeof ct;
  M(0x1085, C_Encrypt, s, in, 64UL, ct, &n);
  U ctn = n;
  if (C(C_DecryptInit, s, &m, k.handle) == 0) { use(0x1085, 0); key_use("decrypt", k, 0x1085); }
  n = sizeof pt;
  M(0x1085, C_Decrypt, s, ct, ctn, pt, &n);
  if (C(C_EncryptInit, s, &m, k.handle) == 0) { use(0x1085, 0); key_use("encrypt", k, 0x1085); }
  n = sizeof ct; M(0x1085, C_EncryptUpdate, s, in, 32UL, ct, &n); total = n;
  n = sizeof ct - total; M(0x1085, C_EncryptUpdate, s, in, 32UL, ct + total, &n); total += n;
  n = sizeof ct - total; M(0x1085, C_EncryptFinal, s, ct + total, &n); total += n;
  if (C(C_DecryptInit, s, &m, k.handle) == 0) { use(0x1085, 0); key_use("decrypt", k, 0x1085); }
  U out = 0;
  n = sizeof pt; M(0x1085, C_DecryptUpdate, s, ct, 32UL, pt, &n); out = n;
  n = sizeof pt - out; M(0x1085, C_DecryptUpdate, s, ct + 32, total - 32, pt + out, &n); out += n;
  n = sizeof pt - out; M(0x1085, C_DecryptFinal, s, pt + out, &n);
}

// Calls that must fail.
static void failures(U s, KEYS k) {
  B data[32] = {0}, sig[512];
  U n = 0, h = 0;
  MECH hm = {0x251, 0, 0};
  MECH bad = {0x7fffffffUL, 0, 0};
  SLOTINFO si;
  C(C_GetSlotInfo, 0x7777UL, &si);
  C(C_CloseSession, 0x7777777UL);
  C(C_FindObjectsFinal, s);
  C(C_DigestUpdate, s, data, 32UL);
  C(C_SignInit, s, &hm, 0x7777777UL);
  C(C_DigestInit, s, &bad);
  C(C_GenerateKey, s, &bad, NULL, 0UL, &h);
  C(C_DestroyObject, s, 0x7777777UL);
  C(C_Login, s, 1UL, (B *)PIN, strlen(PIN)); // already logged in
  START(C_SignInit, "sign", s, 0x251, k.hmac);
  n = 1;
  M(0x251, C_Sign, s, data, 32UL, sig, &n); // buffer too small
  n = sizeof sig;
  M(0x251, C_Sign, s, data, 32UL, sig, &n);
  START(C_VerifyInit, "verify", s, 0x251, k.hmac);
  memset(sig, 0, 32);
  M(0x251, C_Verify, s, data, 32UL, sig, 32UL); // wrong signature
  B val[64];
  ATTR secret = {0x11, val, sizeof val};
  C(C_GetAttributeValue, s, k.hmac.handle, &secret, 1UL);
}

// Where CK_INFO keeps libraryVersion: after two bytes of version, 32 of
// manufacturer, the padding to 40, the flags and 32 of description.
enum { LIBVERSION = 40 + sizeof(U) + 32 };

static void queries(U slot) {
  B info[256];
  SLOTINFO si;
  TOKINFO ti;
  U n = 0, list[1024];
  if (C(C_GetInfo, info) == 0) note("library %d.%d", info[LIBVERSION], info[LIBVERSION + 1]);
  C(C_GetSlotInfo, slot, &si);
  C(C_GetTokenInfo, slot, &ti);
  C(C_GetMechanismList, slot, NULL, &n);
  if (n > 1024) n = 1024;
  C(C_GetMechanismList, slot, list, &n);
  U mi[3];
  C(C_GetMechanismInfo, slot, 0x250UL, mi);
  C(C_GetMechanismInfo, slot, 0x251UL, mi);
  C(C_GetMechanismInfo, slot, 0x1085UL, mi);
}

static void session_work(U slot, int heavy) {
  U s = open_session(slot), s2 = open_session(slot);
  B info[64], rnd[32];
  C(C_Login, s, 1UL, (B *)"wrong-Pin-99!", 13UL);
  C(C_Login, s, 1UL, (B *)PIN, strlen(PIN));
  C(C_GetSessionInfo, s, info);
  C(C_GetSessionInfo, s2, info);
  KEYS k = make_keys(s);
  U found[16], n = 0, secret = 4;
  ATTR tmpl = {0, &secret, 8};
  C(C_FindObjectsInit, s, &tmpl, 1UL);
  C(C_FindObjects, s, found, 16UL, &n);
  C(C_FindObjects, s, found, 16UL, &n);
  C(C_FindObjectsFinal, s);
  U kt = 0;
  ATTR q = {0x100, &kt, 8};
  C(C_GetAttributeValue, s, k.aes.handle, &q, 1UL);
  C(C_GetAttributeValue, s, k.rpub.handle, &q, 1UL);
  C(C_SeedRandom, s, rnd, 16UL);
  C(C_GenerateRandom, s, rnd, 32UL);
  digests(s, heavy);
  sign_verify(s, k.hmac, k.hmac, 0x251, heavy, 1);
  sign_verify(s, k.rpriv, k.rpub, 0x40, heavy, 1);
  sign_verify(s2, k.epriv, k.epub, 0x1041, heavy, 0);
  cipher(s, k.aes);
  failures(s, k);
  C(C_DestroyObject, s, k.aes.handle);
  C(C_Logout, s);
  close_session(s2);
  if (C(C_CloseAllSessions, slot) == 0) note("session closeall");
}

// init, one full round, finalize (or not)
static void full(int finalize) {
  interfaces();
  if (init() != 0) die("C_Initialize failed");
  U slot = find_slot();
  if (slot == (U)-1) {
    // No usable token (a card provider without a card): what can still be asked.
    B info[256];
    U n = 0;
    C(C_GetInfo, info);
    C(C_GetSlotList, 0, NULL, &n);
    U s = 0;
    C(C_OpenSession, 0UL, 4UL, NULL, NULL, &s);
  } else {
    queries(slot);
    if (finalize)
      session_work(slot, 3);
    else {
      U s = open_session(slot);
      C(C_Login, s, 1UL, (B *)PIN, strlen(PIN));
      KEYS k = make_keys(s);
      digests(s, 3);
      sign_verify(s, k.hmac, k.hmac, 0x251, 3, 1);
      sign_verify(s, k.rpriv, k.rpub, 0x40, 3, 1);
      cipher(s, k.aes);
    }
  }
  if (finalize) C(C_Finalize, NULL);
}

static U th_slot;
static void *thread_main(void *arg) {
  (void)arg;
  U s = open_session(th_slot);
  KEYS k = make_keys(s);
  digests(s, 25);
  sign_verify(s, k.hmac, k.hmac, 0x251, 50, 1);
  sign_verify(s, k.rpriv, k.rpub, 0x40, 10, 0);
  cipher(s, k.aes);
  close_session(s);
  return NULL;
}
static void threads(void) {
  if (init() != 0) die("C_Initialize failed");
  th_slot = find_slot();
  U s = open_session(th_slot);
  C(C_Login, s, 1UL, (B *)PIN, strlen(PIN));
  pthread_t t[4];
  for (int i = 0; i < 4; i++) pthread_create(&t[i], NULL, thread_main, NULL);
  for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
  C(C_Logout, s);
  close_session(s);
  C(C_Finalize, NULL);
}

static void wait_for(const char *name) {
  char p[512];
  snprintf(p, sizeof p, "%s/%s", sync_dir, name);
  for (int i = 0; i < 6000; i++) {
    if (access(p, F_OK) == 0) return;
    usleep(20000);
  }
  die("timeout waiting");
}
static void mark(const char *name) {
  char p[512];
  snprintf(p, sizeof p, "%s/%s", sync_dir, name);
  int fd = open(p, O_WRONLY | O_CREAT, 0644);
  if (fd >= 0) close(fd);
}

static void sleep_ms(long ms) { usleep(ms * 1000); }

// Load the second library, ask for its list, and return it.
static void load_second(void *handle) {
  U (*gfl)(FLIST **) = (U (*)(FLIST **))dlsym(handle, "C_GetFunctionList");
  if (!gfl) die("no getter in the second library");
  FLIST *fl = NULL;
  if (rec("C_GetFunctionList", gfl(&fl)) != 0 || !fl) die("second getter failed");
  for (int i = 0; i < NFUNCS; i++) F[i] = (U (*)())fl->fn[i];
}
static void *open_second(void) {
  void *handle = second ? dlopen(second, RTLD_NOW | RTLD_LOCAL) : NULL;
  if (!handle) die("cannot load the second library");
  return handle;
}
static void some_calls(int n) {
  B info[256];
  for (int i = 0; i < n; i++) C(C_GetInfo, info);
}

static char **self_argv(const char *newscene) {
  static char *a[20];
  int n = 0;
  a[n++] = "/proc/self/exe";
  a[n++] = "--module"; a[n++] = (char *)module;
  a[n++] = "--getter"; a[n++] = (char *)getter;
  a[n++] = "--truth"; a[n++] = (char *)truth_path;
  a[n++] = "--scene"; a[n++] = (char *)newscene;
  if (initargs) setenv("DRV_INIT", initargs, 1); // has quotes: not on a command line
  if (label) { a[n++] = "--label"; a[n++] = (char *)label; }
  a[n] = NULL;
  return a;
}

static void setup(void) {
  load();
  if (init() != 0) die("C_Initialize failed");
  U n = 64, slots[64];
  C(C_GetSlotList, 1, slots, &n);
  U slot = slots[0];
  B lab[32];
  memset(lab, ' ', 32);
  memcpy(lab, "cell", 4);
  if (C(C_InitToken, slot, (B *)SOPIN, strlen(SOPIN), lab) != 0) die("C_InitToken");
  U s = open_session(slot);
  if (C(C_Login, s, 0UL, (B *)SOPIN, strlen(SOPIN)) != 0) die("SO login");
  if (C(C_InitPIN, s, (B *)PIN, strlen(PIN)) != 0) die("C_InitPIN");
  C(C_Finalize, NULL);
}

int main(int argc, char **argv) {
  for (int i = 1; i + 1 < argc; i += 2) {
    const char *f = argv[i], *v = argv[i + 1];
    if (!strcmp(f, "--module")) module = v;
    else if (!strcmp(f, "--getter")) getter = v;
    else if (!strcmp(f, "--scene")) scene = v;
    else if (!strcmp(f, "--truth")) truth_path = v;
    else if (!strcmp(f, "--sync")) sync_dir = v;
    else if (!strcmp(f, "--initargs")) initargs = v;
    else if (!strcmp(f, "--label")) label = v;
    else if (!strcmp(f, "--second")) second = v;
  }
  if (!initargs) initargs = getenv("DRV_INIT");
  truth_fd = open(truth_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (truth_fd < 0 || !module) return 2;
  if (!strcmp(scene, "setup")) { setup(); return 0; }

  // With --sync an observer attaches to the running process: the library is
  // loaded and its table asked for first (those calls are marked "pre"),
  // except in the scene that loads the library late.
  int late = !strcmp(scene, "late");
  // Mapped at the start, its list not asked for yet.
  void *asked = !strcmp(scene, "asked") ? open_second() : NULL;
  if (sync_dir) {
    if (!late) { before_go = 1; load(); before_go = 0; }
    mark("ready");
    wait_for("go");
  } else if (!late)
    load();
  if (late) { sleep(2); load(); }

  if (!strcmp(scene, "plain") || late || !strcmp(scene, "child") || !strcmp(scene, "execchild")) full(1);
  else if (!strcmp(scene, "threads")) threads();
  else if (!strcmp(scene, "fork")) {
    full(1);
    if (init() != 0) die("C_Initialize failed");
    pid_t p = fork();
    if (p == 0) {
      C(C_Finalize, NULL); // the inherited state is not the child's
      full(1);
      _exit(0);
    }
    int st = 0;
    waitpid(p, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) note("died child %d", st);
    U slot = find_slot();
    U s = open_session(slot);
    digests(s, 3);
    close_session(s);
    C(C_Finalize, NULL);
  } else if (!strcmp(scene, "exec")) {
    full(0);
    note("exec");
    execv("/proc/self/exe", self_argv("execchild"));
    die("execv");
  } else if (!strcmp(scene, "lategone")) {
    // A program that loads a second library late, uses it and ends at once.
    full(1);
    sleep_ms(1700);
    load_second(open_second());
    some_calls(50);
  } else if (!strcmp(scene, "lateload")) {
    // A library loaded during the recording and used before anyone looks.
    sleep_ms(4500);
    load_second(open_second());
    some_calls(50);
    sleep_ms(2500);
  } else if (!strcmp(scene, "asked")) {
    sleep_ms(4700);
    load_second(asked);
    some_calls(20);
    sleep_ms(3000);
    some_calls(20);
  } else if (!strcmp(scene, "shell")) {
    full(1);
    char cmd[2048];
    char exe[512];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    exe[n] = 0;
    char **a = self_argv("child");
    int off = snprintf(cmd, sizeof cmd, "'%s'", exe);
    for (int i = 1; a[i]; i++) off += snprintf(cmd + off, sizeof cmd - off, " '%s'", a[i]);
    // two commands, so that the shell stays and the driver is its child
    snprintf(cmd + off, sizeof cmd - off, "; true");
    if (system(cmd) != 0) note("died shell");
  } else
    die("unknown scene");
  note("end %s", scene);
  if (sync_dir) mark("done");
  // A program that stays for a while after its work, as a server does.
  const char *linger = getenv("DRV_LINGER");
  if (linger && sync_dir) sleep(atoi(linger));
  return 0;
}
