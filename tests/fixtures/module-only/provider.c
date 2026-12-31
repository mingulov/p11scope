/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov
 *
 * The made-up PKCS#11 libraries of the --module-only cells, one source for all.
 * What a build exports and where its table lives is chosen with -D:
 *   EXPORT_GFL, EXPORT_GI, EXPORT_GIL  exactly that "get" function
 *   EXPORT_NSS                         only NSC_GetFunctionList and FC_GetFunctionList
 *   NSS_ALIAS                          NSC_GetFunctionList is a second name of
 *                                      the list's own C_GetFunctionList
 *   EXPORT_ALL                         every C_ function
 *   HEAP_TABLE (with EXPORT_GFL)       the table is made while running
 *   HEAP_300 (with EXPORT_GFL and GI)  a fixed 2.40 table; the 3.0 table is
 *                                      made while running, of other functions
 *   VENDOR_LIST (with EXPORT_GFL)      a fixed list under a vendor's name, of
 *                                      other functions
 *   FORWARD (with EXPORT_GFL)          the table leads into another library
 *   BACKEND                            that other library (b_ names)
 * Every function answers CKR_OK and nothing else.
 */
#include <stdlib.h>
#include <string.h>

typedef unsigned long ck_ulong;
typedef ck_ulong (*ck_fn)(void);
struct version { unsigned char major, minor; };
struct table_240 { struct version version; ck_fn entry[68]; };
struct table_300 { struct version version; ck_fn entry[92]; };
struct interface { const char *name; void *table; ck_ulong flags; };

#define EXPORTED __attribute__((visibility("default")))

/* The standard order of the function list; the 3.0 additions are last. */
#define FUNCTIONS_240(X) \
    X(Initialize) X(Finalize) X(GetInfo) X(GetFunctionList) X(GetSlotList) \
    X(GetSlotInfo) X(GetTokenInfo) X(GetMechanismList) X(GetMechanismInfo) \
    X(InitToken) X(InitPIN) X(SetPIN) X(OpenSession) X(CloseSession) \
    X(CloseAllSessions) X(GetSessionInfo) X(GetOperationState) \
    X(SetOperationState) X(Login) X(Logout) X(CreateObject) X(CopyObject) \
    X(DestroyObject) X(GetObjectSize) X(GetAttributeValue) \
    X(SetAttributeValue) X(FindObjectsInit) X(FindObjects) \
    X(FindObjectsFinal) X(EncryptInit) X(Encrypt) X(EncryptUpdate) \
    X(EncryptFinal) X(DecryptInit) X(Decrypt) X(DecryptUpdate) \
    X(DecryptFinal) X(DigestInit) X(Digest) X(DigestUpdate) X(DigestKey) \
    X(DigestFinal) X(SignInit) X(Sign) X(SignUpdate) X(SignFinal) \
    X(SignRecoverInit) X(SignRecover) X(VerifyInit) X(Verify) \
    X(VerifyUpdate) X(VerifyFinal) X(VerifyRecoverInit) X(VerifyRecover) \
    X(DigestEncryptUpdate) X(DecryptDigestUpdate) X(SignEncryptUpdate) \
    X(DecryptVerifyUpdate) X(GenerateKey) X(GenerateKeyPair) X(WrapKey) \
    X(UnwrapKey) X(DeriveKey) X(SeedRandom) X(GenerateRandom) \
    X(GetFunctionStatus) X(CancelFunction) X(WaitForSlotEvent)
#define FUNCTIONS_300(X) \
    X(GetInterfaceList) X(GetInterface) X(LoginUser) X(SessionCancel) \
    X(MessageEncryptInit) X(EncryptMessage) X(EncryptMessageBegin) \
    X(EncryptMessageNext) X(MessageEncryptFinal) X(MessageDecryptInit) \
    X(DecryptMessage) X(DecryptMessageBegin) X(DecryptMessageNext) \
    X(MessageDecryptFinal) X(MessageSignInit) X(SignMessage) \
    X(SignMessageBegin) X(SignMessageNext) X(MessageSignFinal) \
    X(MessageVerifyInit) X(VerifyMessage) X(VerifyMessageBegin) \
    X(VerifyMessageNext) X(MessageVerifyFinal)

#define ID(name) ID_##name,
enum { FUNCTIONS_240(ID) FUNCTIONS_300(ID) ID_COUNT };

/* Each body differs, so that no two functions share an address. */
static volatile ck_ulong last_called;

#ifdef BACKEND
#define BODY(name) EXPORTED ck_ulong b_##name(void) { last_called = ID_##name; return 0; }
FUNCTIONS_240(BODY)
FUNCTIONS_300(BODY)
#else

#define HIDDEN __attribute__((visibility("hidden")))
#ifdef EXPORT_ALL
#define VISIBLE EXPORTED
#else
#define VISIBLE HIDDEN
#endif
#if defined(EXPORT_ALL) || defined(EXPORT_GFL)
#define VISIBLE_GFL EXPORTED
#else
#define VISIBLE_GFL HIDDEN
#endif
#if defined(EXPORT_ALL) || defined(EXPORT_GI)
#define VISIBLE_GI EXPORTED
#else
#define VISIBLE_GI HIDDEN
#endif
#if defined(EXPORT_ALL) || defined(EXPORT_GIL)
#define VISIBLE_GIL EXPORTED
#else
#define VISIBLE_GIL HIDDEN
#endif

VISIBLE_GFL ck_ulong C_GetFunctionList(struct table_240 **out);
VISIBLE_GI ck_ulong C_GetInterface(const char *name, struct version *version,
                                   struct interface **out, ck_ulong flags);
VISIBLE_GIL ck_ulong C_GetInterfaceList(struct interface *out, ck_ulong *count);
VISIBLE ck_ulong C_GetSlotList(unsigned char present, ck_ulong *slots, ck_ulong *count);
VISIBLE ck_ulong C_GetInfo(unsigned char *info);

#define PLAIN(name) VISIBLE ck_ulong C_##name(void) { last_called = ID_##name; return 0; }
#define PLAIN_240(X) \
    X(Initialize) X(Finalize) \
    X(GetSlotInfo) X(GetTokenInfo) X(GetMechanismList) X(GetMechanismInfo) \
    X(InitToken) X(InitPIN) X(SetPIN) X(OpenSession) X(CloseSession) \
    X(CloseAllSessions) X(GetSessionInfo) X(GetOperationState) \
    X(SetOperationState) X(Login) X(Logout) X(CreateObject) X(CopyObject) \
    X(DestroyObject) X(GetObjectSize) X(GetAttributeValue) \
    X(SetAttributeValue) X(FindObjectsInit) X(FindObjects) \
    X(FindObjectsFinal) X(EncryptInit) X(Encrypt) X(EncryptUpdate) \
    X(EncryptFinal) X(DecryptInit) X(Decrypt) X(DecryptUpdate) \
    X(DecryptFinal) X(DigestInit) X(Digest) X(DigestUpdate) X(DigestKey) \
    X(DigestFinal) X(SignInit) X(Sign) X(SignUpdate) X(SignFinal) \
    X(SignRecoverInit) X(SignRecover) X(VerifyInit) X(Verify) \
    X(VerifyUpdate) X(VerifyFinal) X(VerifyRecoverInit) X(VerifyRecover) \
    X(DigestEncryptUpdate) X(DecryptDigestUpdate) X(SignEncryptUpdate) \
    X(DecryptVerifyUpdate) X(GenerateKey) X(GenerateKeyPair) X(WrapKey) \
    X(UnwrapKey) X(DeriveKey) X(SeedRandom) X(GenerateRandom) \
    X(GetFunctionStatus) X(CancelFunction) X(WaitForSlotEvent)
PLAIN_240(PLAIN)
#define PLAIN_300(X) \
    X(LoginUser) X(SessionCancel) \
    X(MessageEncryptInit) X(EncryptMessage) X(EncryptMessageBegin) \
    X(EncryptMessageNext) X(MessageEncryptFinal) X(MessageDecryptInit) \
    X(DecryptMessage) X(DecryptMessageBegin) X(DecryptMessageNext) \
    X(MessageDecryptFinal) X(MessageSignInit) X(SignMessage) \
    X(SignMessageBegin) X(SignMessageNext) X(MessageSignFinal) \
    X(MessageVerifyInit) X(VerifyMessage) X(VerifyMessageBegin) \
    X(VerifyMessageNext) X(MessageVerifyFinal)
PLAIN_300(PLAIN)

VISIBLE ck_ulong C_GetInfo(unsigned char *info)
{
    last_called = ID_GetInfo;
    if (info)
        memset(info, 0, 8);
    return 0;
}

VISIBLE ck_ulong C_GetSlotList(unsigned char present, ck_ulong *slots, ck_ulong *count)
{
    (void)present;
    (void)slots;
    last_called = ID_GetSlotList;
    *count = 0;
    return 0;
}

#ifdef FORWARD
#define DECLARE(name) extern ck_ulong b_##name(void);
FUNCTIONS_240(DECLARE)
FUNCTIONS_300(DECLARE)
/* C_GetFunctionList stays here; the rest is in the other library. */
#define TARGET(name) b_##name,
#define TABLE_240 \
    { FUNCTIONS_240(TARGET) }
#define TABLE_300 \
    { FUNCTIONS_240(TARGET) FUNCTIONS_300(TARGET) }
#else
#define TARGET(name) (ck_fn)C_##name,
#define TABLE_240 \
    { FUNCTIONS_240(TARGET) }
#define TABLE_300 \
    { FUNCTIONS_240(TARGET) FUNCTIONS_300(TARGET) }
#endif

#ifndef HEAP_TABLE
static struct table_240 table_240 = { { 2, 40 }, TABLE_240 };
#ifndef HEAP_300
static struct table_300 table_300 = { { 3, 0 }, TABLE_300 };
#endif
static struct table_240 *get_240(void) { return &table_240; }
#ifndef HEAP_300
static struct table_300 *get_300(void) { return &table_300; }
#else
#define OTHER(name) HIDDEN ck_ulong r_##name(void) { last_called = ID_##name; return 0; }
FUNCTIONS_240(OTHER)
FUNCTIONS_300(OTHER)
#define FILL_OTHER(name) t->entry[ID_##name] = (ck_fn)r_##name;
static struct table_300 *get_300(void)
{
    static struct table_300 *t;
    if (!t) {
        t = calloc(1, sizeof *t);
        t->version.major = 3;
        FUNCTIONS_240(FILL_OTHER)
        FUNCTIONS_300(FILL_OTHER)
    }
    return t;
}
#endif
#else
/* Filled entry by entry from addresses that only the running program knows. */
#define FILL(name) t->entry[ID_##name] = (ck_fn)C_##name;
static struct table_240 *get_240(void)
{
    static struct table_240 *t;
    if (!t) {
        t = calloc(1, sizeof *t);
        t->version.major = 2;
        t->version.minor = 40;
        FUNCTIONS_240(FILL)
    }
    return t;
}
static struct table_300 *get_300(void)
{
    static struct table_300 *t;
    if (!t) {
        t = calloc(1, sizeof *t);
        t->version.major = 3;
        FUNCTIONS_240(FILL)
        FUNCTIONS_300(FILL)
    }
    return t;
}
#endif

#ifdef VENDOR_LIST
#define OWN(name) HIDDEN ck_ulong v_##name(void) { last_called = ID_##name; return 0; }
FUNCTIONS_240(OWN)
#define OWN_TARGET(name) v_##name,
static struct table_240 vendor_table = { { 2, 40 }, { FUNCTIONS_240(OWN_TARGET) } };
__attribute__((used)) static struct interface vendor_list[] = {
    { "Vendor list", &vendor_table, 0 },
};
#endif

VISIBLE_GFL ck_ulong C_GetFunctionList(struct table_240 **out)
{
    last_called = ID_GetFunctionList;
    *out = get_240();
    return 0;
}

VISIBLE_GI ck_ulong C_GetInterface(const char *name, struct version *version,
                                struct interface **out, ck_ulong flags)
{
    static struct interface found = { "PKCS 11", 0, 0 };
    (void)name;
    (void)version;
    (void)flags;
    last_called = ID_GetInterface;
    found.table = get_300();
    *out = &found;
    return 0;
}

VISIBLE_GIL ck_ulong C_GetInterfaceList(struct interface *out, ck_ulong *count)
{
    last_called = ID_GetInterfaceList;
    if (out && *count >= 1) {
        out[0].name = "PKCS 11";
        out[0].table = get_300();
        out[0].flags = 0;
    }
    *count = 1;
    return 0;
}

#ifdef NSS_ALIAS
EXPORTED ck_ulong NSC_GetFunctionList(struct table_240 **out)
    __attribute__((alias("C_GetFunctionList")));
#endif

#ifdef EXPORT_NSS
EXPORTED ck_ulong NSC_GetFunctionList(struct table_240 **out)
{
    return C_GetFunctionList(out);
}

EXPORTED ck_ulong FC_GetFunctionList(struct table_240 **out)
{
    return C_GetFunctionList(out);
}
#endif
#endif /* BACKEND */
