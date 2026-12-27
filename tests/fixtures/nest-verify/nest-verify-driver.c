/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* Nest-verify driver: scripted nested-verify calls over the fixture.
 *
 * Usage: nest-verify-driver PROVIDER SETTLE_MS N_VERIFY POST_MS
 *
 * dlopens the nest-verify fixture provider, takes its function table,
 * sleeps SETTLE_MS (self-settle: the mapping must be admitted before
 * the first call, or the calls shed like any short-lived caller),
 * then runs one scripted batch: C_Initialize, slot scan, session,
 * login, find of key id 01:02, then N_VERIFY (C_VerifyRecoverInit +
 * C_VerifyRecover) pairs over a 256-byte signature (the RSA-2048
 * length evidence), then through the provider's PKCS#11 3.2
 * interface (C_GetInterface "PKCS 11" 3.2) N_VERIFY single-part
 * verifies (C_VerifySignatureInit + C_VerifySignature) and N_VERIFY
 * multi-part verifies (C_VerifySignatureInit + C_VerifySignatureUpdate
 * + C_VerifySignatureFinal) over the same signature (the Firefox NSS
 * shape), logout, close, finalize. Prints one LEDGER line naming
 * every issued call count, sleeps POST_MS for observation flush,
 * and exits.
 *
 * The PIN is a fixed dummy: the fixture accepts anything and there is
 * no real credential. Exit 0 on a verified batch, 1 when a PKCS#11
 * call fails, 2 on usage/setup failure. LP64 only.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Minimal PKCS#11 ABI subset (cryptoki 2.x/3.x LP64). Only the table
 * prefix through C_VerifyRecover is typed; ordinals match the pinned
 * catalog (see nest-verify-provider.c). Own block: the driver table is cut after C_VerifyRecover. */
typedef unsigned long CK_ULONG;
typedef unsigned char CK_BYTE;
typedef CK_BYTE CK_CHAR;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_MECHANISM_TYPE;
typedef CK_ULONG CK_USER_TYPE;
typedef unsigned char CK_BBOOL;
typedef void *CK_VOID_PTR;
typedef CK_CHAR *CK_CHAR_PTR;
typedef CK_BYTE *CK_BYTE_PTR;
typedef CK_ULONG *CK_ULONG_PTR;
typedef struct CK_VERSION {
    CK_BYTE major;
    CK_BYTE minor;
} CK_VERSION;
typedef struct CK_MECHANISM {
    CK_MECHANISM_TYPE mechanism;
    CK_VOID_PTR pParameter;
    CK_ULONG ulParameterLen;
} CK_MECHANISM;
typedef struct CK_ATTRIBUTE {
    CK_ULONG type;
    CK_VOID_PTR pValue;
    CK_ULONG ulValueLen;
} CK_ATTRIBUTE;
typedef struct CK_FUNCTION_LIST CK_FUNCTION_LIST;
typedef CK_FUNCTION_LIST **CK_FUNCTION_LIST_PTR_PTR;
typedef CK_RV (*CK_C_GetFunctionList)(CK_FUNCTION_LIST_PTR_PTR);
typedef CK_RV (*CK_GENERIC)(void);
typedef CK_ULONG CK_FLAGS;
typedef struct CK_INTERFACE {
    CK_CHAR *pInterfaceName;
    CK_VOID_PTR pFunctionList;
    CK_FLAGS flags;
} CK_INTERFACE;
typedef CK_RV (*CK_C_GetInterface)(CK_CHAR *, CK_VERSION *, CK_INTERFACE **,
                                   CK_FLAGS);
/* The 3.2 table as an ordinal-indexed pointer array (pinned catalog:
 * C_VerifySignatureInit 94 ... C_VerifySignatureFinal 97). */
#define TABLE_3_2_ENTRIES 104
typedef struct CK_FUNCTION_LIST_3_2 {
    CK_VERSION version;
    void *functions[TABLE_3_2_ENTRIES];
} CK_FUNCTION_LIST_3_2;
typedef CK_RV (*VerifySignatureInitFn)(CK_SESSION_HANDLE, void *,
                                       CK_OBJECT_HANDLE, CK_BYTE_PTR,
                                       CK_ULONG);
typedef CK_RV (*VerifySignatureFn)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
typedef CK_RV (*VerifySignatureUpdateFn)(CK_SESSION_HANDLE, CK_BYTE_PTR,
                                         CK_ULONG);
typedef CK_RV (*VerifySignatureFinalFn)(CK_SESSION_HANDLE);

#define CKR_OK 0UL
#define CKU_USER 1UL
#define CKF_RW_SESSION 0x00000002UL
#define CKF_SERIAL_SESSION 0x00000004UL
#define CKO_PRIVATE_KEY 0x00000003UL
#define CKA_CLASS 0x00000000UL
#define CKA_ID 0x00000102UL
#define CKM_SHA256_RSA_PKCS 0x00000040UL

#define SIG_LEN 256UL
#define EXPECTED_RECOVERED_LEN 32UL

struct CK_FUNCTION_LIST {
    CK_VERSION version;
    CK_RV (*C_Initialize)(CK_VOID_PTR);
    CK_RV (*C_Finalize)(CK_VOID_PTR);
    CK_RV (*C_GetInfo)(void *);
    CK_RV (*C_GetFunctionList)(CK_FUNCTION_LIST_PTR_PTR);
    CK_RV (*C_GetSlotList)(CK_BBOOL, CK_SLOT_ID *, CK_ULONG_PTR);
    CK_RV (*C_GetSlotInfo)(CK_SLOT_ID, void *);
    CK_RV (*C_GetTokenInfo)(CK_SLOT_ID, void *);
    CK_RV (*C_GetMechanismList)(CK_SLOT_ID, CK_MECHANISM_TYPE *,
                                CK_ULONG_PTR);
    CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID, CK_MECHANISM_TYPE, void *);
    CK_GENERIC t09_init_token;
    CK_GENERIC t10_init_pin;
    CK_GENERIC t11_set_pin;
    CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_ULONG, CK_VOID_PTR, CK_VOID_PTR,
                           void *);
    CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
    CK_GENERIC t14_close_all_sessions;
    CK_GENERIC t15_get_session_info;
    CK_GENERIC t16_get_operation_state;
    CK_GENERIC t17_set_operation_state;
    CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_USER_TYPE, CK_CHAR_PTR, CK_ULONG);
    CK_RV (*C_Logout)(CK_SESSION_HANDLE);
    CK_GENERIC t20_create_object;
    CK_GENERIC t21_copy_object;
    CK_GENERIC t22_destroy_object;
    CK_GENERIC t23_get_object_size;
    CK_GENERIC t24_get_attribute_value;
    CK_GENERIC t25_set_attribute_value;
    CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
    CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE *, CK_ULONG,
                           CK_ULONG_PTR);
    CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
    CK_GENERIC t29_encrypt_init;
    CK_GENERIC t30_encrypt;
    CK_GENERIC t31_encrypt_update;
    CK_GENERIC t32_encrypt_final;
    CK_GENERIC t33_decrypt_init;
    CK_GENERIC t34_decrypt;
    CK_GENERIC t35_decrypt_update;
    CK_GENERIC t36_decrypt_final;
    CK_GENERIC t37_digest_init;
    CK_GENERIC t38_digest;
    CK_GENERIC t39_digest_update;
    CK_GENERIC t40_digest_key;
    CK_GENERIC t41_digest_final;
    CK_GENERIC t42_sign_init;
    CK_GENERIC t43_sign;
    CK_GENERIC t44_sign_update;
    CK_GENERIC t45_sign_final;
    CK_GENERIC t46_sign_recover_init;
    CK_GENERIC t47_sign_recover;
    CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE, CK_MECHANISM *,
                          CK_OBJECT_HANDLE);
    CK_RV (*C_Verify)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR,
                      CK_ULONG);
    CK_GENERIC t50_verify_update;
    CK_GENERIC t51_verify_final;
    CK_RV (*C_VerifyRecoverInit)(CK_SESSION_HANDLE, CK_MECHANISM *,
                                 CK_OBJECT_HANDLE);
    CK_RV (*C_VerifyRecover)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG,
                             CK_BYTE_PTR, CK_ULONG_PTR);
};

static unsigned long parse_bounded(const char *text, unsigned long max,
                                   const char *what) {
    char *end = NULL;
    unsigned long value;
    if (text == NULL || *text == '\0') {
        fprintf(stderr, "nest-verify-driver: %s is empty\n", what);
        exit(2);
    }
    value = strtoul(text, &end, 10);
    if (*end != '\0' || value > max) {
        fprintf(stderr, "nest-verify-driver: %s out of range\n", what);
        exit(2);
    }
    return value;
}

int main(int argc, char **argv) {
    const char *provider = NULL;
    unsigned long settle_ms = 0, n_verify = 0, post_ms = 0;
    void *handle = NULL;
    CK_C_GetFunctionList get_list = NULL;
    CK_C_GetInterface get_interface = NULL;
    CK_FUNCTION_LIST *fl = NULL;
    CK_INTERFACE *iface = NULL;
    CK_VERSION want_3_2 = {3, 2};
    CK_FUNCTION_LIST_3_2 *fl32 = NULL;
    VerifySignatureInitFn verify_signature_init = NULL;
    VerifySignatureFn verify_signature = NULL;
    VerifySignatureUpdateFn verify_signature_update = NULL;
    VerifySignatureFinalFn verify_signature_final = NULL;
    CK_BYTE data[32];
    CK_ULONG slot_count = 0;
    CK_SLOT_ID *slots = NULL;
    CK_SESSION_HANDLE session = 0;
    CK_BYTE key_id[2] = {0x01, 0x02};
    CK_ULONG klass = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl[2] = {
        {CKA_CLASS, &klass, sizeof(klass)},
        {CKA_ID, key_id, sizeof(key_id)},
    };
    CK_OBJECT_HANDLE key = 0;
    CK_ULONG found = 0;
    CK_MECHANISM mech = {CKM_SHA256_RSA_PKCS, NULL, 0};
    CK_BYTE sig[SIG_LEN];
    CK_BYTE recovered[512];
    unsigned long i = 0;
    CK_RV rv = CKR_OK;
#define CHECK(call, what)                                                  \
    do {                                                                   \
        rv = (call);                                                       \
        if (rv != CKR_OK) {                                                \
            fprintf(stderr, "nest-verify-driver: %s failed rv=0x%lx\n",     \
                    what, (unsigned long)rv);                              \
            return 1;                                                      \
        }                                                                  \
    } while (0)

    if (argc != 5) {
        fprintf(stderr, "usage: %s PROVIDER SETTLE_MS N_VERIFY POST_MS\n",
                argc > 0 ? argv[0] : "nest-verify-driver");
        return 2;
    }
    provider = argv[1];
    settle_ms = parse_bounded(argv[2], 60000, "SETTLE_MS");
    n_verify = parse_bounded(argv[3], 1000, "N_VERIFY");
    post_ms = parse_bounded(argv[4], 60000, "POST_MS");
    if (n_verify == 0) {
        fprintf(stderr, "nest-verify-driver: N_VERIFY must be at least 1\n");
        return 2;
    }
    handle = dlopen(provider, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "nest-verify-driver: cannot open provider: %s\n",
                dlerror());
        return 2;
    }
    get_list = (CK_C_GetFunctionList)dlsym(handle, "C_GetFunctionList");
    if (get_list == NULL || get_list(&fl) != CKR_OK || fl == NULL) {
        fprintf(stderr, "nest-verify-driver: C_GetFunctionList failed\n");
        return 2;
    }
    if (fl->C_VerifyRecover == NULL || fl->C_VerifyRecoverInit == NULL) {
        fprintf(stderr, "nest-verify-driver: provider lacks the verify "
                "surface\n");
        return 2;
    }
    get_interface = (CK_C_GetInterface)dlsym(handle, "C_GetInterface");
    if (get_interface == NULL ||
        get_interface((CK_CHAR *)"PKCS 11", &want_3_2, &iface, 0) != CKR_OK ||
        iface == NULL || iface->pFunctionList == NULL) {
        fprintf(stderr, "nest-verify-driver: no PKCS 11 3.2 interface\n");
        return 2;
    }
    fl32 = (CK_FUNCTION_LIST_3_2 *)iface->pFunctionList;
    if (fl32->version.major != 3 || fl32->version.minor != 2) {
        fprintf(stderr, "nest-verify-driver: interface is not 3.2\n");
        return 2;
    }
    verify_signature_init = (VerifySignatureInitFn)fl32->functions[94];
    verify_signature = (VerifySignatureFn)fl32->functions[95];
    verify_signature_update = (VerifySignatureUpdateFn)fl32->functions[96];
    verify_signature_final = (VerifySignatureFinalFn)fl32->functions[97];
    if (verify_signature_init == NULL || verify_signature == NULL ||
        verify_signature_update == NULL || verify_signature_final == NULL) {
        fprintf(stderr, "nest-verify-driver: provider lacks the 3.2 "
                "VerifySignature surface\n");
        return 2;
    }
    if (settle_ms > 0) {
        usleep(settle_ms * 1000);
    }
    CHECK(fl->C_Initialize(NULL), "C_Initialize");
    CHECK(fl->C_GetSlotList(1, NULL, &slot_count), "C_GetSlotList(count)");
    if (slot_count == 0) {
        fprintf(stderr, "nest-verify-driver: no token slot\n");
        return 1;
    }
    slots = calloc(slot_count, sizeof(*slots));
    if (slots == NULL) {
        return 2;
    }
    CHECK(fl->C_GetSlotList(1, slots, &slot_count), "C_GetSlotList");
    CHECK(fl->C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION,
                            NULL, NULL, &session),
          "C_OpenSession");
    free(slots);
    slots = NULL;
    CHECK(fl->C_Login(session, CKU_USER, (CK_CHAR_PTR) "0000", 4), "C_Login");
    CHECK(fl->C_FindObjectsInit(session, tmpl, 2), "C_FindObjectsInit");
    CHECK(fl->C_FindObjects(session, &key, 1, &found), "C_FindObjects");
    CHECK(fl->C_FindObjectsFinal(session), "C_FindObjectsFinal");
    if (found == 0) {
        fprintf(stderr, "nest-verify-driver: key id 0102 not found\n");
        return 1;
    }
    memset(sig, 0xA5, sizeof(sig));
    /* One Init per C_VerifyRecover: PKCS#11 single-part operations end
     * at their terminal call, so a second recover without a fresh Init
     * is an orphan terminal, not a completed operation. */
    for (i = 0; i < n_verify; i++) {
        CK_ULONG recovered_len = sizeof(recovered);
        memset(recovered, 0, sizeof(recovered));
        CHECK(fl->C_VerifyRecoverInit(session, &mech, key),
              "C_VerifyRecoverInit");
        CHECK(fl->C_VerifyRecover(session, sig, SIG_LEN, recovered,
                                  &recovered_len),
              "C_VerifyRecover");
        if (recovered_len != EXPECTED_RECOVERED_LEN) {
            fprintf(stderr, "nest-verify-driver: recovered length %lu, "
                    "want %lu\n", (unsigned long)recovered_len,
                    (unsigned long)EXPECTED_RECOVERED_LEN);
            return 1;
        }
    }
    memset(data, 0x5A, sizeof(data));
    for (i = 0; i < n_verify; i++) {
        CHECK(verify_signature_init(session, &mech, key, sig, SIG_LEN),
              "C_VerifySignatureInit");
        CHECK(verify_signature(session, data, sizeof(data)),
              "C_VerifySignature");
    }
    for (i = 0; i < n_verify; i++) {
        CHECK(verify_signature_init(session, &mech, key, sig, SIG_LEN),
              "C_VerifySignatureInit");
        CHECK(verify_signature_update(session, data, sizeof(data)),
              "C_VerifySignatureUpdate");
        CHECK(verify_signature_final(session), "C_VerifySignatureFinal");
    }
    CHECK(fl->C_Logout(session), "C_Logout");
    CHECK(fl->C_CloseSession(session), "C_CloseSession");
    CHECK(fl->C_Finalize(NULL), "C_Finalize");
    /* Every call that is not made from inside another provider call. Of
     * the two C_GetFunctionList calls one is this program's and one is the
     * fixture provider's own while it loads. */
    printf("LEDGER get_function_list=2 get_interface=1 "
           "init=1 slots=2 open=1 login=1 find_init=1 find=1 "
           "find_fini=1 verify_recover_init=%lu verify_recover=%lu "
           "verify_signature_init=%lu verify_signature=%lu "
           "verify_signature_update=%lu verify_signature_final=%lu "
           "logout=1 close=1 fini=1\n", n_verify, n_verify, 2 * n_verify,
           n_verify, n_verify, n_verify);
    printf("DRIVER pid=%ld\n", (long)getpid());
    fflush(stdout);
    if (post_ms > 0) {
        usleep(post_ms * 1000);
    }
    return 0;
}
