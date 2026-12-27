/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* Nest-verify fixture provider: verify terminals nesting C_Verify*.
 *
 * Synthetic PKCS#11 module for scripts/ci/nest-verify-keysize.sh. It
 * reproduces the Firefox NSS live shape without a browser: the
 * application verifies through the PKCS#11 3.2 interface
 * (C_VerifySignatureInit + C_VerifySignature, or + Update + Final),
 * whose terminals carry no length position, and the provider
 * implements them by calling its own exported C_Verify /
 * C_VerifyUpdate / C_VerifyFinal (the signature-length scalar at arg
 * 4 / arg 2, like softokn's inner NSC_Verify*), passing the
 * 256-byte signature given at init through. A second shape,
 * C_VerifyRecover over the same exported C_Verify, is a kindless
 * outer that is not a relay outer. The observer hooks every address,
 * so each inner nests under its outer in one thread.
 *
 * Correct behavior: every inner folds at its outer (exact
 * count-once: one application call each). The 3.2 terminals complete
 * the verify row sized RSA-2048 exactly once per call, through the
 * length relay (the suppressed inner's scalar moves to the outer's
 * completion); C_VerifyRecover completes unsized (no relay). A
 * doubled verify completion would mean the inner counted as a second
 * application call.
 *
 * No real crypto: every call returns CKR_OK with canned handles
 * (session 1, key 0x100) and 32 canned recovered bytes. Single
 * session, single flight, single-threaded driver; globals hold the
 * find cursor and the last init. Not a PKCS#11 implementation.
 *
 * C_GetFunctionList serves the 2.40 table; C_GetInterfaceList and
 * C_GetInterface serve the one 3.2 interface ("PKCS 11", flags 0)
 * whose 104-entry table adds the 3.0 interface pair and the 3.2
 * VerifySignature quartet.
 *
 * Build (also the cell script's build line):
 *   gcc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared \
 *       -o nest-verify-provider.so nest-verify-provider.c
 * LP64 only.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Minimal PKCS#11 ABI subset (cryptoki 2.x/3.x LP64). Table order is
 * the pinned catalog (crates/discover/tests/fixture/
 * legacy3x_provider.c): C_Initialize 0 ... C_VerifyInit 48, C_Verify
 * 49, C_VerifyFinal 51, C_VerifyRecoverInit 52, C_VerifyRecover 53.
 * Own block: the provider table spans all 68 entries with a generic tail, unlike the cut driver table.
 */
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

#define CKR_OK 0UL
#define CKR_SLOT_ID_INVALID 0x00000003UL
#define CKR_SESSION_HANDLE_INVALID 0x000000B3UL
#define CKR_ARGUMENTS_BAD 0x00000007UL
#define CKR_BUFFER_TOO_SMALL 0x00000150UL
#define CKR_OPERATION_NOT_INITIALIZED 0x00000091UL
#define CKR_FUNCTION_NOT_SUPPORTED 0x00000054UL

#define CK_TRUE 1
#define SLOT_ID 1UL
#define SESSION_HANDLE 1UL
#define KEY_HANDLE 0x100UL
#define RECOVERED_LEN 32UL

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
    CK_RV (*C_VerifyUpdate)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
    CK_RV (*C_VerifyFinal)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG);
    CK_RV (*C_VerifyRecoverInit)(CK_SESSION_HANDLE, CK_MECHANISM *,
                                 CK_OBJECT_HANDLE);
    CK_RV (*C_VerifyRecover)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG,
                             CK_BYTE_PTR, CK_ULONG_PTR);
    CK_GENERIC t54_digest_encrypt_update;
    CK_GENERIC t55_decrypt_digest_update;
    CK_GENERIC t56_sign_encrypt_update;
    CK_GENERIC t57_decrypt_verify_update;
    CK_GENERIC t58_generate_key;
    CK_GENERIC t59_generate_key_pair;
    CK_GENERIC t60_wrap_key;
    CK_GENERIC t61_unwrap_key;
    CK_GENERIC t62_derive_key;
    CK_GENERIC t63_seed_random;
    CK_GENERIC t64_generate_random;
    CK_GENERIC t65_get_function_status;
    CK_GENERIC t66_cancel_function;
    CK_RV (*C_WaitForSlotEvent)(CK_ULONG, CK_SLOT_ID *, CK_VOID_PTR);
};

/* Single-flight fixture state. */
static int g_find_open = 0;
static int g_find_spent = 0;
/* The 3.2 VerifySignature operation: the signature given at init. */
#define MAX_SIG_LEN 512UL
static int g_sig_open = 0;
static CK_BYTE g_sig[MAX_SIG_LEN];
static CK_ULONG g_sig_len = 0;

/* Forget the consumed signature after the inner verify returns. The
 * store after the call also keeps every terminal an ordinary call
 * (never a sibling jump), like NSS: the inner nests in the outer's
 * frame. */
static void drop_signature(void) {
    *(volatile CK_ULONG *)&g_sig_len = 0;
}

CK_RV C_Initialize(CK_VOID_PTR init_args) {
    (void)init_args;
    return CKR_OK;
}

CK_RV C_Finalize(CK_VOID_PTR reserved) {
    (void)reserved;
    return CKR_OK;
}

CK_RV C_GetInfo(void *info) {
    /* CK_INFO LP64: version(2) manufacturerID[32] flags(8) description[32]
     * version(2); zeroed, then the two text fields at offsets 2 and 48. */
    CK_BYTE *out = (CK_BYTE *)info;
    if (out == NULL) {
        return CKR_OK;
    }
    memset(out, 0, 82);
    memcpy(out + 2, "p11scope fixture", 16);
    memcpy(out + 48, "nest-verify fixture provider v1", 29);
    return CKR_OK;
}

CK_RV C_GetSlotList(CK_BBOOL token_present, CK_SLOT_ID *slot_list,
                    CK_ULONG_PTR count) {
    (void)token_present;
    if (count == NULL) {
        return CKR_OK;
    }
    if (slot_list == NULL) {
        *count = 1;
        return CKR_OK;
    }
    if (*count < 1) {
        *count = 1;
        return CKR_OK;
    }
    slot_list[0] = SLOT_ID;
    *count = 1;
    return CKR_OK;
}

CK_RV C_GetSlotInfo(CK_SLOT_ID slot_id, void *info) {
    if (slot_id != SLOT_ID) {
        return CKR_SLOT_ID_INVALID;
    }
    if (info != NULL) {
        memset(info, 0, 112); /* sizeof(CK_SLOT_INFO) LP64 */
    }
    return CKR_OK;
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slot_id, void *info) {
    if (slot_id != SLOT_ID) {
        return CKR_SLOT_ID_INVALID;
    }
    if (info != NULL) {
        memset(info, 0, 224); /* sizeof(CK_TOKEN_INFO) LP64 */
    }
    return CKR_OK;
}

CK_RV C_GetMechanismList(CK_SLOT_ID slot_id, CK_MECHANISM_TYPE *mech_list,
                         CK_ULONG_PTR count) {
    if (slot_id != SLOT_ID) {
        return CKR_SLOT_ID_INVALID;
    }
    if (count == NULL) {
        return CKR_OK;
    }
    if (mech_list == NULL) {
        *count = 1;
        return CKR_OK;
    }
    if (*count < 1) {
        *count = 1;
        return CKR_OK;
    }
    mech_list[0] = 0x00000040UL; /* CKM_SHA256_RSA_PKCS */
    *count = 1;
    return CKR_OK;
}

CK_RV C_GetMechanismInfo(CK_SLOT_ID slot_id, CK_MECHANISM_TYPE mech,
                         void *info) {
    (void)mech;
    if (slot_id != SLOT_ID) {
        return CKR_SLOT_ID_INVALID;
    }
    if (info != NULL) {
        memset(info, 0, 24);
    }
    return CKR_OK;
}

CK_RV C_OpenSession(CK_SLOT_ID slot_id, CK_ULONG flags, CK_VOID_PTR app,
                    CK_VOID_PTR notify, void *session) {
    (void)flags;
    (void)app;
    (void)notify;
    if (slot_id != SLOT_ID) {
        return CKR_SLOT_ID_INVALID;
    }
    if (session != NULL) {
        *(CK_SESSION_HANDLE *)session = SESSION_HANDLE;
    }
    return CKR_OK;
}

CK_RV C_CloseSession(CK_SESSION_HANDLE session) {
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

CK_RV C_Login(CK_SESSION_HANDLE session, CK_USER_TYPE user_type,
              CK_CHAR_PTR pin, CK_ULONG pin_len) {
    (void)user_type;
    (void)pin;
    (void)pin_len;
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

CK_RV C_Logout(CK_SESSION_HANDLE session) {
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

/* Seed anchor surface: the cell's gated seed
 * (tests/fixtures/public-cli/gated.c) resolves C_DigestInit,
 * C_Digest and C_GenerateRandom in this table before READY and
 * never calls them (zero iterations). Never supported. */
CK_RV C_DigestInit(void) { return CKR_FUNCTION_NOT_SUPPORTED; }

CK_RV C_Digest(void) { return CKR_FUNCTION_NOT_SUPPORTED; }

CK_RV C_GenerateRandom(void) { return CKR_FUNCTION_NOT_SUPPORTED; }

CK_RV C_FindObjectsInit(CK_SESSION_HANDLE session, CK_ATTRIBUTE *templ,
                        CK_ULONG count) {
    (void)templ;
    (void)count;
    if (session != SESSION_HANDLE) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    g_find_open = 1;
    g_find_spent = 0;
    return CKR_OK;
}

CK_RV C_FindObjects(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE *objects,
                    CK_ULONG max_count, CK_ULONG_PTR count) {
    if (session != SESSION_HANDLE || !g_find_open) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (count == NULL) {
        return CKR_OK;
    }
    if (g_find_spent || max_count == 0) {
        *count = 0;
        return CKR_OK;
    }
    if (objects != NULL) {
        objects[0] = KEY_HANDLE;
    }
    *count = 1;
    g_find_spent = 1;
    return CKR_OK;
}

CK_RV C_FindObjectsFinal(CK_SESSION_HANDLE session) {
    if (session != SESSION_HANDLE) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    g_find_open = 0;
    return CKR_OK;
}

CK_RV C_VerifyInit(CK_SESSION_HANDLE session, CK_MECHANISM *mech,
                   CK_OBJECT_HANDLE key) {
    (void)mech;
    (void)key;
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

/* noinline: the cell script builds at -O2; the inner entry probe
 * must fire, so this body can never fold into C_VerifyRecover. */
__attribute__((noinline, used)) CK_RV
C_Verify(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG data_len,
         CK_BYTE_PTR signature, CK_ULONG signature_len) {
    /* Synthetic: no crypto. The 256-byte signature length is the
     * V-protocol evidence the observer reads from arg 4; the bytes
     * are never inspected. */
    (void)data;
    (void)data_len;
    (void)signature;
    (void)signature_len;
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

__attribute__((noinline, used)) CK_RV
C_VerifyUpdate(CK_SESSION_HANDLE session, CK_BYTE_PTR part, CK_ULONG part_len) {
    (void)part;
    (void)part_len;
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

/* The signature length at arg 2 is the multi-part V-protocol evidence. */
__attribute__((noinline, used)) CK_RV
C_VerifyFinal(CK_SESSION_HANDLE session, CK_BYTE_PTR signature,
              CK_ULONG signature_len) {
    (void)signature;
    (void)signature_len;
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

/* PKCS#11 3.2: the signature arrives at init; the terminals verify it
 * through this provider's own exported C_Verify / C_VerifyFinal. */
CK_RV C_VerifySignatureInit(CK_SESSION_HANDLE session, CK_MECHANISM *mech,
                            CK_OBJECT_HANDLE key, CK_BYTE_PTR signature,
                            CK_ULONG signature_len) {
    (void)mech;
    (void)key;
    if (session != SESSION_HANDLE) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (signature == NULL || signature_len > MAX_SIG_LEN) {
        return CKR_ARGUMENTS_BAD;
    }
    memcpy(g_sig, signature, signature_len);
    g_sig_len = signature_len;
    g_sig_open = 1;
    return CKR_OK;
}

__attribute__((noinline, used)) CK_RV
C_VerifySignature(CK_SESSION_HANDLE session, CK_BYTE_PTR data,
                  CK_ULONG data_len) {
    if (session != SESSION_HANDLE) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!g_sig_open) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    CK_RV rv;
    g_sig_open = 0;
    rv = C_Verify(session, data, data_len, g_sig, g_sig_len);
    drop_signature();
    return rv;
}

__attribute__((noinline, used)) CK_RV
C_VerifySignatureUpdate(CK_SESSION_HANDLE session, CK_BYTE_PTR part,
                        CK_ULONG part_len) {
    if (session != SESSION_HANDLE) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!g_sig_open) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    {
        CK_RV rv = C_VerifyUpdate(session, part, part_len);
        if (rv != CKR_OK) {
            g_sig_open = 0;
            drop_signature();
        }
        return rv;
    }
}

__attribute__((noinline, used)) CK_RV
C_VerifySignatureFinal(CK_SESSION_HANDLE session) {
    if (session != SESSION_HANDLE) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    if (!g_sig_open) {
        return CKR_OPERATION_NOT_INITIALIZED;
    }
    CK_RV rv;
    g_sig_open = 0;
    rv = C_VerifyFinal(session, g_sig, g_sig_len);
    drop_signature();
    return rv;
}

CK_RV C_VerifyRecoverInit(CK_SESSION_HANDLE session, CK_MECHANISM *mech,
                          CK_OBJECT_HANDLE key) {
    (void)mech;
    (void)key;
    return session == SESSION_HANDLE ? CKR_OK : CKR_SESSION_HANDLE_INVALID;
}

__attribute__((noinline, used)) CK_RV
C_VerifyRecover(CK_SESSION_HANDLE session, CK_BYTE_PTR signature,
                CK_ULONG signature_len, CK_BYTE_PTR data,
                CK_ULONG_PTR data_len) {
    /* The nesting shape: verify the same signature through this
     * provider's own exported C_Verify (one thread, one provider
     * object), then report canned recovered bytes. */
    static const CK_BYTE kRecovered[RECOVERED_LEN] = {
        0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
        0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
        0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
        0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
    };
    CK_RV rv;
    if (session != SESSION_HANDLE) {
        return CKR_SESSION_HANDLE_INVALID;
    }
    rv = C_Verify(session, (CK_BYTE_PTR)kRecovered, RECOVERED_LEN, signature,
                  signature_len);
    if (rv != CKR_OK) {
        return rv;
    }
    if (data == NULL || data_len == NULL) {
        return CKR_OK;
    }
    if (*data_len < RECOVERED_LEN) {
        *data_len = RECOVERED_LEN;
        return CKR_OK;
    }
    memcpy(data, kRecovered, RECOVERED_LEN);
    *data_len = RECOVERED_LEN;
    return CKR_OK;
}

CK_RV C_WaitForSlotEvent(CK_ULONG flags, CK_SLOT_ID *slot, CK_VOID_PTR rsv) {
    (void)flags;
    (void)slot;
    (void)rsv;
    return CKR_OK;
}

static CK_FUNCTION_LIST g_function_list = {
    .version = {2, 40},
    .C_Initialize = C_Initialize,
    .C_Finalize = C_Finalize,
    .C_GetInfo = C_GetInfo,
    .C_GetSlotList = C_GetSlotList,
    .C_GetSlotInfo = C_GetSlotInfo,
    .C_GetTokenInfo = C_GetTokenInfo,
    .C_GetMechanismList = C_GetMechanismList,
    .C_GetMechanismInfo = C_GetMechanismInfo,
    .C_OpenSession = C_OpenSession,
    .C_CloseSession = C_CloseSession,
    .C_Login = C_Login,
    .C_Logout = C_Logout,
    .C_FindObjectsInit = C_FindObjectsInit,
    .C_FindObjects = C_FindObjects,
    .C_FindObjectsFinal = C_FindObjectsFinal,
    .t37_digest_init = C_DigestInit,
    .t38_digest = C_Digest,
    .C_VerifyInit = C_VerifyInit,
    .C_Verify = C_Verify,
    .C_VerifyUpdate = C_VerifyUpdate,
    .C_VerifyFinal = C_VerifyFinal,
    .C_VerifyRecoverInit = C_VerifyRecoverInit,
    .C_VerifyRecover = C_VerifyRecover,
    .t64_generate_random = C_GenerateRandom,
    .C_WaitForSlotEvent = C_WaitForSlotEvent,
};

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR function_list) {
    if (function_list == NULL) {
        return CKR_OK;
    }
    g_function_list.C_GetFunctionList = C_GetFunctionList;
    *function_list = &g_function_list;
    return CKR_OK;
}

/* The 3.2 table: the 68 base entries (copied from the 2.40 table),
 * the 24 3.0 entries (only the interface pair set), the 12 3.2
 * entries (only the VerifySignature quartet set). Ordinals are the
 * pinned catalog's: C_GetInterfaceList 68, C_GetInterface 69,
 * C_VerifySignatureInit 94 ... C_VerifySignatureFinal 97. */
#define TABLE_3_2_ENTRIES 104
typedef struct CK_FUNCTION_LIST_3_2 {
    CK_VERSION version;
    void *functions[TABLE_3_2_ENTRIES];
} CK_FUNCTION_LIST_3_2;

static CK_FUNCTION_LIST_3_2 g_function_list_3_2;
static CK_CHAR g_interface_name[] = "PKCS 11";
static CK_INTERFACE g_interface;

CK_RV C_GetInterfaceList(CK_INTERFACE *list, CK_ULONG_PTR count);
CK_RV C_GetInterface(CK_CHAR *name, CK_VERSION *version,
                     CK_INTERFACE **out, CK_FLAGS flags);

static void fill_interface(void) {
    CK_FUNCTION_LIST *legacy = NULL;
    (void)C_GetFunctionList(&legacy);
    memcpy(g_function_list_3_2.functions, (CK_BYTE *)legacy +
           offsetof(CK_FUNCTION_LIST, C_Initialize), 68 * sizeof(void *));
    g_function_list_3_2.version.major = 3;
    g_function_list_3_2.version.minor = 2;
    g_function_list_3_2.functions[68] = (void *)C_GetInterfaceList;
    g_function_list_3_2.functions[69] = (void *)C_GetInterface;
    g_function_list_3_2.functions[94] = (void *)C_VerifySignatureInit;
    g_function_list_3_2.functions[95] = (void *)C_VerifySignature;
    g_function_list_3_2.functions[96] = (void *)C_VerifySignatureUpdate;
    g_function_list_3_2.functions[97] = (void *)C_VerifySignatureFinal;
    g_interface.pInterfaceName = g_interface_name;
    g_interface.pFunctionList = &g_function_list_3_2;
    g_interface.flags = 0;
}

/* Both tables are complete from load on, like a real provider's
 * static tables: a process that maps this module without calling a
 * getter (the cell's seed) still holds the attested tables. */
__attribute__((constructor)) static void fill_tables_at_load(void) {
    fill_interface();
}

CK_RV C_GetInterfaceList(CK_INTERFACE *list, CK_ULONG_PTR count) {
    if (count == NULL) {
        return CKR_ARGUMENTS_BAD;
    }
    fill_interface();
    if (list == NULL) {
        *count = 1;
        return CKR_OK;
    }
    if (*count < 1) {
        *count = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    list[0] = g_interface;
    *count = 1;
    return CKR_OK;
}

/* One interface: any request naming another name, another version
 * or a flag it lacks finds nothing (CKR_ARGUMENTS_BAD). */
CK_RV C_GetInterface(CK_CHAR *name, CK_VERSION *version,
                     CK_INTERFACE **out, CK_FLAGS flags) {
    if (out == NULL) {
        return CKR_ARGUMENTS_BAD;
    }
    if (name != NULL && strcmp((const char *)name, "PKCS 11") != 0) {
        return CKR_ARGUMENTS_BAD;
    }
    if (version != NULL && (version->major != 3 || version->minor != 2)) {
        return CKR_ARGUMENTS_BAD;
    }
    if (flags != 0) {
        return CKR_ARGUMENTS_BAD;
    }
    fill_interface();
    *out = &g_interface;
    return CKR_OK;
}
