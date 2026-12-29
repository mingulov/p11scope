/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* A provider without any work, for scripts/ci/shared-image-file.py. It has the
 * shape of some builds of SoftHSM: a list of 68 functions that calls itself
 * 3.2. Its data ends soon after the list, and the words between belong to other
 * libraries, a function first.
 *
 * Built with -std=gnu17 -D_GNU_SOURCE -shared -fPIC -Wl,-Bsymbolic: the
 * functions take any arguments. */
#include <stdlib.h>
#include <unistd.h>

#define FUNCTIONS(F) \
    F(C_Initialize) F(C_Finalize) F(C_GetInfo) F(C_GetFunctionList) F(C_GetSlotList) \
    F(C_GetSlotInfo) F(C_GetTokenInfo) F(C_GetMechanismList) F(C_GetMechanismInfo) \
    F(C_InitToken) F(C_InitPIN) F(C_SetPIN) F(C_OpenSession) F(C_CloseSession) \
    F(C_CloseAllSessions) F(C_GetSessionInfo) F(C_GetOperationState) \
    F(C_SetOperationState) F(C_Login) F(C_Logout) F(C_CreateObject) F(C_CopyObject) \
    F(C_DestroyObject) F(C_GetObjectSize) F(C_GetAttributeValue) F(C_SetAttributeValue) \
    F(C_FindObjectsInit) F(C_FindObjects) F(C_FindObjectsFinal) F(C_EncryptInit) \
    F(C_Encrypt) F(C_EncryptUpdate) F(C_EncryptFinal) F(C_DecryptInit) F(C_Decrypt) \
    F(C_DecryptUpdate) F(C_DecryptFinal) F(C_DigestInit) F(C_Digest) F(C_DigestUpdate) \
    F(C_DigestKey) F(C_DigestFinal) F(C_SignInit) F(C_Sign) F(C_SignUpdate) \
    F(C_SignFinal) F(C_SignRecoverInit) F(C_SignRecover) F(C_VerifyInit) F(C_Verify) \
    F(C_VerifyUpdate) F(C_VerifyFinal) F(C_VerifyRecoverInit) F(C_VerifyRecover) \
    F(C_DigestEncryptUpdate) F(C_DecryptDigestUpdate) F(C_SignEncryptUpdate) \
    F(C_DecryptVerifyUpdate) F(C_GenerateKey) F(C_GenerateKeyPair) F(C_WrapKey) \
    F(C_UnwrapKey) F(C_DeriveKey) F(C_SeedRandom) F(C_GenerateRandom) \
    F(C_GetFunctionStatus) F(C_CancelFunction) F(C_WaitForSlotEvent)

#define DECLARE(name) unsigned long name();
FUNCTIONS(DECLARE)

#define ADDRESS(name) (void *)name,
struct list {
    unsigned char version[8];
    void *functions[68];
    void *others[2];
};
struct list list = {{3, 2}, {FUNCTIONS(ADDRESS)}, {(void *)qsort, (void *)&environ}};

/* No two functions are one place in the file. */
static volatile int last;
#define DEFINE(name) \
    unsigned long name() \
    { \
        last = __COUNTER__; \
        return 0; \
    }
#define C_GetFunctionList refused
FUNCTIONS(DEFINE)
#undef C_GetFunctionList

unsigned long C_GetFunctionList(struct list **out)
{
    *out = &list;
    return 0;
}
