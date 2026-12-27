/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* Shared hand-written PKCS#11 scalar and record types for the C test
 * programs under tests/fixtures/ (and tests/browser/). LP64 only:
 * CK_ULONG is 64 bits, matching every consumer below. No system header
 * and no CKR_* codes: each program keeps its own return codes. A program
 * whose declaration differs on purpose (a cut function list, renamed
 * fields it uses by name, an inlined version) keeps its own block with a
 * one-line reason instead of including this file.
 */
#ifndef P11SCOPE_PKCS11_TYPES_H
#define P11SCOPE_PKCS11_TYPES_H

typedef unsigned char CK_BYTE;
typedef unsigned long CK_ULONG;
typedef unsigned long CK_RV;
typedef unsigned long CK_FLAGS;
typedef unsigned long CK_SLOT_ID;
typedef unsigned long CK_SESSION_HANDLE;
typedef unsigned long CK_OBJECT_HANDLE;

typedef struct {
    CK_BYTE major;
    CK_BYTE minor;
} CK_VERSION;

typedef struct {
    char *pInterfaceName;
    void *pFunctionList;
    CK_FLAGS flags;
} CK_INTERFACE;
typedef CK_INTERFACE *CK_INTERFACE_PTR;
typedef CK_INTERFACE_PTR *CK_INTERFACE_PTR_PTR;

typedef struct {
    CK_ULONG mechanism;
    void *pParameter;
    CK_ULONG ulParameterLen;
} CK_MECHANISM;

typedef struct {
    CK_ULONG type;
    void *pValue;
    CK_ULONG ulValueLen;
} CK_ATTRIBUTE;

#endif /* P11SCOPE_PKCS11_TYPES_H */
