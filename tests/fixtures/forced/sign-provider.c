/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* The smallest provider a signing program can use: it signs nothing. */
/* Own block: FunctionList inlines the version bytes instead of CK_VERSION/CK_INTERFACE. */
#include <stddef.h>
typedef unsigned long CK_RV, CK_ULONG;
typedef struct { unsigned char major, minor; void *slot[68]; } FunctionList;
static volatile CK_ULONG sink;
CK_RV C_Initialize(void *args) { sink = (CK_ULONG)args + 1; return 0; }
CK_RV C_Finalize(void *args) { sink = (CK_ULONG)args + 2; return 0; }
CK_RV C_OpenSession(CK_ULONG slot, CK_ULONG flags, void *app, void *notify, CK_ULONG *session)
{ sink = slot + flags + (CK_ULONG)app + (CK_ULONG)notify; *session = 1; return 0; }
CK_RV C_CloseSession(CK_ULONG session) { sink = session + 3; return 0; }
CK_RV C_SignInit(CK_ULONG session, void *mechanism, CK_ULONG key)
{ sink = session + (CK_ULONG)mechanism + key + 4; return 0; }
CK_RV C_Sign(CK_ULONG session, unsigned char *data, CK_ULONG data_length, unsigned char *out, CK_ULONG *length)
{ sink = session + (CK_ULONG)data + data_length; if (out && length && *length >= 32) out[0] = 1; if (length) *length = 32; return 0; }
CK_RV C_GetFunctionList(void **out);
static FunctionList table = { .major = 2, .minor = 40, .slot = {
    [0] = (void *)C_Initialize, [1] = (void *)C_Finalize, [3] = (void *)C_GetFunctionList,
    [12] = (void *)C_OpenSession, [13] = (void *)C_CloseSession,
    [42] = (void *)C_SignInit, [43] = (void *)C_Sign } };
CK_RV C_GetFunctionList(void **out) { if (!out) return 7; *out = &table; return 0; }
