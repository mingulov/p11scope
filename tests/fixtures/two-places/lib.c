/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* table functions and exported functions are different code; WRAP: the exported one calls the one in the table */
typedef unsigned long V; typedef struct { unsigned char a,b; } Ver;
#define X __attribute__((visibility("default"),noinline))
#define S __attribute__((noinline)) static
volatile int sink;
S V t_Initialize(void*p){sink+=1;return 0;} S V t_Finalize(void*p){sink+=2;return 0;}
S V t_GetInfo(void*p){sink+=3;return 0;} S V t_GetSlotList(unsigned char t,V*s,V*n){sink+=4;*n=0;return 0;}
S V no(void){sink+=9;return 0x54;}
struct L { Ver v; void* f[68]; }; X V C_GetFunctionList(struct L**l);
S V t_GetFunctionList(struct L**l){return C_GetFunctionList(l);}
#define N10 no,no,no,no,no,no,no,no,no,no
static struct L list={{2,40},{t_Initialize,t_Finalize,t_GetInfo,t_GetFunctionList,t_GetSlotList,no,no,no,no,no,N10,N10,N10,N10,N10,no,no,no,no,no,no,no,no}};
X V C_GetFunctionList(struct L**l){sink+=5;*l=&list;return 0;}
#ifdef WRAP
X V C_GetInfo(void*p){V r=t_GetInfo(p);sink+=6;return r;} X V C_GetSlotList(unsigned char t,V*s,V*n){V r=t_GetSlotList(t,s,n);sink+=7;return r;}
#else
X V C_GetInfo(void*p){sink+=6;return 0;} X V C_GetSlotList(unsigned char t,V*s,V*n){sink+=7;*n=0;return 0;}
#endif
