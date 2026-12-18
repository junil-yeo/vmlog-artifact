/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The protection half, kept behind three calls so the recorder does not have to
 * know what a GPA is.  See vmlog_e_protect.c for what each class protects
 * and why the module's own text and the BPF programs cannot share one.
 */
#ifndef _VMLOG_E_PROTECT_H
#define _VMLOG_E_PROTECT_H

#include <linux/types.h>

/* Register a JIT'd program's kernel address and length.  Refused once armed:
 * VMCALL 102 is one-shot, so everything has to be known before it is issued. */
int  ve_protect_add_prog(u64 addr, u32 len);

/* Ask the host for it.  One hypercall, everything registered so far. */
int  ve_protect_arm(void);

/* Give it back, before the text it covers is freed. */
void ve_protect_disarm(void);

bool ve_protect_is_armed(void);

#endif /* _VMLOG_E_PROTECT_H */
