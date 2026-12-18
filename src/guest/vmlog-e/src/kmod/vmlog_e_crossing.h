/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The crossing's prototype, in one place.
 *
 * Its argument registers ARE the ABI, so every caller and the definition itself
 * must agree.  One declaration, included by all three, is what enforces that.
 */
#ifndef _VMLOG_E_CROSSING_H
#define _VMLOG_E_CROSSING_H

#include <linux/types.h>

/* Five chunk words in rdi, rsi, rdx, rcx, r8.  No pointer: the region is
 * execute-only and cannot read its own text. */
void vmlog_e_crossing(__u64 c0, __u64 c1, __u64 c2, __u64 c3, __u64 c4);

#endif /* _VMLOG_E_CROSSING_H */
