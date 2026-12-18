# SPDX-License-Identifier: GPL-2.0
#
# vmexit.ko — VMexit control baseline (single module).
#   vmexit.c #includes VMLog's vmlog.c with VMEXIT_CONTROL defined, so the
#   log-gen region is VMLog VERBATIM and the ONLY
#   difference is the xom_vmfunc stub (VMFUNC EPT round trip -> no-op VMCALL
#   200) plus the skipped EPT/LBR bring-up.  Because the two builds share one
#   source, the generated log-gen code — and thus the guest per-record overhead —
#   is identical by construction; only the delivery instruction differs.
#
#   The -I points at vmlog/include so vmlog.c's `#include "vmlog_abi.h"` resolves
#   to the SAME ABI header VMLog uses (no VMexit-local copy to keep in sync).

KDIR ?= /lib/modules/$(shell uname -r)/build

# vmlog.c lives in vmlog/src/; its "vmlog_abi.h" resolves via this -I.
EXTRA_CFLAGS := -I$(src)/../../vmlog/include

# EXACTLY VMLog's flags (see vmlog/src/Makefile) so the shared log-gen TU
# compiles to identical bytes: no rodata switch tables, no stack protector, no
# endbr/CET, no unwind tables, no ftrace/KASAN/UBSAN/KCOV, and NO call-thunk NOP
# padding (-fpatchable-function-entry=0 -fno-toplevel-reorder) — the latter keeps
# the page-aligned crossing stub byte-exact from its page start on CONFIG_CALL_PADDING
# distro kernels (Ubuntu 24.04/6.8).
#
# "Exactly" has to include -mfunction-return=keep and the >= 6.2 guard on
# -fno-toplevel-reorder, and for a reason that is not cosmetic.  This is the
# ablation's control: it differs from VMLog in the crossing and in nothing else.
# On a MITIGATION_RETHUNK kernel KBUILD injects -mfunction-return=thunk-extern,
# and without the override every `ret` in the shared TU becomes
# `jmp __x86_return_thunk` here but not in VMLog -- 195 relocations on the
# measurement guest (6.9.12).  That is a cost the control pays and the subject
# does not, in the direction that flatters VMLog.  Keep the two lists identical.
VMEXIT_NO_TLR := $(if $(VERSION),$(shell [ $$(( $(VERSION)*100 + $(PATCHLEVEL) )) -ge 602 ] && echo -fno-toplevel-reorder))
CFLAGS_vmexit.o += -fcf-protection=none -fno-asynchronous-unwind-tables \
                            -fno-jump-tables -fno-stack-protector -mfunction-return=keep \
                            -falign-functions=1 -fpatchable-function-entry=0 $(VMEXIT_NO_TLR)
CFLAGS_REMOVE_vmexit.o += $(CC_FLAGS_FTRACE)
KCOV_INSTRUMENT_vmexit.o := n
KASAN_SANITIZE_vmexit.o := n
UBSAN_SANITIZE_vmexit.o := n
# Skip objtool for this hand-written TU (bare `ret` in the naked stub + xom_emitter),
# same as VMLog — objtool rejects naked-ret on MITIGATION_RETHUNK stock kernels.
OBJECT_FILES_NON_STANDARD_vmexit.o := y

obj-m := vmexit.o

OBJCOPY ?= objcopy
OBJDUMP ?= objdump

.PHONY: all clean strip-xom

all: strip-xom

strip-xom:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
	@# Strip EVERY .vmfunc_critical function symbol — with NO exception (single
	@# module has no BPF-facing kfunc; the whole region is symbol-less), matching
	@# VMLog's single-module STRIP-XOM.
	@syms=$$($(OBJDUMP) -t vmexit.ko | \
	         awk '/\.vmfunc_critical/ && / F /{ printf "-N %s ", $$NF }'); \
	 if [ -n "$$syms" ]; then \
	   $(OBJCOPY) $$syms vmexit.ko && \
	   echo "  STRIP-XOM  vmexit.ko (ALL .vmfunc_critical symbols removed)"; \
	 else echo "  STRIP-XOM  no .vmfunc_critical symbols found (skipped)"; fi

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	rm -f Module.symvers modules.order
