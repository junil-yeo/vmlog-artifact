# SPDX-License-Identifier: GPL-2.0
#
# vmlog.ko  (single source: vmlog.c)
#   XOM log-gen region (entry + dispatch + emit + record builders) plus the
#   naked xom_vmfunc crossing stub, the in-module register_ftrace_direct
#   hook trampolines, and self-protection, all in one TU.

KDIR ?= /lib/modules/$(shell uname -r)/build

EXTRA_CFLAGS := -I$(src)/../include

# The generator TU executes from an execute-only (EPT R=0) page, so it must
# never load data from its own text and must carry no injected instrumentation:
#   -fno-jump-tables         : no rodata switch table (indirect load would fault)
#   -fno-stack-protector     : no __stack_chk_guard-based epilogue
#   -fcf-protection=none     : no endbr before the naked crossing stub
#   -fno-asynchronous-unwind-tables : no .eh_frame for the naked asm
#   CFLAGS_REMOVE FTRACE     : no __fentry__/mcount at function entries
#   K*_SANITIZE := n         : no KASAN/UBSAN/KCOV instrumentation calls
#   -fpatchable-function-entry=0 -fno-toplevel-reorder : NO call-thunk NOP padding before functions.
#     Distro kernels with CONFIG_CALL_PADDING (retbleed call-depth tracking, e.g.
#     Ubuntu 24.04) inject -fpatchable-function-entry=16,16 via KBUILD_CFLAGS,
#     which prepends 16 NOPs BEFORE each function.  aligned(4096) aligns the
#     stub's ENTRY label, so those NOPs land BEFORE it and push the stub body off
#     its page-aligned start: the host's fixed page-offset imm patch (page offset
#     0x09) then lands in the NOP padding and VMCALL 101 fails ("stub imm sentinel
#     mismatch").  (The stub's SECTION offset is free — bring-up passes the host
#     &xom_vmfunc; only the page-INTERNAL byte layout is fixed.)  As the LAST
#     -fpatchable-function-entry it wins (=0 disables the padding), keeping the
#     stub body byte-exact from its page-aligned start across all distro kernels.
#     The execute-only, host-patched, direct-call-only stub needs no call thunk.
# -fno-toplevel-reorder keeps unreferenced header static-inlines emitted; on 6.1
# that pulls in mm.h's show_free_areas -> unexported __show_free_areas and breaks
# modpost.  It is only an ordering/space nicety (stub byte-exactness comes from
# -fpatchable-function-entry=0 + aligned(4096); the section offset is host-located
# via &xom_vmfunc), so apply it ONLY on >= 6.2, never 6.1.
# -mfunction-return=keep : emit a BARE `ret`, never `jmp __x86_return_thunk`.
#   The .vmfunc_critical region is block-memcpy'd to a module_alloc copy by
#   vmlog_self_copy() with NO relocation fixup — an invariant that holds only if the
#   region has ZERO pc-relative (PC32/PLT32) relocations (all its data refs are
#   absolute: page_offset_base/physical_mask/pcpu_hot).  On RETHUNK stock kernels
#   (Debian 6.1 / Ubuntu 6.8) KBUILD injects -mfunction-return=thunk-extern, which
#   turns every C-function `ret` into a pc-relative `jmp __x86_return_thunk` (~339
#   PLT32 relocs); after the copy those offsets point into the call-thunk padding
#   (0xcc) and the trampolines wild-jump -> int3 panic.  Forcing =keep (last one
#   wins, same override trick as -fpatchable-function-entry=0) restores the bare
#   `ret` the XOM design already assumes ("cannot route through __x86_return_thunk",
#   see objtool note below) and thus the copy-safe zero-pcrel invariant on every
#   kernel.  On non-RETHUNK builds gcc already defaults to keep, so
#   this is a no-op there (byte-identical) — 6.6 behavior is unchanged.
# $(VERSION)/$(PATCHLEVEL) are only defined when this Makefile is parsed by the
# kernel build (make -C $(KDIR) M=…); guard so the top-level parse (where they are
# empty) does not run a broken `[ $(( *100 + )) ]` shell.
VMLOG_NO_TLR := $(if $(VERSION),$(shell [ $$(( $(VERSION)*100 + $(PATCHLEVEL) )) -ge 602 ] && echo -fno-toplevel-reorder))
CFLAGS_vmlog.o += -fcf-protection=none -fno-asynchronous-unwind-tables \
                            -fno-jump-tables -fno-stack-protector -mfunction-return=keep \
                            -falign-functions=1 -fpatchable-function-entry=0 $(VMLOG_NO_TLR)
CFLAGS_REMOVE_vmlog.o += $(CC_FLAGS_FTRACE)
KCOV_INSTRUMENT_vmlog.o := n
KASAN_SANITIZE_vmlog.o := n
UBSAN_SANITIZE_vmlog.o := n
# Exclude this TU from objtool entirely.  The naked xom_vmfunc crossing stub
# and xom_emitter end in a bare `ret` at host-patched fixed offsets (0x09 imm / 0x103
# anchor), which objtool rejects on MITIGATION_RETHUNK-configured stock kernels
# (e.g. Ubuntu 6.8: "'naked' return found ... Error 254").  The bare ret is an ABI
# requirement of the design (cannot route through __x86_return_thunk), so skipping
# objtool (ORC unwind + rethunk validation) for this one hand-written TU is the
# correct, deployment-portable fix — same non-standard treatment the kernel gives
# its own hand-written asm objects.  No new security exposure: the stub is naked-ret
# on every VMLog build already.
OBJECT_FILES_NON_STANDARD_vmlog.o := y

obj-m := vmlog.o

OBJCOPY ?= objcopy
OBJDUMP ?= objdump
READELF ?= readelf

.PHONY: all clean strip-xom

all: strip-xom

strip-xom: xom-pcrel
	@true

# Fill the pc-relative fixup table in the already-linked .ko.
#
# .rela.vmfunc_critical lists every relocation site in the XOM region, but it is
# not SHF_ALLOC: the module loader applies it during finit_module and never puts
# it in module memory, so the module cannot read it at runtime.  Extract it here
# and objcopy it into the reserved array instead.  --update-section rewrites the
# section contents of a finished binary without relinking, so the offsets we
# extract and the code they point into are the same image -- they cannot drift.
xom-pcrel:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
	@python3 $(CURDIR)/xom_pcrel.py vmlog.ko .pcrel.bin 256
	@$(OBJCOPY) --update-section .xom_pcrel=.pcrel.bin vmlog.ko
	@rm -f .pcrel.bin
	@# Strip EVERY .vmfunc_critical function symbol from the .ko — with NO
	@# exception. Nothing in the XOM region is resolved by name: the trigger is
	@# register_ftrace_direct binding each fentry site to a per-hook naked
	@# trampoline that lives in .vmfunc_critical too, so the ENTIRE log-gen
	@# region — trampolines, workers, dispatch, emit, crossing stub — is one
	@# completely symbol-less XOM. All are static with only section-relative
	@# relocations, so removing their symtab entries is load-safe.
	@syms=$$($(OBJDUMP) -t vmlog.ko | \
	         awk '/\.vmfunc_critical/ && / F /{ printf "-N %s ", $$NF }'); \
	 if [ -n "$$syms" ]; then \
	   $(OBJCOPY) $$syms vmlog.ko && \
	   echo "  STRIP-XOM  vmlog.ko (ALL .vmfunc_critical symbols removed)"; \
	 else echo "  STRIP-XOM  no .vmfunc_critical symbols found (skipped)"; fi

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
